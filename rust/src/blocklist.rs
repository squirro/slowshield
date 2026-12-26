//! Blocklist lookups in slowshield.db with a small cache, dropped when "blocklist_generation" changes. Mirrors
//! src/slowshield/blocklist.py.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusqlite::params;
use serde_json::{Value, json};

use crate::config::Loaded;
use crate::db::Database;
use crate::{Eco, lock, log, versions};

const CACHED_PACKAGES: usize = 20_000;

#[derive(Debug)]
pub struct Block {
    pub version: Option<String>,
    pub version_range: Option<String>,
    pub source: String,
    pub advisory_id: String,
    pub reason: Option<String>,
    pub url: Option<String>,
}

impl Block {
    fn package_level(&self) -> bool {
        self.version.is_none() && versions::range_is_everything(self.version_range.as_deref())
    }

    pub fn details(&self) -> Value {
        json!({
            "advisory_id": Some(&self.advisory_id).filter(|a| !a.is_empty()),
            "reason": self.reason,
            "source": self.source,
            "url": self.url,
        })
    }
}

/// Every active block of one package.
#[derive(Debug, Default)]
pub struct PackageBlocks {
    package: Option<Arc<Block>>,
    exact: HashMap<String, Arc<Block>>,
    ranges: Vec<Arc<Block>>,
}

impl PackageBlocks {
    fn new(eco: Eco, blocks: Vec<Block>) -> Self {
        let mut out = PackageBlocks::default();
        for b in blocks.into_iter().map(Arc::new) {
            if b.package_level() {
                out.package.get_or_insert(b);
            } else if let Some(v) = &b.version {
                out.exact.entry(versions::canonical(eco, v)).or_insert(b);
            } else {
                out.ranges.push(b);
            }
        }
        out
    }

    pub fn package(&self) -> Option<&Arc<Block>> {
        self.package.as_ref()
    }

    pub fn matching(&self, eco: Eco, version: Option<&str>) -> Option<&Arc<Block>> {
        if self.package.is_some() {
            return self.package.as_ref();
        }
        let version = version?;
        if self.exact.is_empty() && self.ranges.is_empty() {
            return None;
        }
        self.exact.get(&versions::canonical(eco, version)).or_else(|| {
            self.ranges.iter().find(|b| b.version_range.as_deref().is_some_and(|r| versions::in_range(eco, version, r)))
        })
    }
}

struct State {
    generation: String,
    checked: Instant,
    cache: HashMap<(Eco, String), Arc<PackageBlocks>>,
}

pub struct Blocklist {
    db: Arc<Database>,
    state: Mutex<State>,
}

impl Blocklist {
    pub fn new(db: Arc<Database>) -> rusqlite::Result<Self> {
        let generation = read_generation(&db)?;
        let state = State { generation, checked: Instant::now(), cache: HashMap::new() };
        Ok(Blocklist { db, state: Mutex::new(state) })
    }

    /// Changes with every blocklist update. Asked at most once a second; a database error keeps the last answer.
    pub fn generation(&self) -> String {
        let mut s = lock(&self.state);
        if s.checked.elapsed() >= Duration::from_secs(1) {
            s.checked = Instant::now();
            if let Ok(g) = read_generation(&self.db)
                && g != s.generation
            {
                s.generation = g;
                s.cache.clear();
            }
        }
        s.generation.clone()
    }

    /// The blocks of a package (normalised name). An unreadable database is an error, never "not blocked".
    pub fn for_package(&self, eco: Eco, name: &str) -> rusqlite::Result<Arc<PackageBlocks>> {
        let generation = self.generation();
        let key = (eco, name.to_owned());
        if let Some(hit) = lock(&self.state).cache.get(&key) {
            return Ok(hit.clone());
        }
        let rows = self.db.all(
            "SELECT version, version_range, source, advisory_id, reason, url FROM blocklist \
             WHERE ecosystem = ? AND name = ? AND withdrawn IS NULL",
            params![eco.id(), name],
            |r| {
                Ok(Block {
                    version: r.get(0)?,
                    version_range: r.get(1)?,
                    source: r.get(2)?,
                    advisory_id: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    reason: r.get(4)?,
                    url: r.get(5)?,
                })
            },
        )?;
        let blocks = Arc::new(PackageBlocks::new(eco, rows));
        let mut s = lock(&self.state);
        if s.generation == generation {
            if s.cache.len() >= CACHED_PACKAGES {
                s.cache.clear();
            }
            s.cache.insert(key, blocks.clone());
        }
        Ok(blocks)
    }
}

fn read_generation(db: &Database) -> rusqlite::Result<String> {
    Ok(db.one("SELECT value FROM meta WHERE key = 'blocklist_generation'", [], |r| r.get(0))?.unwrap_or_default())
}

/// Make the rows with source "config" match the file's [[blocks]]. Rows of ecosystems that aren't ported stay.
pub async fn sync_config(db: &Database, cfg: &Loaded, now: f64) -> Result<(), String> {
    type Key = (String, String, Option<String>);
    let mut wanted: HashMap<Key, (Option<String>, Option<String>)> = HashMap::new();
    for (eco, name, b) in cfg.block_rules() {
        let version = b.version.as_deref().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
        wanted.insert((eco.id().to_owned(), name, version), (b.reason.clone(), b.url.clone()));
    }
    let changed = db
        .write(move |c| {
            let mut changed = 0;
            let mut stmt = c.prepare(
                "SELECT id, ecosystem, name, version, reason, url FROM blocklist \
                 WHERE source = 'config' AND ecosystem IN ('pypi', 'npm')",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let id: i64 = r.get(0)?;
                let have: (Option<String>, Option<String>) = (r.get(4)?, r.get(5)?);
                match wanted.remove(&(r.get(1)?, r.get(2)?, r.get(3)?)) {
                    None => changed += c.execute("DELETE FROM blocklist WHERE id = ?", [id])?,
                    Some(want) if want != have => {
                        changed += c.execute(
                            "UPDATE blocklist SET reason = ?, url = ?, updated = ? WHERE id = ?",
                            params![want.0, want.1, now, id],
                        )?;
                    }
                    Some(_) => {}
                }
            }
            for ((eco, name, version), (reason, url)) in &wanted {
                changed += c.execute(
                    "INSERT INTO blocklist (ecosystem, name, version, source, advisory_id, reason, url, first_seen, \
                     updated) VALUES (?, ?, ?, 'config', '', ?, ?, ?, ?)",
                    params![eco, name, version, reason, url, now, now],
                )?;
            }
            if changed > 0 {
                c.execute(
                    "UPDATE meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) \
                     WHERE key = 'blocklist_generation'",
                    [],
                )?;
            }
            Ok(changed)
        })
        .await?;
    if changed > 0 {
        log::info("app", "operator blocks applied", json!({"changed": changed}));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(version: Option<&str>, range: Option<&str>) -> Block {
        Block {
            version: version.map(Into::into),
            version_range: range.map(Into::into),
            source: "osv".into(),
            advisory_id: "MAL-1".into(),
            reason: None,
            url: None,
        }
    }

    #[test]
    fn exact_range_and_package() {
        let b = PackageBlocks::new(Eco::Pypi, vec![block(Some("1.0"), None), block(None, Some(">= 2, < 3"))]);
        assert!(b.matching(Eco::Pypi, Some("1.0.0")).is_some()); // the same version, by PEP 440
        assert!(b.matching(Eco::Pypi, Some("1.0.1")).is_none());
        assert!(b.matching(Eco::Pypi, Some("1.0")).is_some());
        assert!(b.matching(Eco::Pypi, Some("2.5")).is_some());
        assert!(b.matching(Eco::Pypi, Some("3.0")).is_none());
        assert!(b.matching(Eco::Pypi, None).is_none());
        let all = PackageBlocks::new(Eco::Npm, vec![block(None, Some(">= 0"))]);
        assert!(all.package().is_some() && all.matching(Eco::Npm, None).is_some());
    }
}
