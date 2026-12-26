//! Statistics and security events, added up in memory and written every few seconds. Mirrors src/slowshield/recorder.py.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, params};
use serde_json::{Value, json};

use crate::clock::Clock;
use crate::db::Database;
use crate::log::Level;
use crate::{Eco, lock, log};

const FIVE_MINUTES: i64 = 300;
const HOUR: i64 = 3600;
const DAY: i64 = 86_400;

#[derive(Clone, Default)]
struct Downloads {
    serves: u64,
    hits: u64,
    bytes: u64,
    cache_bytes: u64,
    first: f64,
    last: f64,
}

pub struct Event<'a> {
    pub kind: &'static str,
    pub eco: Eco,
    pub package: &'a str,
    pub version: Option<&'a str>,
    pub ip: IpAddr,
    pub details: Value,
}

/// Repeats within a flush (a retry storm) collapse into one row with a count.
#[derive(PartialEq, Eq, Hash)]
struct EventKey {
    kind: &'static str,
    eco: Eco,
    package: String,
    version: Option<String>,
    ip: Option<String>,
}

#[derive(Default)]
struct Pending {
    downloads: HashMap<(Eco, String, String, i64), Downloads>, // package, version, 5-minute bucket
    decisions: HashMap<(i64, Eco, &'static str, &'static str), u64>,
    lookups: HashMap<(i64, Eco, &'static str), u64>,
    events: HashMap<EventKey, (f64, u64, Value)>,
}

pub struct Recorder {
    db: Arc<Database>,
    clock: Arc<Clock>,
    record_ip: bool,
    pending: Mutex<Pending>,
}

/// One version for the catalog: its name, publish time, and whether all of it is yanked.
pub type Listed = (String, Option<f64>, bool);

impl Recorder {
    pub fn new(db: Arc<Database>, clock: Arc<Clock>, record_ip: bool) -> Self {
        Recorder { db, clock, record_ip, pending: Mutex::default() }
    }

    fn bucket(&self) -> (f64, i64) {
        let now = self.clock.now();
        (now, now as i64 / FIVE_MINUTES * FIVE_MINUTES)
    }

    pub fn download(&self, eco: Eco, package: &str, version: Option<&str>, bytes: u64, hit: bool) {
        let (now, bucket) = self.bucket();
        let mut p = lock(&self.pending);
        let key = (eco, package.to_owned(), version.unwrap_or_default().to_owned(), bucket);
        let d = p.downloads.entry(key).or_insert_with(|| Downloads { first: now, ..Default::default() });
        d.serves += 1;
        d.bytes += bytes;
        if hit {
            d.hits += 1;
            d.cache_bytes += bytes;
        }
        d.last = now;
    }

    pub fn decision(&self, eco: Eco, kind: &'static str, decision: &'static str) {
        let (_, bucket) = self.bucket();
        *lock(&self.pending).decisions.entry((bucket, eco, kind, decision)).or_default() += 1;
    }

    /// A metadata request answered from what is stored, or one that needed the registry.
    pub fn lookup(&self, eco: Eco, cached: bool) {
        let (_, bucket) = self.bucket();
        *lock(&self.pending).lookups.entry((bucket, eco, if cached { "cache" } else { "upstream" })).or_default() += 1;
    }

    pub fn event(&self, e: Event) {
        let ip = self.record_ip.then(|| e.ip.to_string());
        let level =
            if matches!(e.kind, "blocked" | "tampered" | "integrity_mismatch") { Level::Warning } else { Level::Info };
        log::write(
            level,
            "recorder",
            &format!("security event: {}", e.kind),
            json!({"event": e.kind, "ecosystem": e.eco.id(), "package": e.package, "version": e.version, "client_ip": ip}),
        );
        let key = EventKey {
            kind: e.kind,
            eco: e.eco,
            package: e.package.to_owned(),
            version: e.version.map(str::to_owned),
            ip,
        };
        let now = self.clock.now();
        lock(&self.pending).events.entry(key).or_insert_with(|| (now, 0, e.details)).1 += 1;
    }

    /// Record that a package's metadata was fetched, with its versions if the document is new.
    pub fn catalog(&self, eco: Eco, name: &str, versions: Vec<Listed>) {
        let (now, name) = (self.clock.now(), name.to_owned());
        self.db.enqueue(move |c| {
            c.prepare_cached(
                "INSERT INTO packages (ecosystem, name, first_seen, last_seen) VALUES (?, ?, ?, ?) \
                 ON CONFLICT (ecosystem, name) DO UPDATE SET last_seen = excluded.last_seen",
            )?
            .execute(params![eco.id(), name, now, now])?;
            let mut add = c.prepare_cached(
                "INSERT INTO package_versions (ecosystem, name, version, published, yanked) VALUES (?, ?, ?, ?, ?) \
                 ON CONFLICT (ecosystem, name, version) DO UPDATE SET \
                 published = coalesce(excluded.published, published), yanked = excluded.yanked",
            )?;
            for (version, published, yanked) in versions {
                add.execute(params![eco.id(), name, version, published, yanked])?;
            }
            Ok(())
        });
    }

    pub fn flush(&self) {
        let pending = std::mem::take(&mut *lock(&self.pending));
        let Pending { downloads, decisions, lookups, events } = &pending;
        if downloads.is_empty() && decisions.is_empty() && lookups.is_empty() && events.is_empty() {
            return;
        }
        self.db.enqueue(move |c| store(c, &pending));
    }
}

/// Counts add up, so a batch must be written once.
fn store(c: &Connection, p: &Pending) -> rusqlite::Result<()> {
    for (table, step) in [("downloads_5min", FIVE_MINUTES), ("downloads_hourly", HOUR), ("downloads_daily", DAY)] {
        let mut add = c.prepare_cached(&format!(
            "INSERT INTO {table} (bucket, ecosystem, package, version, instance, serves, cache_hits, bytes, cache_bytes, \
             leader_bytes) VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, 0) \
             ON CONFLICT (bucket, ecosystem, package, version, instance) DO UPDATE SET \
             serves = serves + excluded.serves, cache_hits = cache_hits + excluded.cache_hits, \
             bytes = bytes + excluded.bytes, cache_bytes = cache_bytes + excluded.cache_bytes"
        ))?;
        for ((eco, package, version, bucket), d) in &p.downloads {
            let bucket = bucket / step * step;
            add.execute(params![bucket, eco.id(), package, version, d.serves, d.hits, d.bytes, d.cache_bytes])?;
        }
    }
    let mut package_row = c.prepare_cached(
        "INSERT INTO packages (ecosystem, name, first_seen, last_seen, first_served, last_served, serves, cache_hits, \
         bytes) VALUES (?1, ?2, ?3, ?4, ?3, ?4, ?5, ?6, ?7) ON CONFLICT (ecosystem, name) DO UPDATE SET \
         last_seen = max(last_seen, excluded.last_seen), \
         first_served = min(coalesce(first_served, excluded.first_served), excluded.first_served), \
         last_served = max(coalesce(last_served, 0), excluded.last_served), serves = serves + excluded.serves, \
         cache_hits = cache_hits + excluded.cache_hits, bytes = bytes + excluded.bytes",
    )?;
    let mut version_row = c.prepare_cached(
        "INSERT INTO package_versions (ecosystem, name, version, first_served, last_served, serves, bytes) \
         VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (ecosystem, name, version) DO UPDATE SET \
         first_served = min(coalesce(first_served, excluded.first_served), excluded.first_served), \
         last_served = max(coalesce(last_served, 0), excluded.last_served), \
         serves = serves + excluded.serves, bytes = bytes + excluded.bytes",
    )?;
    for ((eco, package, version, _), d) in &p.downloads {
        package_row.execute(params![eco.id(), package, d.first, d.last, d.serves, d.hits, d.bytes])?;
        version_row.execute(params![eco.id(), package, version, d.first, d.last, d.serves, d.bytes])?;
    }
    for (table, step) in [("decisions_5min", FIVE_MINUTES), ("decisions_hourly", HOUR)] {
        let mut add = c.prepare_cached(&format!(
            "INSERT INTO {table} (bucket, ecosystem, kind, decision, instance, count) VALUES (?, ?, ?, ?, '', ?) \
             ON CONFLICT (bucket, ecosystem, kind, decision, instance) DO UPDATE SET count = count + excluded.count"
        ))?;
        for ((bucket, eco, kind, decision), n) in &p.decisions {
            add.execute(params![bucket / step * step, eco.id(), kind, decision, n])?;
        }
    }
    for (table, step) in [("lookups_5min", FIVE_MINUTES), ("lookups_hourly", HOUR)] {
        let mut add = c.prepare_cached(&format!(
            "INSERT INTO {table} (bucket, ecosystem, source, instance, count) VALUES (?, ?, ?, '', ?) \
             ON CONFLICT (bucket, ecosystem, source, instance) DO UPDATE SET count = count + excluded.count"
        ))?;
        for ((bucket, eco, source), n) in &p.lookups {
            add.execute(params![bucket / step * step, eco.id(), source, n])?;
        }
    }
    let mut event = c.prepare_cached(
        "INSERT INTO events (ts, type, ecosystem, package, version, client_ip, count, details, instance) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, '')",
    )?;
    for (e, (ts, count, details)) in &p.events {
        event.execute(params![ts, e.kind, e.eco.id(), e.package, e.version, e.ip, count, details.to_string()])?;
    }
    Ok(())
}
