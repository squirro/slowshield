//! Registry documents and rendered indexes on disk, so memory use doesn't follow their size: "<data>/metadata" holds an
//! SQLite index with the small ones inline, and a file for each larger one. Everything in it can be fetched again.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;

use crate::{lock, log};

/// Bodies up to this size are handled in memory.
pub const INLINE: usize = 64 << 10;
const USED_INTERVAL: f64 = 3600.0;
const SCHEMA: i64 = 1;

/// An immutable body: in memory, or an open file (which stays readable when its entry is evicted).
#[derive(Clone, Debug)]
pub enum Blob {
    Memory(Bytes),
    File(Arc<File>, u64),
}

impl Blob {
    pub fn len(&self) -> u64 {
        match self {
            Blob::Memory(b) => b.len() as u64,
            Blob::File(_, len) => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// All of it. Blocks: large ones only under the memory budget (upstream::Budget), off the async threads.
    pub fn read(&self) -> io::Result<Bytes> {
        match self {
            Blob::Memory(b) => Ok(b.clone()),
            Blob::File(f, len) => {
                let mut buf = vec![0; usize::try_from(*len).map_err(io::Error::other)?];
                f.read_exact_at(&mut buf, 0)?;
                Ok(buf.into())
            }
        }
    }
}

/// A body being written: in memory up to INLINE, in a temporary file from there on.
pub struct Spool {
    dir: PathBuf,
    memory: Vec<u8>,
    file: Option<(File, PathBuf)>,
    size: u64,
}

impl Spool {
    pub fn len(&self) -> u64 {
        self.size
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }
}

impl Write for Spool {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        if self.memory.len() + chunk.len() > INLINE {
            if self.file.is_none() {
                let path = self.dir.join("tmp").join(unique());
                let file = File::options().read(true).write(true).create_new(true).open(&path)?;
                self.file = Some((file, path));
            }
            if let Some((file, _)) = &mut self.file {
                file.write_all(&self.memory)?;
                self.memory.clear();
                if chunk.len() >= INLINE {
                    file.write_all(chunk)?;
                    self.size += chunk.len() as u64;
                    return Ok(chunk.len());
                }
            }
        }
        self.memory.extend_from_slice(chunk);
        self.size += chunk.len() as u64;
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some((file, _)) = &mut self.file {
            file.write_all(&self.memory)?;
            self.memory.clear();
        }
        Ok(())
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        if let Some((_, path)) = &self.file {
            let _ = fs::remove_file(path); // gone already if it was stored
        }
    }
}

/// A file name no other entry has: the process start and a counter.
fn unique() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    format!("{t:x}-{:x}", NEXT.fetch_add(1, Ordering::Relaxed))
}

#[derive(Clone, Debug)]
pub struct Document {
    pub body: Blob,
    pub expires: f64,
    pub etag: Option<String>,
    pub url: Option<String>, // where it came from
}

/// Every method blocks for one small query, except put(), which also syncs a large body to disk.
pub struct Documents {
    dir: PathBuf,
    max: u64,
    index: Mutex<Index>,
}

struct Index {
    conn: Connection,
    size: u64,
}

fn sql(e: rusqlite::Error) -> io::Error {
    io::Error::other(e)
}

impl Documents {
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<Self> {
        for d in ["files", "tmp"] {
            fs::create_dir_all(dir.join(d))?;
        }
        let path = dir.join("index.db");
        let conn = match open_index(&path) {
            Ok(c) => c,
            Err(e) => {
                log::warning(
                    "documents",
                    "metadata store unreadable; starting an empty one",
                    json!({"error": e.to_string()}),
                );
                for suffix in ["", "-wal", "-shm"] {
                    let _ = fs::remove_file(dir.join(format!("index.db{suffix}")));
                }
                open_index(&path).map_err(sql)?
            }
        };
        // Files a crash left behind.
        for entry in fs::read_dir(dir.join("tmp"))?.flatten() {
            let _ = fs::remove_file(entry.path());
        }
        {
            let mut known = conn.prepare("SELECT 1 FROM documents WHERE file = ?").map_err(sql)?;
            for entry in fs::read_dir(dir.join("files"))?.flatten() {
                if !known.exists([entry.file_name().to_string_lossy()]).map_err(sql)? {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        let size = conn.query_row("SELECT coalesce(sum(size), 0) FROM documents", [], |r| r.get(0)).map_err(sql)?;
        Ok(Documents { dir: dir.to_owned(), max: max_bytes, index: Mutex::new(Index { conn, size }) })
    }

    pub fn spool(&self) -> Spool {
        Spool { dir: self.dir.clone(), memory: vec![], file: None, size: 0 }
    }

    /// The stored document, fresh or not: compare "expires".
    pub fn get(&self, key: &str, now: f64) -> Option<Document> {
        let ix = lock(&self.index);
        let found = ix
            .conn
            .prepare_cached("SELECT body, file, size, expires, etag, url, used FROM documents WHERE key = ?")
            .and_then(|mut stmt| {
                stmt.query_row([key], |r| {
                    let body: Option<Vec<u8>> = r.get(0)?;
                    let file: Option<String> = r.get(1)?;
                    let doc = Document {
                        body: Blob::Memory(body.unwrap_or_default().into()),
                        expires: r.get(3)?,
                        etag: r.get(4)?,
                        url: r.get(5)?,
                    };
                    Ok((doc, file, r.get::<_, u64>(2)?, r.get::<_, f64>(6)?))
                })
                .optional()
            });
        let (mut doc, file, size, used) = match found {
            Ok(row) => row?,
            Err(e) => {
                log::warning("documents", "metadata store read failed", json!({"error": e.to_string()}));
                return None;
            }
        };
        if let Some(name) = file {
            let f = File::open(self.dir.join("files").join(name)).ok()?;
            if f.metadata().ok()?.len() != size {
                return None;
            }
            doc.body = Blob::File(Arc::new(f), size);
        }
        if now - used > USED_INTERVAL {
            let _ = ix.conn.execute("UPDATE documents SET used = ? WHERE key = ?", params![now, key]);
        }
        Some(doc)
    }

    /// Store a spooled body and return it, readable without the store. "keep_until" is when it may be deleted.
    pub fn put(
        &self,
        key: &str,
        mut spool: Spool,
        now: f64,
        (expires, keep_until): (f64, f64),
        (etag, url): (Option<&str>, Option<&str>),
    ) -> io::Result<Blob> {
        spool.flush()?;
        let size = spool.size;
        let mut name = None;
        let blob = match spool.file.take() {
            None => Blob::Memory(std::mem::take(&mut spool.memory).into()),
            Some((file, path)) => {
                let n = unique();
                // Synced before it is renamed, so a power loss can't leave a file of the right size with other bytes.
                let moved = file.sync_data().and_then(|()| fs::rename(&path, self.dir.join("files").join(&n)));
                if let Err(e) = moved {
                    let _ = fs::remove_file(&path);
                    return Err(e);
                }
                name = Some(n);
                Blob::File(Arc::new(file), size)
            }
        };
        let inline = match &blob {
            Blob::Memory(b) => Some(&b[..]),
            Blob::File(..) => None,
        };
        let mut ix = lock(&self.index);
        let old = self.remove(&mut ix, "key = ?", key);
        let stored = ix.conn.prepare_cached(
            "INSERT INTO documents (key, body, file, size, expires, keep_until, etag, url, used) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        );
        let stored =
            stored.and_then(|mut s| s.execute(params![key, inline, name, size, expires, keep_until, etag, url, now]));
        if let Err(e) = old.and(stored) {
            // The body itself is fine: serve it, unstored.
            log::warning("documents", "metadata store write failed", json!({"error": e.to_string()}));
            if let Some(n) = name {
                let _ = fs::remove_file(self.dir.join("files").join(n));
            }
            return Ok(blob);
        }
        ix.size += size;
        if ix.size > self.max
            && let Err(e) = self.shrink(&mut ix, now)
        {
            log::warning("documents", "metadata store eviction failed", json!({"error": e.to_string()}));
        }
        Ok(blob)
    }

    /// Revalidated upstream: the document is good until "expires" again.
    pub fn touch(&self, key: &str, expires: f64, keep_until: f64) {
        let ix = lock(&self.index);
        let done = ix.conn.execute(
            "UPDATE documents SET expires = ?, keep_until = ? WHERE key = ?",
            params![expires, keep_until, key],
        );
        if let Err(e) = done {
            log::warning("documents", "metadata store write failed", json!({"error": e.to_string()}));
        }
    }

    fn remove(&self, ix: &mut Index, condition: &str, param: impl rusqlite::ToSql) -> rusqlite::Result<()> {
        let mut stmt =
            ix.conn.prepare_cached(&format!("DELETE FROM documents WHERE {condition} RETURNING file, size"))?;
        let gone: Vec<(Option<String>, u64)> =
            stmt.query_map([param], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        drop(stmt);
        for (file, size) in gone {
            ix.size = ix.size.saturating_sub(size);
            if let Some(f) = file {
                let _ = fs::remove_file(self.dir.join("files").join(f));
            }
        }
        Ok(())
    }

    /// Drop what has passed "keep_until", then the least recently used, down to 90% of the ceiling.
    fn shrink(&self, ix: &mut Index, now: f64) -> rusqlite::Result<()> {
        self.remove(ix, "keep_until < ?", now)?;
        while ix.size > self.max / 10 * 9 {
            let before = ix.size;
            self.remove(ix, "key IN (SELECT key FROM documents ORDER BY used LIMIT ?)", 20)?;
            if ix.size == before {
                break;
            }
        }
        Ok(())
    }
}

fn open_index(path: &Path) -> rusqlite::Result<Connection> {
    let conn = crate::db::connect(path, false)?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version != SCHEMA {
        conn.execute_batch(
            "DROP TABLE IF EXISTS documents;
             CREATE TABLE documents (
                 key        TEXT    PRIMARY KEY,
                 body       BLOB,              -- small ones; the others have a file
                 file       TEXT,
                 size       INTEGER NOT NULL,
                 expires    REAL    NOT NULL,
                 keep_until REAL    NOT NULL,
                 etag       TEXT,
                 url        TEXT,
                 used       REAL    NOT NULL
             ) STRICT;
             CREATE INDEX documents_used ON documents (used);
             CREATE INDEX documents_keep ON documents (keep_until);
             CREATE INDEX documents_file ON documents (file);",
        )?;
        conn.pragma_update(None, "user_version", SCHEMA)?;
    }
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    fn put(d: &Documents, key: &str, body: &[u8], now: f64) -> Blob {
        let mut s = d.spool();
        for piece in body.chunks(10_000) {
            s.write_all(piece).unwrap();
        }
        assert_eq!(s.len(), body.len() as u64);
        d.put(key, s, now, (now + 10.0, now + 100.0), (Some("e"), None)).unwrap()
    }

    fn files(dir: &TempDir) -> usize {
        fs::read_dir(dir.path().join("files")).unwrap().count() + fs::read_dir(dir.path().join("tmp")).unwrap().count()
    }

    #[test]
    fn small_and_large_round_trip_and_survive_a_restart() {
        let dir = TempDir::new();
        let large: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        {
            let d = Documents::open(dir.path(), 1 << 20).unwrap();
            assert!(matches!(put(&d, "small", b"abc", 1.0), Blob::Memory(_)));
            assert!(matches!(put(&d, "large", &large, 1.0), Blob::File(..)));
            put(&d, "large", &large, 2.0); // replaces: one file
            drop(d.spool());
        }
        fs::write(dir.path().join("files/orphan"), "x").unwrap();
        fs::write(dir.path().join("tmp/partial"), "x").unwrap();
        let d = Documents::open(dir.path(), 1 << 20).unwrap();
        assert_eq!(files(&dir), 1);
        assert_eq!(d.get("small", 3.0).unwrap().body.read().unwrap(), &b"abc"[..]);
        let doc = d.get("large", 3.0).unwrap();
        assert_eq!((doc.body.read().unwrap(), doc.expires, doc.etag.as_deref()), (large.into(), 12.0, Some("e")));
        d.touch("large", 50.0, 60.0);
        assert_eq!(d.get("large", 3.0).unwrap().expires, 50.0);
        assert!(d.get("nope", 3.0).is_none());
    }

    #[test]
    fn stays_under_its_ceiling() {
        let dir = TempDir::new();
        let d = Documents::open(dir.path(), 1_000_000).unwrap();
        let body = vec![7; 100_000];
        let first = put(&d, "0", &body, 0.0);
        for i in 1..40 {
            put(&d, &i.to_string(), &body, f64::from(i));
        }
        assert!(files(&dir) <= 10);
        assert!(d.get("39", 40.0).is_some() && d.get("0", 40.0).is_none());
        assert_eq!(first.read().unwrap().len(), body.len()); // evicted, still readable by whoever has it open
    }

    #[test]
    fn a_broken_index_is_replaced() {
        let dir = TempDir::new();
        fs::write(dir.path().join("index.db"), vec![b'x'; 5000]).unwrap();
        let d = Documents::open(dir.path(), 1000).unwrap();
        put(&d, "a", b"1", 1.0);
        assert!(d.get("a", 1.0).is_some());
    }
}
