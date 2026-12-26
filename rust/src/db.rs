//! slowshield.db: the same file and schema as the Python version. One writer thread batches writes into transactions;
//! reads use a small pool of read-only connections.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, Params, Row};
use serde_json::json;
use tokio::sync::oneshot;

use crate::{lock, log};

macro_rules! migrations {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../../src/slowshield/db/migrations/", $name, ".sql")))),*]
    };
}

/// In order: the position is the schema version. Shared with the Python version until it is removed.
const MIGRATIONS: &[(&str, &str)] = migrations![
    "0001_initial",
    "0002_upstream_offload",
    "0003_first_listed",
    "0004_artifact_published",
    "0005_oci",
    "0006_shieldwall",
    "0007_version_reference",
    "0008_listed_reference",
    "0009_auth",
    "0010_fast_track",
    "0011_login_failures",
];

const BATCH: usize = 500;
const LINGER: Duration = Duration::from_millis(50);
const QUEUE: usize = 10_000;
const IDLE_READERS: usize = 4;

pub fn connect(path: &Path, readonly: bool) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(10))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", true)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    // Small page caches: the kernel's page cache does the real caching, and it can be reclaimed.
    conn.pragma_update(None, "cache_size", if readonly { -1000 } else { -4000 })?;
    if readonly {
        conn.pragma_update(None, "query_only", true)?;
    }
    conn.set_prepared_statement_cache_capacity(64);
    Ok(conn)
}

pub fn migrate(path: &Path) -> Result<usize, String> {
    let text = |e: rusqlite::Error| e.to_string();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let mut conn = connect(path, false).map_err(text)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Exclusive).map_err(text)?;
    let current: usize = tx.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(text)?;
    if current > MIGRATIONS.len() {
        return Err(format!("the database has schema {current}, newer than this version knows ({})", MIGRATIONS.len()));
    }
    for (name, sql) in &MIGRATIONS[current..] {
        log::info("db", "applying migration", json!({"migration": name}));
        tx.execute_batch(sql).map_err(|e| format!("migration {name}: {e}"))?;
    }
    tx.pragma_update(None, "user_version", MIGRATIONS.len()).map_err(text)?;
    tx.commit().map_err(text)?;
    Ok(MIGRATIONS.len())
}

type Finish = Box<dyn FnOnce(bool) + Send>;
/// Runs inside the batch's transaction and returns what to do once it has committed (or failed).
type Op = Box<dyn FnOnce(&Connection) -> (rusqlite::Result<()>, Finish) + Send>;

pub struct Database {
    path: PathBuf,
    readers: Mutex<Vec<Connection>>,
    queue: Mutex<Option<SyncSender<Op>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, String> {
        migrate(path)?;
        let conn = connect(path, false).map_err(|e| e.to_string())?;
        let (tx, rx) = sync_channel(QUEUE);
        let thread = std::thread::Builder::new()
            .name("db-writer".into())
            .spawn(move || writer(conn, &rx))
            .map_err(|e| e.to_string())?;
        Ok(Database {
            path: path.to_owned(),
            readers: Mutex::new(vec![]),
            queue: Mutex::new(Some(tx)),
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Everything queued so far is written before this returns.
    pub fn close(&self) {
        drop(lock(&self.queue).take());
        if let Some(t) = lock(&self.thread).take() {
            let _ = t.join();
        }
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        let idle = lock(&self.readers).pop();
        let conn = match idle {
            Some(c) => c,
            None => connect(&self.path, true)?,
        };
        let out = f(&conn);
        let mut pool = lock(&self.readers);
        if pool.len() < IDLE_READERS {
            pool.push(conn);
        }
        out
    }

    /// A lookup by key: fast enough to run on an async thread.
    pub fn one<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnOnce(&Row) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<Option<T>> {
        self.read(|c| c.prepare_cached(sql)?.query_row(params, map).optional())
    }

    pub fn all<T>(
        &self,
        sql: &str,
        params: impl Params,
        map: impl FnMut(&Row) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<Vec<T>> {
        self.read(|c| c.prepare_cached(sql)?.query_map(params, map)?.collect())
    }

    /// Queue a write nobody waits for. With the queue full (the disk can't keep up) it is dropped and logged, so memory
    /// stays bounded.
    pub fn enqueue(&self, op: impl FnOnce(&Connection) -> rusqlite::Result<()> + Send + 'static) {
        let sender = lock(&self.queue).clone();
        let op: Op = Box::new(move |c| (op(c), Box::new(|_| ())));
        if sender.is_some_and(|s| s.try_send(op).is_err()) {
            log::error("db", "write dropped: the write queue is full", json!({}));
        }
    }

    /// Run a write and wait until it is committed.
    pub async fn write<T: Send + 'static>(
        &self,
        op: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T, String> {
        let (tx, rx) = oneshot::channel();
        let sender = lock(&self.queue).clone().ok_or("the database is closed")?;
        let op: Op = Box::new(move |c| {
            let (status, value) = match op(c) {
                Ok(v) => (Ok(()), Some(v)),
                Err(e) => (Err(e), None),
            };
            let finish = move |committed: bool| {
                let _ = tx.send(value.filter(|_| committed)); // the caller may be gone; the write still counts
            };
            (status, Box::new(finish) as Finish)
        });
        tokio::task::spawn_blocking(move || sender.send(op)) // waits while the queue is full
            .await
            .map_err(|e| e.to_string())?
            .map_err(|_| "the database is closed".to_owned())?;
        rx.await.ok().flatten().ok_or_else(|| "database write failed".to_owned())
    }
}

fn writer(conn: Connection, queue: &Receiver<Op>) {
    while let Ok(first) = queue.recv() {
        let mut batch = vec![first];
        let deadline = Instant::now() + LINGER;
        while batch.len() < BATCH {
            match queue.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(op) => batch.push(op),
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
            }
        }
        flush(&conn, batch);
    }
}

/// One transaction for the batch, one savepoint per write: a failing write is undone alone.
fn flush(conn: &Connection, batch: Vec<Op>) {
    let failed = |e: rusqlite::Error| log::error("db", "database write failed", json!({"error": e.to_string()}));
    let begun = conn.execute_batch("BEGIN IMMEDIATE");
    let mut finishers = Vec::with_capacity(batch.len());
    for op in batch {
        let _ = conn.execute_batch("SAVEPOINT op");
        let (result, finish) = op(conn);
        let ok = result.is_ok();
        if let Err(e) = result {
            failed(e);
            let _ = conn.execute_batch("ROLLBACK TO op");
        }
        let _ = conn.execute_batch("RELEASE op");
        finishers.push((ok, finish));
    }
    let committed = match begun.and_then(|()| conn.execute_batch("COMMIT")) {
        Ok(()) => true,
        Err(e) => {
            failed(e);
            let _ = conn.execute_batch("ROLLBACK");
            false
        }
    };
    for (ok, finish) in finishers {
        finish(ok && committed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn writes_batch_and_a_failure_stays_alone() {
        let dir = crate::testing::TempDir::new();
        let db = Database::open(&dir.path().join("t.db")).unwrap();
        db.enqueue(|c| c.execute("INSERT INTO meta VALUES ('a', '1')", []).map(drop));
        let bad = db.write(|c| c.execute("INSERT INTO nope VALUES (1)", []).map(drop));
        let good = db.write(|c| c.execute("INSERT INTO meta VALUES ('b', '2')", []));
        let (bad, good) = tokio::join!(bad, good);
        assert!(bad.is_err());
        assert_eq!(good, Ok(1));
        let n: Option<i64> = db.one("SELECT count(*) FROM meta WHERE key IN ('a', 'b')", [], |r| r.get(0)).unwrap();
        assert_eq!(n, Some(2));
        db.close();
        assert!(db.write(|_| Ok(())).await.is_err());
        assert_eq!(migrate(&dir.path().join("t.db")), Ok(MIGRATIONS.len()));
    }
}
