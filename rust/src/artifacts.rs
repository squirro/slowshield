//! Serving artifacts: from the verified cache, or streamed from upstream while being checked and cached. Mirrors
//! src/slowshield/ecosystems/artifacts.py and src/slowshield/cache/artifacts.py.
//!
//! The last chunk of a download is held back until every digest has been checked, so nobody ever receives a complete
//! tampered file: on a mismatch the connection breaks before the announced length is reached.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use hyper::header::{self, HeaderMap, HeaderName};
use hyper::{Response, StatusCode};
use rusqlite::{OptionalExtension, params};
use serde_json::json;
use tokio::sync::{mpsc, oneshot};
use tokio::task::spawn_blocking;

use crate::clock::Clock;
use crate::db::Database;
use crate::integrity::{Expected, Outcome, Verifier, hex, unhex32};
use crate::recorder::{Event, Recorder};
use crate::upstream::{Upstream, UpstreamError};
use crate::web::{self, Body, Range, Reply};
use crate::{Eco, lock, log};

const IMMUTABLE: &str = "public, max-age=86400";
const CACHE: HeaderName = HeaderName::from_static("x-slowshield-cache");
/// Fingerprints imported from the first Rust version may be an error page's.
const LEGACY_DIGEST: &str = "legacy-import";
const TOUCH_INTERVAL: f64 = 3600.0;

#[derive(Clone, Debug)]
pub struct Wanted {
    pub eco: Eco,
    /// What identifies the file for good, e.g. "/packages/aa/bb/<hash>/f.whl".
    pub key: String,
    pub package: String,
    pub version: Option<String>,
    pub filename: String,
    pub url: String,
    pub expected: Expected,
    pub content_type: &'static str,
    pub published: Option<f64>,
}

impl Wanted {
    fn registry_digest(&self) -> Option<String> {
        self.expected.sha256.clone().or_else(|| self.expected.sha512.as_ref().map(|d| hex(d)))
    }
}

/// What was recorded when the file was first served.
struct Record {
    sha256: Option<String>,
    size: Option<u64>,
    tampered: bool,
    upstream_digest: Option<String>,
}

impl Record {
    fn legacy(&self) -> bool {
        self.upstream_digest.as_deref() == Some(LEGACY_DIGEST)
    }

    /// How the registry's digest differs from the one it stated at first. A path names one file for good, so a new
    /// digest means it changed upstream, whether a verified copy is cached or not.
    fn digest_changed(&self, now: Option<&str>) -> Option<String> {
        let (now, before) = (now?, self.upstream_digest.as_deref()?);
        if self.legacy() || now.len() != before.len() || now.eq_ignore_ascii_case(before) {
            return None;
        }
        let short = |d: &str| d.chars().take(16).collect::<String>();
        Some(format!("the registry's digest is now {}…, not {}… as when first served", short(now), short(before)))
    }
}

pub struct Artifacts {
    db: Arc<Database>,
    clock: Arc<Clock>,
    recorder: Arc<Recorder>,
    upstream: Arc<Upstream>,
    root: Option<PathBuf>, // None: the cache is off
    touched: Mutex<HashMap<String, f64>>,
}

/// A download's copy for the cache, deleted unless it is committed.
struct Tee {
    file: Option<File>,
    path: PathBuf,
}

impl Tee {
    fn write(&mut self, chunk: &[u8]) {
        if let Some(f) = &mut self.file
            && let Err(e) = f.write_all(chunk)
        {
            log::warning(
                "artifacts",
                "cannot write to the artifact cache; streaming only",
                json!({"error": e.to_string()}),
            );
            self.file = None;
        }
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path); // gone already if it was committed
    }
}

impl Artifacts {
    pub fn new(
        db: Arc<Database>,
        clock: Arc<Clock>,
        recorder: Arc<Recorder>,
        upstream: Arc<Upstream>,
        root: Option<PathBuf>,
    ) -> io::Result<Self> {
        if let Some(r) = &root {
            for d in ["objects", "tmp", "trash"] {
                fs::create_dir_all(r.join(d))?;
            }
            for entry in fs::read_dir(r.join("tmp"))?.flatten() {
                let _ = fs::remove_file(entry.path()); // downloads a crash cut short
            }
        }
        Ok(Artifacts { db, clock, recorder, upstream, root, touched: Mutex::default() })
    }

    pub async fn serve(self: &Arc<Self>, mut want: Wanted, head: bool, headers: &HeaderMap, ip: IpAddr) -> Reply {
        let rec = match self.record(&want) {
            Ok(r) => r,
            Err(e) => {
                log::error("artifacts", "artifact lookup failed", json!({"error": e.to_string()}));
                return web::error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", json!({}));
            }
        };
        let sha256 = rec.as_ref().and_then(|r| r.sha256.clone());
        want.expected.tofu_sha256.clone_from(&sha256);
        if let Some(rec) = &rec {
            if rec.tampered {
                self.recorder.decision(want.eco, "artifact", "tampered");
                return tampered(&want);
            }
            if sha256.is_some()
                && let Some(changed) = rec.digest_changed(want.registry_digest().as_deref())
            {
                self.record_tampering(&want, None, ip, vec![changed]).await;
                return tampered(&want);
            }
        }
        if let Some(sha) = &sha256
            && let Some((file, size, content_type)) = self.cached(sha)
        {
            self.recorder.decision(want.eco, "artifact", "served");
            if !head {
                self.recorder.download(want.eco, &want.package, want.version.as_deref(), size, true);
            }
            return from_cache(sha, file, size, content_type.as_deref().unwrap_or(want.content_type), head, headers);
        }
        if head {
            let mut r = streamed(want.content_type, Body::empty());
            if let Some(size) = want.expected.size.or(rec.as_ref().and_then(|r| r.size)) {
                web::set(&mut r, header::CONTENT_LENGTH, &size.to_string());
            }
            return r;
        }
        self.download(want, rec, ip).await
    }

    fn record(&self, want: &Wanted) -> rusqlite::Result<Option<Record>> {
        self.db.one(
            "SELECT sha256, size, tampered, upstream_digest FROM artifacts WHERE ecosystem = ? AND path = ?",
            params![want.eco.id(), want.key],
            |r| {
                Ok(Record {
                    sha256: r.get::<_, Option<String>>(0)?.filter(|s| !s.is_empty()),
                    size: r.get(1)?,
                    tampered: r.get(2)?,
                    upstream_digest: r.get(3)?,
                })
            },
        )
    }

    // ---- the cache -----------------------------------------------------------------------------------------------

    fn object(root: &Path, sha256: &str) -> Option<PathBuf> {
        // Nothing but a digest in lower case ever becomes a path.
        unhex32(sha256).filter(|d| hex(d) == sha256)?;
        Some(root.join("objects").join(&sha256[..2]).join(&sha256[2..4]).join(sha256))
    }

    fn cached(&self, sha256: &str) -> Option<(File, u64, Option<String>)> {
        let path = Self::object(self.root.as_ref()?, sha256)?;
        let file = File::open(path).ok()?;
        let size = file.metadata().ok()?.len();
        let content_type = self
            .db
            .one("SELECT content_type FROM cache_entries WHERE sha256 = ?", [sha256], |r| r.get::<_, Option<String>>(0))
            .ok()??;
        let now = self.clock.now();
        let mut touched = lock(&self.touched);
        if now - touched.get(sha256).copied().unwrap_or(0.0) >= TOUCH_INTERVAL {
            if touched.len() >= 20_000 {
                touched.clear();
            }
            touched.insert(sha256.to_owned(), now);
            let sha = sha256.to_owned();
            self.db.enqueue(move |c| {
                c.execute("UPDATE cache_entries SET last_access = ? WHERE sha256 = ?", params![now, sha]).map(drop)
            });
        }
        Some((file, size, content_type))
    }

    fn tee(&self) -> Option<Tee> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = self.root.as_ref()?.join("tmp").join(format!("{}.part", NEXT.fetch_add(1, Ordering::Relaxed)));
        match File::create(&path) {
            Ok(f) => Some(Tee { file: Some(f), path }),
            Err(e) => {
                log::warning(
                    "artifacts",
                    "the artifact cache isn't writable; streaming only",
                    json!({"error": e.to_string()}),
                );
                None
            }
        }
    }

    /// Keep a verified body: synced, renamed into place, then indexed. Best effort.
    async fn commit(&self, mut tee: Tee, outcome: &Outcome, content_type: &'static str) {
        let (Some(root), Some(file)) = (&self.root, tee.file.take()) else {
            return;
        };
        let Some(object) = Self::object(root, &outcome.sha256) else {
            return;
        };
        let moved = spawn_blocking(move || {
            file.sync_all()?;
            if let Some(dir) = object.parent() {
                fs::create_dir_all(dir)?;
            }
            fs::rename(&tee.path, object)
        });
        if let Err(e) = moved.await.map_err(io::Error::other).flatten() {
            log::warning("artifacts", "could not keep an artifact in the cache", json!({"error": e.to_string()}));
            return;
        }
        let (sha, size, now) = (outcome.sha256.clone(), outcome.size, self.clock.now());
        self.db.enqueue(move |c| {
            c.execute(
                "INSERT INTO cache_entries (sha256, size, content_type, created, last_access, verified) \
                 VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (sha256) DO UPDATE SET last_access = excluded.last_access",
                params![sha, size, content_type, now, now, now],
            )
            .map(drop)
        });
    }

    // ---- downloads -----------------------------------------------------------------------------------------------

    async fn download(self: &Arc<Self>, mut want: Wanted, rec: Option<Record>, ip: IpAddr) -> Reply {
        let failed = |detail: &str| {
            self.recorder.decision(want.eco, "artifact", "upstream_error");
            web::upstream_error(detail)
        };
        let resp = match self.upstream.stream(&want.url).await {
            Ok(r) => r,
            Err(e) => return failed(e.detail()),
        };
        match resp.status().as_u16() {
            200..=299 => {}
            404 | 410 => {
                self.recorder.decision(want.eco, "artifact", "not_found");
                return web::not_found();
            }
            status => return failed(&format!("upstream returned {status}")),
        }
        want.expected.size = want.expected.size.or(resp.content_length());
        let (size, content_type) = (want.expected.size, want.content_type);

        let (first_tx, first_rx) = oneshot::channel();
        let (tx, rx) = mpsc::channel(1);
        let client = Client { first: Some(first_tx), rest: tx };
        let server = self.clone();
        tokio::spawn(async move { server.pump(want, rec, ip, resp, client).await });
        match first_rx.await {
            Ok(First::Chunk(chunk)) => {
                let mut r = streamed(content_type, Body::Stream(chunk, rx));
                if let Some(size) = size {
                    web::set(&mut r, header::CONTENT_LENGTH, &size.to_string());
                }
                r
            }
            Ok(First::Refused(r)) => *r,
            Err(_) => web::error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", json!({})),
        }
    }

    /// Runs on its own, one per download: upstream to client, checked on the way. Ends early if the client goes away.
    async fn pump(
        &self,
        want: Wanted,
        rec: Option<Record>,
        ip: IpAddr,
        mut resp: reqwest::Response,
        mut client: Client,
    ) {
        let mut verifier = Verifier::new(want.expected.clone());
        let mut tee = self.tee();
        let mut held: Option<Bytes> = None;
        loop {
            let chunk = match resp.chunk().await {
                Ok(Some(c)) if c.is_empty() => continue,
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(e) => {
                    self.recorder.decision(want.eco, "artifact", "upstream_error");
                    return client.refuse(web::upstream_error(UpstreamError::from(e).detail())).await;
                }
            };
            verifier.update(&chunk);
            if let Some(t) = &mut tee {
                t.write(&chunk);
            }
            if want.expected.size.is_some_and(|s| verifier.size() > s) {
                break; // longer than it may be: finish() reports it
            }
            if let Some(ready) = held.replace(chunk)
                && !client.send(Some(ready)).await
            {
                return;
            }
        }
        let outcome = verifier.finish();
        if let Err(refusal) = self.verdict(&want, rec.as_ref(), &outcome, ip).await {
            return client.refuse(refusal).await;
        }
        if client.send(held).await {
            let version = want.version.as_deref();
            self.recorder.decision(want.eco, "artifact", "served");
            self.recorder.download(want.eco, &want.package, version, outcome.size, false);
        }
        drop(client); // ends the response; the rest is ours
        if let Some(t) = tee {
            self.commit(t, &outcome, want.content_type).await;
        }
    }

    /// Whether the complete body may be released. Whatever can't be checked or recorded is refused.
    async fn verdict(&self, want: &Wanted, rec: Option<&Record>, out: &Outcome, ip: IpAddr) -> Result<(), Reply> {
        let unrecorded = |e: String| {
            log::error("artifacts", "could not record an artifact", json!({"artifact": want.key, "error": e}));
            web::error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", json!({}))
        };
        if out.tofu_mismatch {
            let e = &want.expected;
            let verified =
                out.problems.is_empty() && (e.sha256.is_some() || e.sha512.is_some() || e.blake2b_256.is_some());
            if !(verified && rec.is_some_and(Record::legacy)) {
                self.record_tampering(want, Some(&out.sha256), ip, out.problems.clone()).await;
                return Err(tampered(want));
            }
            return self.replace_fingerprint(want, out).await.map_err(unrecorded);
        }
        if !out.problems.is_empty() {
            self.recorder.decision(want.eco, "artifact", "integrity_mismatch");
            self.recorder.event(Event {
                kind: "integrity_mismatch",
                eco: want.eco,
                package: &want.package,
                version: want.version.as_deref(),
                ip,
                details: json!({"artifact": want.key, "observed_sha256": out.sha256, "problems": out.problems}),
            });
            let fields = json!({"artifact": want.key, "detail": out.problems.join("; ")});
            return Err(web::error(StatusCode::BAD_GATEWAY, "integrity_mismatch", fields));
        }
        let stored = self.remember(want, out).await.map_err(unrecorded)?;
        if stored.as_ref().is_some_and(|s| *s != out.sha256) {
            // Another request stored different bytes for the same file a moment ago.
            let mut want = want.clone();
            want.expected.tofu_sha256 = stored;
            let problems = vec!["concurrent first fetch saw different bytes".to_owned()];
            self.record_tampering(&want, Some(&out.sha256), ip, problems).await;
            return Err(tampered(&want));
        }
        Ok(())
    }

    /// Record the fingerprint of the first download, or keep the one on record; returns what is on record now. (An
    /// operator clears a tamper flag by clearing sha256.)
    async fn remember(&self, want: &Wanted, out: &Outcome) -> Result<Option<String>, String> {
        let (want, sha, size, now) = (want.clone(), out.sha256.clone(), out.size, self.clock.now());
        self.db
            .write(move |c| {
                c.execute(
                    "INSERT INTO artifacts (ecosystem, path, package, version, filename, sha256, upstream_digest, size, \
                     first_seen, last_seen, published) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT (ecosystem, path) DO UPDATE SET last_seen = excluded.last_seen, \
                     sha256 = coalesce(artifacts.sha256, excluded.sha256), size = coalesce(artifacts.size, excluded.size), \
                     upstream_digest = CASE WHEN artifacts.sha256 IS NULL \
                     THEN coalesce(excluded.upstream_digest, artifacts.upstream_digest) \
                     ELSE coalesce(artifacts.upstream_digest, excluded.upstream_digest) END, \
                     published = coalesce(artifacts.published, excluded.published)",
                    params![
                        want.eco.id(),
                        want.key,
                        want.package,
                        want.version,
                        want.filename,
                        sha,
                        want.registry_digest(),
                        size,
                        now,
                        now,
                        want.published
                    ],
                )?;
                c.query_row(
                    "SELECT sha256 FROM artifacts WHERE ecosystem = ? AND path = ?",
                    params![want.eco.id(), want.key],
                    |r| r.get(0),
                )
                .optional()
                .map(Option::flatten)
            })
            .await
    }

    async fn replace_fingerprint(&self, want: &Wanted, out: &Outcome) -> Result<(), String> {
        log::warning(
            "artifacts",
            "replacing imported legacy checksum that disagrees with the registry digest",
            json!({"artifact": want.key, "previous_sha256": want.expected.tofu_sha256, "sha256": out.sha256}),
        );
        let (want, sha, size) = (want.clone(), out.sha256.clone(), out.size);
        self.db
            .write(move |c| {
                c.execute(
                    "UPDATE artifacts SET sha256 = ?, upstream_digest = ?, size = ? WHERE ecosystem = ? AND path = ?",
                    params![sha, want.registry_digest(), size, want.eco.id(), want.key],
                )
                .map(drop)
            })
            .await
    }

    async fn record_tampering(&self, want: &Wanted, observed: Option<&str>, ip: IpAddr, problems: Vec<String>) {
        let (eco, key, now) = (want.eco, want.key.clone(), self.clock.now());
        let flagged = self.db.write(move |c| {
            c.execute(
                "UPDATE artifacts SET tampered = 1, last_seen = ? WHERE ecosystem = ? AND path = ?",
                params![now, eco.id(), key],
            )
            .map(drop)
        });
        if let Err(e) = flagged.await {
            log::error("artifacts", "could not flag a tampered artifact", json!({"artifact": want.key, "error": e}));
        }
        self.recorder.decision(want.eco, "artifact", "tampered");
        self.recorder.event(Event {
            kind: "tampered",
            eco: want.eco,
            package: &want.package,
            version: want.version.as_deref(),
            ip,
            details: json!({
                "artifact": want.key,
                "stored_sha256": want.expected.tofu_sha256,
                "observed_sha256": observed,
                "problems": problems,
            }),
        });
    }
}

/// The client's side of a download. The first message decides the response's status.
struct Client {
    first: Option<oneshot::Sender<First>>,
    rest: mpsc::Sender<io::Result<Bytes>>,
}

enum First {
    Chunk(Option<Bytes>), // None: an empty file
    Refused(Box<Reply>),
}

impl Client {
    /// False if the client went away.
    async fn send(&mut self, chunk: Option<Bytes>) -> bool {
        match (self.first.take(), chunk) {
            (Some(first), chunk) => first.send(First::Chunk(chunk)).is_ok(),
            (None, Some(chunk)) => self.rest.send(Ok(chunk)).await.is_ok(),
            (None, None) => true,
        }
    }

    /// An error response if nothing was sent yet (small files arrive in one chunk), else a broken connection.
    async fn refuse(mut self, response: Reply) {
        match self.first.take() {
            Some(first) => drop(first.send(First::Refused(Box::new(response)))),
            None => drop(self.rest.send(Err(io::Error::other("refused"))).await),
        }
    }
}

fn tampered(want: &Wanted) -> Reply {
    web::error(
        StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
        "tamper_detected",
        json!({
            "artifact": want.key,
            "stored_sha256": want.expected.tofu_sha256,
            "detail": "this artifact changed upstream after it was first served; see the security events page",
        }),
    )
}

fn streamed(content_type: &str, body: Body) -> Reply {
    let mut r = Response::new(body);
    web::set(&mut r, header::CONTENT_TYPE, content_type);
    web::set(&mut r, header::CACHE_CONTROL, IMMUTABLE);
    web::set(&mut r, CACHE, "miss");
    r
}

fn from_cache(sha: &str, file: File, size: u64, content_type: &str, head: bool, headers: &HeaderMap) -> Reply {
    let etag = format!("\"{sha}\"");
    let (status, offset, len) = match web::range(headers, &etag, size) {
        Range::Whole => (StatusCode::OK, 0, size),
        Range::Part(offset, len) => (StatusCode::PARTIAL_CONTENT, offset, len),
        Range::Unsatisfiable => {
            let of = format!("bytes */{size}");
            return web::reply(StatusCode::RANGE_NOT_SATISFIABLE, Body::empty(), &[(header::CONTENT_RANGE, &of)]);
        }
    };
    let body = if head { Body::empty() } else { Body::file(Arc::new(file), offset, len) };
    let mut r = web::reply(
        status,
        body,
        &[
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, IMMUTABLE),
            (header::ETAG, &etag),
            (header::ACCEPT_RANGES, "bytes"),
            (header::CONTENT_LENGTH, &len.to_string()),
            (CACHE, "hit"),
        ],
    );
    if status == StatusCode::PARTIAL_CONTENT {
        web::set(&mut r, header::CONTENT_RANGE, &format!("bytes {offset}-{}/{size}", offset + len - 1));
    }
    r
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use http_body_util::BodyExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::testing::TempDir;

    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    const GOOD: [&[u8]; 3] = [b"first piece, ", b"second piece, ", b"last piece"];
    const EVIL: [&[u8]; 3] = [b"first piece, ", b"second piece, ", b"evil piece"];

    /// A registry that sends the pieces one by one, with "announced" as the length.
    async fn registry(pieces: Vec<&'static [u8]>, announced: Option<usize>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/f.whl", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut request = [0; 4096];
                let _ = s.read(&mut request).await;
                let length = announced.map_or(String::new(), |n| format!("Content-Length: {n}\r\n"));
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\n{length}Connection: close\r\n\r\n").as_bytes()).await;
                for p in &pieces {
                    let _ = s.write_all(p).await;
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            }
        });
        url
    }

    struct Setup {
        dir: TempDir,
        db: Arc<Database>,
        recorder: Arc<Recorder>,
    }

    impl Setup {
        fn new() -> Self {
            let dir = TempDir::new();
            let db = Arc::new(Database::open(&dir.path().join("t.db")).unwrap());
            let recorder = Arc::new(Recorder::new(db.clone(), Arc::default(), true));
            Setup { dir, db, recorder }
        }

        async fn get(&self, pieces: &[&'static [u8]; 3], expected: Expected) -> Reply {
            self.get_as(pieces.to_vec(), Some(pieces.concat().len()), expected).await
        }

        async fn get_as(&self, pieces: Vec<&'static [u8]>, announced: Option<usize>, expected: Expected) -> Reply {
            let url = registry(pieces, announced).await;
            let upstream = Arc::new(Upstream::new([&url].into_iter()).unwrap());
            let root = Some(self.dir.path().join("cache"));
            let a = Artifacts::new(self.db.clone(), Arc::default(), self.recorder.clone(), upstream, root).unwrap();
            let want = Wanted {
                eco: Eco::Pypi,
                key: "/packages/f.whl".into(),
                package: "f".into(),
                version: Some("1.0".into()),
                filename: "f.whl".into(),
                url,
                expected,
                content_type: "application/octet-stream",
                published: None,
            };
            Arc::new(a).serve(want, false, &HeaderMap::new(), IP).await
        }

        async fn count(&self, sql: &str) -> i64 {
            tokio::time::sleep(Duration::from_millis(100)).await; // the download task's last steps
            self.recorder.flush();
            self.db.write(|_| Ok(())).await.unwrap();
            self.db.one(sql, [], |r| r.get(0)).unwrap().unwrap()
        }

        fn partial_files(&self) -> usize {
            fs::read_dir(self.dir.path().join("cache/tmp")).unwrap().count()
        }
    }

    /// What arrived, and whether the body ended as it should.
    async fn read(reply: Reply) -> (Vec<u8>, bool) {
        let (mut got, mut body) = (vec![], reply.into_body());
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(f) => got.extend_from_slice(&f.into_data().unwrap()),
                Err(_) => return (got, false),
            }
        }
        (got, true)
    }

    fn sha256(pieces: &[&[u8]]) -> Expected {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &pieces.concat());
        Expected { sha256: Some(hex(digest.as_ref())), ..Default::default() }
    }

    #[tokio::test]
    async fn miss_then_hit() {
        let s = Setup::new();
        let r = s.get(&GOOD, sha256(&GOOD)).await;
        assert_eq!(r.headers()["x-slowshield-cache"], "miss");
        assert_eq!(read(r).await, (GOOD.concat(), true));
        assert_eq!(s.count("SELECT count(*) FROM cache_entries").await, 1);
        let r = s.get(&EVIL, sha256(&GOOD)).await; // from the cache: the registry isn't asked
        assert_eq!(r.headers()["x-slowshield-cache"], "hit");
        assert_eq!(read(r).await, (GOOD.concat(), true));
        assert_eq!(s.count("SELECT serves FROM packages").await, 2);
        assert_eq!(s.partial_files(), 0);
    }

    #[tokio::test]
    async fn a_mismatch_breaks_the_stream_before_the_last_piece() {
        let s = Setup::new();
        let (got, complete) = read(s.get(&EVIL, sha256(&GOOD)).await).await;
        assert!(!complete && EVIL[..2].concat().starts_with(&got) && !got.is_empty(), "{got:?}");
        assert_eq!(s.count("SELECT count(*) FROM events WHERE type = 'integrity_mismatch'").await, 1);
        assert_eq!(s.count("SELECT count(*) FROM artifacts").await, 0);
        assert_eq!(s.count("SELECT count(*) FROM cache_entries").await, 0);
        assert_eq!(s.partial_files(), 0);
    }

    #[tokio::test]
    async fn changed_bytes_are_tampering_for_good() {
        let s = Setup::new();
        assert!(read(s.get(&GOOD, Expected::default()).await).await.1);
        assert_eq!(s.count("SELECT count(*) FROM cache_entries").await, 1);
        fs::remove_dir_all(s.dir.path().join("cache/objects")).unwrap();
        let (got, complete) = read(s.get(&EVIL, Expected::default()).await).await;
        assert!(!complete && !got.ends_with(EVIL[2]));
        assert_eq!(s.count("SELECT tampered FROM artifacts").await, 1);
        assert_eq!(s.get(&GOOD, Expected::default()).await.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
    }

    #[tokio::test]
    async fn a_new_registry_digest_is_tampering_even_with_a_cached_copy() {
        let s = Setup::new();
        assert!(read(s.get(&GOOD, sha256(&GOOD)).await).await.1);
        assert_eq!(s.count("SELECT count(*) FROM cache_entries").await, 1);
        assert_eq!(s.get(&EVIL, sha256(&EVIL)).await.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert_eq!(s.count("SELECT tampered FROM artifacts").await, 1);
    }

    #[tokio::test]
    async fn too_long_or_cut_short_is_never_complete() {
        for (pieces, announced, size) in [(GOOD.to_vec(), None, Some(20)), (GOOD[..2].to_vec(), Some(37), None)] {
            let s = Setup::new();
            let reply = s.get_as(pieces, announced, Expected { size, ..Default::default() }).await;
            // Caught before anything was sent, an error response; after that, a broken connection.
            assert!(reply.status() == StatusCode::BAD_GATEWAY || !read(reply).await.1);
            assert_eq!(s.count("SELECT count(*) FROM artifacts").await, 0);
            assert_eq!(s.partial_files(), 0);
        }
    }

    #[tokio::test]
    async fn a_client_that_leaves_gets_nothing_counted_or_cached() {
        let s = Setup::new();
        drop(s.get(&GOOD, sha256(&GOOD)).await);
        assert_eq!(s.count("SELECT count(*) FROM cache_entries").await, 0);
        assert_eq!(s.count("SELECT count(*) FROM downloads_hourly").await, 0);
        assert_eq!(s.partial_files(), 0);
    }

    #[test]
    fn only_digests_name_files() {
        let root = Path::new("/cache");
        assert!(Artifacts::object(root, &"ab".repeat(32)).unwrap().starts_with("/cache/objects/ab/ab"));
        for bad in ["../../etc/passwd", &"AB".repeat(32), &"ab".repeat(31), &("ab".repeat(32) + "/x"), ""] {
            assert!(Artifacts::object(root, bad).is_none());
        }
    }
}
