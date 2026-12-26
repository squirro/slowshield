//! The running application: its shared parts, the routes, and the HTTP server.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use hyper::body::Incoming;
use hyper::header::{self, HeaderName};
use hyper::service::service_fn;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use percent_encoding::percent_decode_str;
use serde_json::json;
use tokio::net::TcpListener;

use crate::artifacts::Artifacts;
use crate::blocklist::{self, Blocklist};
use crate::clock::Clock;
use crate::config::Loaded;
use crate::db::Database;
use crate::documents::Documents;
use crate::memory::MemoryCache;
use crate::pypi::{self, Pypi};
use crate::recorder::Recorder;
use crate::upstream::{Budget, Upstream};
use crate::web::{self, Reply};
use crate::{VERSION, lock, log};

/// Memory for documents being parsed at any one time.
const PARSE_BUDGET: u64 = 48 << 20;
const FLUSH_INTERVAL: Duration = Duration::from_secs(5);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; \
                   font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const SECURITY_HEADERS: [(&str, &str); 6] = [
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("x-frame-options", "DENY"),
    ("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"),
];

pub struct App {
    pub cfg: Loaded,
    pub clock: Arc<Clock>,
    pub db: Arc<Database>,
    pub blocklist: Blocklist,
    pub recorder: Arc<Recorder>,
    pub upstream: Arc<Upstream>,
    pub documents: Documents,
    pub memory: MemoryCache,
    pub budget: Budget,
    pub artifacts: Arc<Artifacts>,
    pub pypi: Pypi,
}

impl App {
    pub async fn start(cfg: Loaded) -> Result<Arc<App>, String> {
        for w in &cfg.warnings {
            log::warning("config", w, json!({}));
        }
        let raw = &cfg.raw;
        let clock = Arc::new(Clock::default());
        let db = Arc::new(Database::open(&cfg.db_path())?);
        let wall = "SELECT 1 WHERE EXISTS (SELECT 1 FROM shieldwall_leader WHERE state = 'active') \
                    OR EXISTS (SELECT 1 FROM meta WHERE key = 'shieldwall_role' AND value <> 'standalone')";
        if db.one(wall, [], |_| Ok(())).map_err(|e| e.to_string())?.is_some() {
            return Err("this database belongs to a shield wall, which isn't in the Rust version yet: \
                        use the Python version"
                .into());
        }
        blocklist::sync_config(&db, &cfg, clock.now()).await?;
        let recorder = Arc::new(Recorder::new(db.clone(), clock.clone(), raw.record_client_ip));
        let pypi = &raw.upstreams.pypi;
        let upstream = Arc::new(Upstream::new(pypi.mirrors.iter().chain([&pypi.files_url]))?);
        let cache = raw.cache.artifacts_enabled.then(|| cfg.data_dir().join("cache"));
        let artifacts = Artifacts::new(db.clone(), clock.clone(), recorder.clone(), upstream.clone(), cache)
            .map_err(|e| format!("artifact cache: {e}"))?;
        let documents =
            Documents::open(&cfg.data_dir().join("metadata"), (raw.cache.metadata_max_mb * 1048576.0) as u64)
                .map_err(|e| format!("metadata store: {e}"))?;
        Ok(Arc::new(App {
            blocklist: Blocklist::new(db.clone()).map_err(|e| e.to_string())?,
            memory: MemoryCache::new((raw.cache.metadata_memory_mb * 1048576.0) as usize),
            budget: Budget::new(PARSE_BUDGET),
            artifacts: Arc::new(artifacts),
            pypi: Pypi::default(),
            cfg,
            clock,
            db,
            recorder,
            upstream,
            documents,
        }))
    }

    async fn respond(self: &Arc<Self>, peer: IpAddr, req: Request<Incoming>) -> Reply {
        let head = req.method() == Method::HEAD;
        let raw = req.uri().path();
        #[cfg(feature = "test-hooks")]
        if raw.starts_with("/_test/") {
            return self.test_hook(raw, req.uri().query().unwrap_or_default()).await;
        }
        let Ok(path) = percent_decode_str(raw).decode_utf8() else {
            return web::not_found();
        };
        let known = |p: &str| p == "/healthz" || p == "/readyz" || p.starts_with("/pypi/");
        if !known(&path) {
            return web::not_found();
        }
        if !head && req.method() != Method::GET {
            let mut r = web::error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", json!({}));
            web::set(&mut r, header::ALLOW, "GET, HEAD");
            return r;
        }
        match &*path {
            "/healthz" => text(StatusCode::OK, "ok"),
            "/readyz" => match self.db.one("SELECT 1", [], |_| Ok(())) {
                Ok(_) => text(StatusCode::OK, "ready"),
                Err(_) => text(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
            },
            p => match p.strip_prefix("/pypi").filter(|_| self.cfg.raw.upstreams.pypi.enabled) {
                Some(rest) => {
                    let ip = web::client_ip(peer, req.headers(), &self.cfg);
                    pypi::handle(self, rest, raw, &pypi::Client { headers: req.headers(), ip, head }).await
                }
                None => web::not_found(),
            },
        }
    }

    /// Only in test builds: set the clock, and write everything pending.
    #[cfg(feature = "test-hooks")]
    async fn test_hook(self: &Arc<Self>, path: &str, query: &str) -> Reply {
        match (path, query.parse::<f64>()) {
            ("/_test/clock", Ok(t)) => self.clock.freeze(t),
            ("/_test/flush", _) => {
                self.recorder.flush();
                if let Err(e) = self.db.write(|_| Ok(())).await {
                    return text(StatusCode::INTERNAL_SERVER_ERROR, &e);
                }
            }
            _ => return web::not_found(),
        }
        text(StatusCode::OK, "ok")
    }
}

fn text(status: StatusCode, body: &str) -> Reply {
    let headers = [(header::CONTENT_TYPE, "text/plain; charset=utf-8"), (header::CACHE_CONTROL, "no-store")];
    web::reply(status, Bytes::from(body.to_owned()), &headers)
}

fn secure(mut r: Reply) -> Reply {
    for (name, value) in SECURITY_HEADERS {
        web::set(&mut r, HeaderName::from_static(name), value);
    }
    if web::header_str(r.headers(), header::CONTENT_TYPE).is_some_and(|t| t.starts_with("text/html")) {
        web::set(&mut r, header::CONTENT_SECURITY_POLICY, CSP);
    }
    r
}

/// Serve until SIGTERM or SIGINT, then let running responses finish.
pub async fn serve(app: Arc<App>) -> Result<(), String> {
    let address = &app.cfg.raw.bind_address;
    let listener = TcpListener::bind(address).await.map_err(|e| format!("cannot listen on {address}: {e}"))?;
    log::info("server", "listening", json!({"address": address, "version": VERSION}));

    let recorder = app.recorder.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(FLUSH_INTERVAL).await;
            recorder.flush();
        }
    });

    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(60)).max_buf_size(64 << 10);
    let graceful = GracefulShutdown::new();
    let mut stop = std::pin::pin!(stop_signal());
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(a) => a,
                Err(e) => {
                    // Out of file descriptors, most likely: wait for some to come back.
                    log::warning("server", "cannot accept a connection", json!({"error": e.to_string()}));
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut stop => break,
        };
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        let service = service_fn(move |req| answer(app.clone(), peer, req));
        let connection = graceful.watch(http.serve_connection(TokioIo::new(stream), service));
        tokio::spawn(connection); // an error here is a client that went away, or a response broken off on purpose
    }
    drop(listener);
    log::info("server", "stopping", json!({}));
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, graceful.shutdown()).await;
    app.recorder.flush();
    let db = app.db.clone();
    tokio::task::spawn_blocking(move || db.close()).await.map_err(|e| e.to_string())
}

async fn answer(app: Arc<App>, peer: SocketAddr, req: Request<Incoming>) -> Result<Reply, Infallible> {
    Ok(secure(app.respond(peer.ip(), req).await))
}

async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(_) => drop(tokio::signal::ctrl_c().await),
    }
}

type Running<T> = Shared<BoxFuture<'static, Option<T>>>;

/// Requests for the same thing at the same time share one piece of work, which goes on if they all leave.
pub struct Flight<T> {
    running: Arc<Mutex<HashMap<String, Running<T>>>>,
}

impl<T> Default for Flight<T> {
    fn default() -> Self {
        Flight { running: Arc::default() }
    }
}

impl<T: Clone + Send + Sync + 'static> Flight<T> {
    /// None if the work panicked.
    pub async fn run(&self, key: &str, work: impl Future<Output = T> + Send + 'static) -> Option<T> {
        let shared = {
            let mut running = lock(&self.running);
            match running.get(key) {
                Some(r) => r.clone(),
                None => {
                    let task = tokio::spawn(work);
                    let (map, k) = (self.running.clone(), key.to_owned());
                    let done = async move {
                        let out = task.await.ok();
                        lock(&map).remove(&k);
                        out
                    };
                    let shared = done.boxed().shared();
                    tokio::spawn(shared.clone()); // drives the clean-up even if every request leaves
                    running.insert(key.to_owned(), shared.clone());
                    shared
                }
            }
        };
        shared.await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[tokio::test]
    async fn flight_shares_and_cleans_up() {
        let flight = Flight::default();
        let runs = Arc::new(AtomicU32::new(0));
        let work = |r: Arc<AtomicU32>| async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            r.fetch_add(1, Ordering::Relaxed)
        };
        let (a, b) = tokio::join!(flight.run("k", work(runs.clone())), flight.run("k", work(runs.clone())));
        assert_eq!((a, b), (Some(0), Some(0)));
        assert!(lock(&flight.running).is_empty());
        assert_eq!(flight.run("k", work(runs)).await, Some(1));
        assert_eq!(flight.run("p", async { panic!("expected in this test") }).await, None);
        assert!(lock(&flight.running).is_empty());
    }
}
