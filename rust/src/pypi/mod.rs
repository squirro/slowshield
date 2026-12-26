//! PyPI: the simple index without files that are too new or blocked, and the files. Mirrors
//! src/slowshield/ecosystems/pypi/service.py.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Response, StatusCode};
use serde_json::json;
use tokio::task::spawn_blocking;

use crate::artifacts::Wanted;
use crate::blocklist::{Block, PackageBlocks};
use crate::clock::iso;
use crate::documents::{Blob, INLINE};
use crate::integrity::{Expected, hex};
use crate::policy::{self, Candidate, DAY, Verdict};
use crate::recorder::Event;
use crate::server::App;
use crate::upstream::{Budget, UpstreamError};
use crate::web::{self, Body, Reply};
use crate::{Eco, log, names};

mod filenames;
mod project;

use project::{HTML_V1, JSON_V1, Project, PyFile, render_root};

const ECO: Eco = Eco::Pypi;
const MAX_INDEX: u64 = 50 << 20;
const FORMATS: [&str; 3] = ["text/html", HTML_V1, JSON_V1];
/// Stored documents outlive their time to live: for revalidation, and while the registry is down.
const KEEP_STALE: f64 = 7.0 * DAY;
/// Bump when the rendered index changes for the same input: it is part of the ETag.
const RENDER_REVISION: &[u8] = b"r1";
const HELD: HeaderName = HeaderName::from_static("x-slowshield-held-versions");
const FAIL_OPEN: HeaderName = HeaderName::from_static("x-slowshield-fail-open");

/// The policy applied to one project document.
#[derive(Debug)]
struct View {
    verdicts: Vec<Verdict>, // by file
    fail_open: bool,
    held_versions: usize,
    next_change: f64,
    digest: String,
    // What it was made from.
    content_id: String,
    generation: String,
}

type Loaded = Result<Option<Arc<Project>>, UpstreamError>;
type Rendered = Result<Blob, String>;

#[derive(Default)]
pub struct Pypi {
    loads: crate::server::Flight<Loaded>,
    renders: crate::server::Flight<Rendered>,
}

pub struct Client<'a> {
    pub headers: &'a HeaderMap,
    pub ip: IpAddr,
    pub head: bool,
}

/// "path" is decoded and relative to /pypi; "raw" is as it was sent.
pub async fn handle(app: &Arc<App>, path: &str, raw: &str, client: &Client<'_>) -> Reply {
    if path == "/simple" {
        return web::redirect("/pypi/simple/");
    }
    if path == "/simple/" {
        let format = web::preferred(web::header_str(client.headers, header::ACCEPT), &FORMATS);
        let headers =
            [(header::CONTENT_TYPE, media(format)), (header::VARY, "Accept"), (header::CACHE_CONTROL, "max-age=3600")];
        return web::reply(StatusCode::OK, Bytes::from_static(render_root(format == JSON_V1).as_bytes()), &headers);
    }
    if let Some(name) = path.strip_prefix("/simple/") {
        let bare = name.strip_suffix('/').unwrap_or(name);
        if !names::is_valid_pypi(bare) {
            return web::not_found();
        }
        let normal = names::normalize_pypi(bare);
        if name.len() == bare.len() || normal != bare {
            return web::redirect(&format!("/pypi/simple/{normal}/"));
        }
        return index(app, &normal, client).await;
    }
    if path.starts_with("/packages/") && !(raw.contains('%') && path.contains("..")) {
        return artifact(app, path, client).await;
    }
    web::not_found()
}

fn media(format: &str) -> &str {
    if format == "text/html" { "text/html; charset=utf-8" } else { format }
}

fn internal(what: &str, e: impl std::fmt::Display) -> Reply {
    log::error("pypi", what, json!({"error": e.to_string()}));
    web::error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", json!({}))
}

// ---- the index ---------------------------------------------------------------------------------------------------

async fn index(app: &Arc<App>, name: &str, client: &Client<'_>) -> Reply {
    let blocks = match app.blocklist.for_package(ECO, name) {
        Ok(b) => b,
        Err(e) => return internal("blocklist lookup failed", e),
    };
    if let Some(b) = blocks.package() {
        return blocked(app, name, None, b, "metadata", client);
    }
    let project = match project(app, name).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            app.recorder.decision(ECO, "metadata", "not_found");
            return web::not_found();
        }
        Err(e) => return failed(app, "metadata", &e),
    };
    let view = view(app, &project, &blocks);
    let count = |v: Verdict| view.verdicts.iter().filter(|x| **x == v).count();
    if count(Verdict::Blocked) > 0 && count(Verdict::Allowed) == 0 && count(Verdict::Held) == 0 {
        let first = project.files.iter().find_map(|f| blocks.matching(ECO, f.version.as_deref()));
        if let Some(b) = first {
            return blocked(app, name, None, b, "metadata", client);
        }
    }

    let format = web::preferred(web::header_str(client.headers, header::ACCEPT), &FORMATS);
    let json_format = format == JSON_V1;
    let etag = format!("\"{}-{}\"", view.digest, if json_format { "j" } else { "h" });
    let max_age = (view.next_change - app.clock.now()).clamp(0.0, 600.0) as u32;
    let mut r = Response::new(Body::empty());
    web::set(&mut r, header::VARY, "Accept");
    web::set(&mut r, header::ETAG, &etag);
    web::set(&mut r, header::CACHE_CONTROL, &format!("max-age={max_age}"));
    web::set(&mut r, HELD, &view.held_versions.to_string());
    if view.fail_open {
        web::set(&mut r, FAIL_OPEN, "1");
        let versions: std::collections::BTreeSet<&str> =
            allowed(&project, &view).filter_map(|f| f.version.as_deref()).collect();
        let versions: Vec<&str> = versions.into_iter().take(20).collect();
        app.recorder.decision(ECO, "metadata", "fail_open");
        app.recorder.event(Event {
            kind: "fail_open",
            eco: ECO,
            package: name,
            version: None,
            ip: client.ip,
            details: json!({"reason": "all_versions_too_new", "versions": versions}),
        });
    } else {
        app.recorder.decision(ECO, "metadata", "served");
    }
    if web::header_str(client.headers, header::IF_NONE_MATCH) == Some(&etag) {
        *r.status_mut() = StatusCode::NOT_MODIFIED;
        return r;
    }
    match body(app, &project, &view, json_format).await {
        Ok(blob) => {
            web::set(&mut r, header::CONTENT_TYPE, media(format));
            web::set(&mut r, header::CONTENT_LENGTH, &blob.len().to_string());
            if !client.head {
                *r.body_mut() = blob.into();
            }
            r
        }
        Err(e) => internal("rendering failed", e),
    }
}

fn allowed<'a>(project: &'a Project, view: &'a View) -> impl Iterator<Item = &'a PyFile> {
    project.files.iter().zip(&view.verdicts).filter(|(_, v)| **v == Verdict::Allowed).map(|(f, _)| f)
}

fn view(app: &App, project: &Project, blocks: &PackageBlocks) -> Arc<View> {
    let now = app.clock.now();
    let key = format!("pypi:view:{}", project.name);
    // Read before the blocks were matched: a view made during an update is made again, never kept too long.
    let generation = app.blocklist.generation();
    if let Some(v) = app.memory.get::<View>(&key, now)
        && v.content_id == project.content_id
        && v.generation == generation
    {
        return v;
    }
    let cfg = &app.cfg;
    let candidates = project.files.iter().map(|f| Candidate {
        published: f.uploaded,
        delay_days: cfg.delay_days(ECO, &project.name, f.version.as_deref()),
        blocked: blocks.matching(ECO, f.version.as_deref()).is_some(),
    });
    let ev = policy::evaluate(candidates, now, cfg.fail_open(ECO));
    let versions = |wanted: Verdict| -> HashSet<&str> {
        let files = project.files.iter().zip(&ev.verdicts).filter(|(_, v)| **v == wanted);
        files.filter_map(|(f, _)| f.version.as_deref()).collect()
    };
    let held_versions = versions(Verdict::Held).difference(&versions(Verdict::Allowed)).count();
    let served: Vec<u8> = ev.verdicts.iter().map(|v| u8::from(*v == Verdict::Allowed)).collect();
    let mut digest = blake2b_simd::Params::new().hash_length(12).to_state();
    digest.update(RENDER_REVISION).update(project.content_id.as_bytes()).update(&served);
    let v = Arc::new(View {
        fail_open: ev.fail_open,
        held_versions,
        next_change: ev.next_change,
        digest: digest.finalize().to_hex().to_string(),
        content_id: project.content_id.clone(),
        generation,
        verdicts: ev.verdicts,
    });
    app.memory.put(&key, v.clone(), v.verdicts.len() + 256, ev.next_change.min(now + 3600.0));
    v
}

/// The rendered index: from memory (small ones), from disk, or made now.
async fn body(app: &Arc<App>, project: &Arc<Project>, view: &Arc<View>, json_format: bool) -> Rendered {
    let key = format!("pypi:body:{}:{}", project.name, if json_format { "json" } else { "html" });
    let now = app.clock.now();
    if let Some(hit) = app.memory.get::<(String, Bytes)>(&key, now)
        && hit.0 == view.digest
    {
        return Ok(Blob::Memory(hit.1.clone()));
    }
    let expires = now + app.cfg.raw.metadata_cache_ttl_hours * 3600.0;
    let stored = app.documents.get(&key, now).filter(|d| d.etag.as_ref() == Some(&view.digest));
    let blob = match stored {
        Some(d) => d.body,
        None => {
            let (app, project, view, key) = (app.clone(), project.clone(), view.clone(), key.clone());
            let flight = format!("{key}:{}", view.digest);
            app.clone()
                .pypi
                .renders
                .run(&flight, async move {
                    let made = spawn_blocking(move || {
                        let mut out = app.documents.spool();
                        let allowed = |i: usize| view.verdicts[i] == Verdict::Allowed;
                        if json_format {
                            project.render_json(&allowed, &mut out)?;
                        } else {
                            project.render_html(&allowed, &mut out)?;
                        }
                        app.documents.put(&key, out, now, (expires, expires), (Some(&view.digest), None))
                    });
                    made.await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())
                })
                .await
                .unwrap_or_else(|| Err("rendering stopped".into()))?
        }
    };
    if let Blob::Memory(b) = &blob
        && b.len() <= INLINE
    {
        app.memory.put(&key, Arc::new((view.digest.clone(), b.clone())), b.len(), expires);
    }
    Ok(blob)
}

// ---- project documents -------------------------------------------------------------------------------------------

struct Missing;

async fn project(app: &Arc<App>, name: &str) -> Loaded {
    let now = app.clock.now();
    let hit = app.memory.get::<Project>(&format!("pypi:doc:{name}"), now);
    if hit.is_some() || app.memory.get::<Missing>(&format!("pypi:missing:{name}"), now).is_some() {
        app.recorder.lookup(ECO, true);
        return Ok(hit);
    }
    let (a, n) = (app.clone(), name.to_owned());
    let load = app.pypi.loads.run(name, async move { load(&a, &n).await });
    load.await.unwrap_or_else(|| Err(UpstreamError::Failed("the request was dropped".into())))
}

async fn load(app: &Arc<App>, name: &str) -> Loaded {
    let key = format!("pypi:doc:{name}");
    let now = app.clock.now();
    let ttl = app.cfg.raw.metadata_cache_ttl_hours * 3600.0;
    let keep = |p: &Arc<Project>, expires: f64| app.memory.put(&key, p.clone(), p.weight(), expires);
    let urls: Vec<String> = app
        .cfg
        .raw
        .upstreams
        .pypi
        .mirrors
        .iter()
        .map(|m| format!("{}/simple/{name}/", m.trim_end_matches('/')))
        .collect();

    let stored = app.documents.get(&key, now);
    if let Some(doc) = stored.as_ref().filter(|d| d.expires > now) {
        app.recorder.lookup(ECO, true);
        let p = parse(app, name, &doc.body, doc.url.as_deref().unwrap_or(&urls[0])).await?;
        keep(&p, doc.expires);
        return Ok(Some(p));
    }

    app.recorder.lookup(ECO, false);
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT, HeaderValue::from_static(JSON_V1));
    let etag = stored.as_ref().and_then(|d| d.etag.as_deref()).and_then(|e| HeaderValue::from_str(e).ok());
    if let Some(etag) = etag {
        headers.insert(header::IF_NONE_MATCH, etag);
    }
    let fetched = match (app.upstream.fetch(&urls, headers, MAX_INDEX, &app.documents).await, &stored) {
        (Ok(f), _) => f,
        (Err(UpstreamError::Failed(why)), Some(doc)) => {
            log::warning("pypi", "upstream unavailable; serving stale index", json!({"package": name, "error": why}));
            let p = parse(app, name, &doc.body, doc.url.as_deref().unwrap_or(&urls[0])).await?;
            keep(&p, now + 60.0);
            return Ok(Some(p));
        }
        (Err(e), _) => return Err(e),
    };
    let until = (now + ttl, now + ttl + KEEP_STALE);
    match (fetched.status, stored) {
        (StatusCode::NOT_MODIFIED, Some(doc)) => {
            app.documents.touch(&key, until.0, until.1);
            let p = parse(app, name, &doc.body, doc.url.as_deref().unwrap_or(&urls[0])).await?;
            keep(&p, until.0);
            app.recorder.catalog(ECO, name, vec![]);
            Ok(Some(p))
        }
        (StatusCode::NOT_FOUND | StatusCode::GONE, _) => {
            app.memory.put(&format!("pypi:missing:{name}"), Arc::new(Missing), 0, now + 300.0);
            Ok(None)
        }
        (StatusCode::OK, _) if fetched.content_type.starts_with(JSON_V1) => {
            // Stored first, so the copy to parse is read under the memory budget; a document that doesn't parse is
            // stored too, and refused again without asking the registry each time.
            let (a, k) = (app.clone(), key.clone());
            let (body, etag, url) = (fetched.body, fetched.etag, fetched.url.clone());
            let put = spawn_blocking(move || a.documents.put(&k, body, now, until, (etag.as_deref(), Some(&url))));
            let blob = put.await.map_err(|e| UpstreamError::Failed(e.to_string()))??;
            let p = parse(app, name, &blob, &fetched.url).await?;
            keep(&p, until.0);
            app.recorder.catalog(ECO, name, p.catalog());
            Ok(Some(p))
        }
        (StatusCode::OK, _) => {
            let got = if fetched.content_type.is_empty() { "no type" } else { &fetched.content_type };
            Err(UpstreamError::Failed(format!("upstream does not speak the PEP 691 JSON API (got {got})")))
        }
        (status, _) => Err(UpstreamError::Failed(format!("upstream returned {}", status.as_u16()))),
    }
}

async fn parse(app: &App, name: &str, body: &Blob, url: &str) -> Result<Arc<Project>, UpstreamError> {
    let budget: &Budget = &app.budget;
    let room = budget.take(body).await?;
    let (body, name, url) = (body.clone(), name.to_owned(), url.to_owned());
    let files_url = app.cfg.raw.upstreams.pypi.files_url.clone();
    let parsed = spawn_blocking(move || {
        let raw = body.read().map_err(|e| e.to_string())?;
        let p = Project::parse(&raw, &name, &url, &files_url);
        drop((raw, room)); // the memory first, then the claim to it
        p
    });
    parsed.await.map_err(|e| e.to_string()).flatten().map(Arc::new).map_err(UpstreamError::Failed)
}

// ---- files -------------------------------------------------------------------------------------------------------

async fn artifact(app: &Arc<App>, path: &str, client: &Client<'_>) -> Reply {
    let (parent, is_metadata) = path.strip_suffix(".metadata").map_or((path, false), |p| (p, true));
    let Some((_, filename)) = filenames::split_path(parent) else {
        return web::not_found();
    };
    let (Some(name), named_version) = filenames::parse(filename, None) else {
        return web::not_found();
    };
    if !names::is_valid_pypi(&name) {
        return web::not_found();
    }
    let blocks = match app.blocklist.for_package(ECO, &name) {
        Ok(b) => b,
        Err(e) => return internal("blocklist lookup failed", e),
    };
    // Before the index is asked, so it is a security event even after PyPI has removed the release.
    if let Some(b) = blocks.matching(ECO, named_version.as_deref()) {
        return blocked(app, &name, named_version.as_deref(), b, "artifact", client);
    }
    let project = match project(app, &name).await {
        Ok(p) => p,
        Err(e) => return failed(app, "artifact", &e),
    };
    let found = project.as_ref().and_then(|p| Some((p, p.file(filename)?))).filter(|(_, (_, f))| f.path() == parent);
    let Some((project, (position, file))) = found else {
        app.recorder.decision(ECO, "artifact", "not_found");
        return web::not_found();
    };
    let version = file.version.as_deref();
    if let Some(b) = blocks.matching(ECO, version) {
        return blocked(app, &name, version, b, "artifact", client);
    }
    if app.cfg.raw.enforce_age_on_download && view(app, project, &blocks).verdicts[position] != Verdict::Allowed {
        return too_new(app, &name, file, client);
    }
    let expected = if is_metadata {
        let Some(m) = &file.core_metadata else {
            return web::not_found();
        };
        Expected { sha256: m.sha256().map(str::to_owned), ..Default::default() }
    } else {
        Expected {
            sha256: file.sha256.as_ref().map(|d| hex(d)),
            blake2b_256: Some(hex(&file.blake2b_256)),
            size: file.size,
            ..Default::default()
        }
    };
    let files_url = app.cfg.raw.upstreams.pypi.files_url.trim_end_matches('/');
    let want = Wanted {
        eco: ECO,
        key: path.to_owned(),
        version: version.map(str::to_owned),
        filename: path.rsplit('/').next().unwrap_or_default().to_owned(),
        url: format!("{files_url}{path}"),
        expected,
        content_type: "application/octet-stream",
        published: None,
        package: name,
    };
    app.artifacts.serve(want, client.head, client.headers, client.ip).await
}

// ---- refusals ----------------------------------------------------------------------------------------------------

fn failed(app: &App, kind: &'static str, e: &UpstreamError) -> Reply {
    if *e == UpstreamError::Overloaded {
        app.recorder.decision(ECO, kind, "overloaded");
        return web::overloaded();
    }
    app.recorder.decision(ECO, kind, "upstream_error");
    web::upstream_error(e.detail())
}

fn blocked(app: &App, name: &str, version: Option<&str>, b: &Block, kind: &'static str, client: &Client) -> Reply {
    app.recorder.decision(ECO, kind, "blocked");
    let mut fields = b.details();
    app.recorder.event(Event {
        kind: "blocked",
        eco: ECO,
        package: name,
        version,
        ip: client.ip,
        details: fields.clone(),
    });
    fields["package"] = name.into();
    fields["version"] = version.into();
    web::error(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, "blocked", fields)
}

fn too_new(app: &App, name: &str, file: &PyFile, client: &Client) -> Reply {
    let now = app.clock.now();
    let version = file.version.as_deref();
    let delay = app.cfg.delay_days(ECO, name, version);
    let wait = policy::retry_after(file.uploaded, delay, now);
    let published = file.uploaded.map(iso);
    app.recorder.decision(ECO, "artifact", "age_gated");
    app.recorder.event(Event {
        kind: "age_gate",
        eco: ECO,
        package: name,
        version,
        ip: client.ip,
        details: json!({"filename": file.filename, "published": published, "delay_days": delay}),
    });
    let mut r = web::error(
        StatusCode::FORBIDDEN,
        "age_too_new",
        json!({
            "package": name,
            "version": version,
            "filename": file.filename,
            "published": published,
            "days_old": file.uploaded.map(|t| ((now - t) / DAY * 100.0).round() / 100.0),
            "delay_days_required": delay,
            "retry_after_secs": wait,
        }),
    );
    web::set(&mut r, header::RETRY_AFTER, &wait.unwrap_or((delay * DAY) as i64).to_string());
    r
}
