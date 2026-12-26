//! The command line: serve, healthcheck, migrate, check-config, version.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use slowshield::server::{self, App};
use slowshield::{VERSION, config, db};

const USAGE: &str = "usage: slowshield <command> [--config PATH]

  serve         run the proxy
  healthcheck   exit 0 if the local instance is ready
  migrate       create or upgrade the database schema
  check-config  validate the configuration and exit
  version       print the version

The configuration is --config, $SLOWSHIELD_CONFIG, /etc/slowshield/config.toml or ./config.toml.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[&str]) -> Result<(), String> {
    let (command, path) = match args {
        [command] => (*command, None),
        [command, "--config", path] => (*command, Some(PathBuf::from(path))),
        _ => return Err(USAGE.into()),
    };
    let load = || config::load(path.as_deref()).map_err(|e| format!("configuration error: {e}"));
    match command {
        "serve" => serve(load()?),
        "healthcheck" => healthcheck(&load()?.raw.bind_address),
        "migrate" => {
            let file = load()?.db_path();
            println!("{}: schema {}", file.display(), db::migrate(&file)?);
            Ok(())
        }
        "check-config" => {
            let cfg = load()?;
            cfg.warnings.iter().for_each(|w| println!("warning: {w}"));
            println!("{}: ok", cfg.path.as_deref().unwrap_or(Path::new("defaults")).display());
            Ok(())
        }
        "version" => {
            println!("slowshield {VERSION}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn serve(cfg: config::Loaded) -> Result<(), String> {
    // One worker thread per core. Blocking work (files, parsing) gets a few threads, not tokio's 512.
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().max_blocking_threads(16).build();
    runtime.map_err(|e| e.to_string())?.block_on(async { server::serve(App::start(cfg).await?).await })
}

fn healthcheck(bind: &str) -> Result<(), String> {
    let port = bind.rsplit(':').next().unwrap_or_default();
    let ask = || -> std::io::Result<String> {
        let mut s = TcpStream::connect(format!("127.0.0.1:{port}"))?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        s.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut answer = String::new();
        s.read_to_string(&mut answer)?;
        Ok(answer)
    };
    match ask() {
        Ok(a) if a.starts_with("HTTP/1.1 200") => Ok(()),
        Ok(a) => Err(format!("not ready: {}", a.lines().next().unwrap_or("no answer"))),
        Err(e) => Err(format!("not ready: {e}")),
    }
}
