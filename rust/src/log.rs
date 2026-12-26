//! One JSON object per line on stdout, with the same keys as the Python version (ts, level, logger, msg, extras).

use std::io::Write;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warning,
    Error,
}

static MINIMUM: LazyLock<Level> =
    LazyLock::new(|| match std::env::var("SLOWSHIELD_LOG_LEVEL").unwrap_or_default().to_lowercase().as_str() {
        "debug" => Level::Debug,
        "warning" | "warn" => Level::Warning,
        "error" | "critical" => Level::Error,
        _ => Level::Info,
    });

pub fn write(level: Level, logger: &str, msg: &str, extra: Value) {
    if level < *MINIMUM {
        return;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
    let ts = crate::clock::iso(now);
    let mut line = Map::new();
    line.insert("ts".into(), format!("{}.{:03}Z", ts.trim_end_matches('Z'), (now.fract() * 1000.0) as u32).into());
    let name = match level {
        Level::Debug => "debug",
        Level::Info => "info",
        Level::Warning => "warning",
        Level::Error => "error",
    };
    line.insert("level".into(), name.into());
    line.insert("logger".into(), format!("slowshield.{logger}").into());
    line.insert("msg".into(), msg.into());
    if let Value::Object(fields) = extra {
        line.extend(fields);
    }
    let mut text = Value::Object(line).to_string();
    text.push('\n');
    let _ = std::io::stdout().lock().write_all(text.as_bytes()); // nowhere to report a broken stdout
}

pub fn info(logger: &str, msg: &str, extra: Value) {
    write(Level::Info, logger, msg, extra);
}

pub fn warning(logger: &str, msg: &str, extra: Value) {
    write(Level::Warning, logger, msg, extra);
}

pub fn error(logger: &str, msg: &str, extra: Value) {
    write(Level::Error, logger, msg, extra);
}
