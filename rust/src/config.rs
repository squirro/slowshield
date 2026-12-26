//! config.toml plus environment overrides. Mirrors src/slowshield/config.py: same keys, same precedence (environment,
//! file, defaults), same validation for what is ported.
//!
//! Sections of parts that aren't ported yet are accepted unread, so a deployment's file loads as it is. Sign-in and the
//! shield wall are refused instead: ignoring them would silently drop a protection.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use ipnet::IpNet;
use regex::Regex;
use serde::Deserialize;
use toml::{Table, Value};

use crate::{Eco, names};

#[derive(Debug)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn fail<T>(message: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(message.into()))
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EcoName {
    Pypi,
    Npm,
    Go,
    Maven,
    Cargo,
    Nuget,
    Composer,
    Rubygems,
    Oci,
}

impl EcoName {
    /// The ecosystem, if it is ported.
    fn eco(self) -> Option<Eco> {
        match self {
            EcoName::Pypi => Some(Eco::Pypi),
            EcoName::Npm => Some(Eco::Npm),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptionRule {
    pub ecosystem: EcoName,
    pub package: String,
    pub delay_days: f64,
    pub version: Option<String>,
    #[serde(rename = "note")]
    _note: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockRule {
    pub ecosystem: EcoName,
    pub package: String,
    pub version: Option<String>,
    pub reason: Option<String>,
    pub url: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Pypi {
    pub enabled: bool,
    pub fail_open: Option<bool>,
    pub hostnames: Vec<String>,
    pub mirrors: Vec<String>,
    pub files_url: String,
}

impl Default for Pypi {
    fn default() -> Self {
        Pypi {
            enabled: true,
            fail_open: None,
            hostnames: vec![],
            mirrors: vec!["https://pypi.org".into()],
            files_url: "https://files.pythonhosted.org".into(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Upstreams {
    pub pypi: Pypi,
    // Not ported yet, accepted unread.
    npm: Option<Value>,
    go: Option<Value>,
    maven: Option<Value>,
    cargo: Option<Value>,
    nuget: Option<Value>,
    composer: Option<Value>,
    rubygems: Option<Value>,
    oci: Option<Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Cache {
    pub metadata_max_mb: f64,
    pub metadata_memory_mb: f64,
    pub artifacts_enabled: bool,
    pub artifacts_max_gb: f64,
    pub scrub_interval_hours: f64,
}

impl Default for Cache {
    fn default() -> Self {
        Cache {
            metadata_max_mb: 1024.0,
            metadata_memory_mb: 64.0,
            artifacts_enabled: true,
            artifacts_max_gb: 20.0,
            scrub_interval_hours: 24.0,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub bind_address: String,
    pub public_url: Option<String>,
    pub setup_url: Option<String>,
    pub local_http: bool,
    pub data_dir: String,
    pub database_path: Option<String>,
    pub workers: u32,
    pub default_delay_days: f64,
    pub metadata_cache_ttl_hours: f64,
    pub enforce_age_on_download: bool,
    pub fail_open: bool,
    pub trusted_proxies: Vec<String>,
    pub record_client_ip: bool,
    pub client_ip_retention_days: f64,
    pub event_retention_days: f64,
    pub stats_retention_days: f64,
    pub upstreams: Upstreams,
    pub feeds: Option<Value>,
    pub cache: Cache,
    pub exceptions: Vec<ExceptionRule>,
    pub blocks: Vec<BlockRule>,
    pub shieldwall: Table,
    pub auth: Table,
}

impl Default for Config {
    fn default() -> Self {
        let private = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
        Config {
            bind_address: "0.0.0.0:8080".into(),
            public_url: None,
            setup_url: None,
            local_http: false,
            data_dir: "/data".into(),
            database_path: None,
            workers: 1,
            default_delay_days: 7.0,
            metadata_cache_ttl_hours: 6.0,
            enforce_age_on_download: true,
            fail_open: true,
            trusted_proxies: private.map(String::from).to_vec(),
            record_client_ip: true,
            client_ip_retention_days: 30.0,
            event_retention_days: 365.0,
            stats_retention_days: 400.0,
            upstreams: Upstreams::default(),
            feeds: None,
            cache: Cache::default(),
            exceptions: vec![],
            blocks: vec![],
            shieldwall: Table::new(),
            auth: Table::new(),
        }
    }
}

/// A validated configuration with its lookup tables.
#[derive(Debug)]
pub struct Loaded {
    pub raw: Config,
    pub path: Option<PathBuf>,
    pub warnings: Vec<String>,
    package_rules: HashMap<(Eco, String), f64>,
    version_rules: HashMap<(Eco, String, String), f64>,
    networks: Vec<IpNet>,
}

impl Loaded {
    pub fn db_path(&self) -> PathBuf {
        self.raw
            .database_path
            .as_ref()
            .map_or_else(|| Path::new(&self.raw.data_dir).join("slowshield.db"), PathBuf::from)
    }

    pub fn data_dir(&self) -> &Path {
        Path::new(&self.raw.data_dir)
    }

    pub fn delay_days(&self, eco: Eco, name: &str, version: Option<&str>) -> f64 {
        if let Some(v) = version.filter(|_| !self.version_rules.is_empty())
            && let Some(d) = self.version_rules.get(&(eco, name.to_owned(), v.to_owned()))
        {
            return *d;
        }
        if self.package_rules.is_empty() {
            return self.raw.default_delay_days;
        }
        self.package_rules.get(&(eco, name.to_owned())).copied().unwrap_or(self.raw.default_delay_days)
    }

    pub fn fail_open(&self, eco: Eco) -> bool {
        let own = match eco {
            Eco::Pypi => self.raw.upstreams.pypi.fail_open,
            Eco::Npm => None,
        };
        own.unwrap_or(self.raw.fail_open)
    }

    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|n| n.contains(&ip))
    }

    /// The operator's [[blocks]] for ported ecosystems, names normalised.
    pub fn block_rules(&self) -> Vec<(Eco, String, &BlockRule)> {
        self.raw
            .blocks
            .iter()
            .filter_map(|b| Some((b.ecosystem.eco()?, normalize(b.ecosystem, &b.package), b)))
            .collect()
    }
}

fn normalize(eco: EcoName, name: &str) -> String {
    if eco == EcoName::Pypi { names::normalize_pypi(name) } else { name.trim().to_owned() }
}

// ---- loading -----------------------------------------------------------------------------------------------------

type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

pub fn load(path: Option<&Path>) -> Result<Loaded, ConfigError> {
    let env = |name: &str| std::env::var(name).ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    let named = path.map(PathBuf::from).or_else(|| env("SLOWSHIELD_CONFIG").map(PathBuf::from));
    let found = named
        .clone()
        .or_else(|| ["/etc/slowshield/config.toml", "config.toml"].iter().map(PathBuf::from).find(|p| p.is_file()));
    let Some(file) = found else {
        return build(Table::new(), None, &env);
    };
    match std::fs::read_to_string(&file) {
        Ok(text) => parse(&text, Some(file), &env),
        Err(e) if named.is_some() => fail(format!("cannot read {}: {e}", file.display())),
        Err(_) => build(Table::new(), None, &env),
    }
}

pub fn parse(text: &str, path: Option<PathBuf>, env: Env) -> Result<Loaded, ConfigError> {
    match text.parse::<Table>() {
        Ok(table) => build(table, path, env),
        Err(e) => fail(format!("{}: invalid TOML: {e}", shown(path.as_deref()))),
    }
}

fn shown(path: Option<&Path>) -> String {
    path.map_or_else(|| "config".into(), |p| p.display().to_string())
}

/// Keys of the first Rust version's file that were never carried over.
fn strip_legacy(data: &mut Table, warnings: &mut Vec<String>) -> Result<(), ConfigError> {
    for key in ["mirror_probe_interval_minutes", "mode"] {
        if data.remove(key).is_some() {
            warnings.push(format!("config key '{key}' is not supported by this version and is ignored"));
        }
    }
    if let Some(url) = data.remove("database_url") {
        let Some(db) = url.as_str().and_then(sqlite_path) else {
            return fail("database_url must be of the form sqlite:/path/to.db");
        };
        data.entry("database_path").or_insert(Value::String(db));
    }
    for (section, keys) in [("upstreams", &["homebrew", "yum"][..]), ("feeds", &["phylum"][..])] {
        if let Some(Value::Table(t)) = data.get_mut(section) {
            for key in keys {
                if t.remove(*key).is_some() {
                    warnings.push(format!("{section}.{key} is not supported and is ignored"));
                }
            }
        }
    }
    Ok(())
}

fn sqlite_path(url: &str) -> Option<String> {
    let rest = url.strip_prefix("sqlite:")?;
    Some(rest.strip_prefix("//").unwrap_or(rest).to_owned())
}

fn build(mut data: Table, path: Option<PathBuf>, env: Env) -> Result<Loaded, ConfigError> {
    let mut warnings = vec![];
    strip_legacy(&mut data, &mut warnings)?;
    let mut raw: Config = match data.try_into() {
        Ok(c) => c,
        Err(e) => return fail(format!("{}: {e}", shown(path.as_deref()))),
    };
    apply_env(&mut raw, env)?;
    validate(&raw)?;
    if raw.workers > 1 {
        warnings.push("workers is ignored: one process uses every core".into());
    }
    if !raw.upstreams.pypi.hostnames.is_empty() {
        warnings.push("upstreams.pypi.hostnames was removed in 0.1: point clients at <public_url>/pypi/simple/".into());
    }
    let mut networks = vec![];
    for cidr in &raw.trusted_proxies {
        match cidr.parse::<IpNet>().or_else(|e| cidr.parse::<IpAddr>().map(IpNet::from).map_err(|_| e)) {
            Ok(net) => networks.push(net.trunc()),
            Err(_) => return fail(format!("trusted_proxies: invalid network '{cidr}'")),
        }
    }
    let (mut package_rules, mut version_rules) = (HashMap::new(), HashMap::new());
    for rule in &raw.exceptions {
        let Some(eco) = rule.ecosystem.eco() else { continue };
        let name = normalize(rule.ecosystem, &rule.package);
        match rule.version.as_deref().filter(|v| !v.is_empty()) {
            // The first rule for a key wins.
            Some(v) => version_rules.entry((eco, name, v.trim().to_owned())).or_insert(rule.delay_days),
            None => package_rules.entry((eco, name)).or_insert(rule.delay_days),
        };
    }
    Ok(Loaded { raw, path, warnings, package_rules, version_rules, networks })
}

fn env_number<T: std::str::FromStr>(env: Env, name: &str, target: &mut T) -> Result<(), ConfigError> {
    if let Some(v) = env(name) {
        match v.parse() {
            Ok(n) => *target = n,
            Err(_) => return fail(format!("{name} must be a number, got '{v}'")),
        }
    }
    Ok(())
}

fn env_bool(env: Env, name: &str, target: &mut bool) -> Result<(), ConfigError> {
    if let Some(v) = env(name) {
        *target = match v.to_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => return fail(format!("{name} must be a boolean, got '{v}'")),
        };
    }
    Ok(())
}

fn split_list(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c.is_whitespace()).filter(|p| !p.is_empty()).map(String::from).collect()
}

fn apply_env(cfg: &mut Config, env: Env) -> Result<(), ConfigError> {
    if let Some(v) = env("DATABASE_URL") {
        let Some(db) = sqlite_path(&v) else {
            return fail("DATABASE_URL must be of the form sqlite:/path/to.db");
        };
        cfg.database_path = Some(db);
    }
    cfg.database_path = env("SLOWSHIELD_DATABASE_PATH").or(cfg.database_path.take());
    cfg.public_url = env("SLOWSHIELD_PUBLIC_URL").or(cfg.public_url.take());
    cfg.setup_url = env("SLOWSHIELD_SETUP_URL").or(cfg.setup_url.take());
    if let Some(v) = env("SLOWSHIELD_DATA_DIR") {
        cfg.data_dir = v;
    }
    if let Some(v) = env("SLOWSHIELD_BIND") {
        cfg.bind_address = v;
    }
    if let Some(v) = env("SLOWSHIELD_PYPI_HOSTNAMES") {
        cfg.upstreams.pypi.hostnames = split_list(&v);
    }
    if let Some(v) = env("SLOWSHIELD_TRUSTED_PROXIES") {
        cfg.trusted_proxies = split_list(&v);
    }
    env_number(env, "SLOWSHIELD_WORKERS", &mut cfg.workers)?;
    env_number(env, "SLOWSHIELD_DEFAULT_DELAY_DAYS", &mut cfg.default_delay_days)?;
    env_number(env, "SLOWSHIELD_ARTIFACT_CACHE_MAX_GB", &mut cfg.cache.artifacts_max_gb)?;
    env_bool(env, "SLOWSHIELD_PYPI_ENABLED", &mut cfg.upstreams.pypi.enabled)?;
    env_bool(env, "SLOWSHIELD_ENFORCE_AGE_ON_DOWNLOAD", &mut cfg.enforce_age_on_download)?;
    env_bool(env, "SLOWSHIELD_FAIL_OPEN", &mut cfg.fail_open)?;
    env_bool(env, "SLOWSHIELD_RECORD_CLIENT_IP", &mut cfg.record_client_ip)?;
    env_bool(env, "SLOWSHIELD_LOCAL_HTTP", &mut cfg.local_http)?;
    env_bool(env, "SLOWSHIELD_ARTIFACT_CACHE", &mut cfg.cache.artifacts_enabled)?;

    let set =
        |table: &Table, key: &str, default: &str| table.get(key).and_then(Value::as_str).is_some_and(|v| v != default);
    if set(&cfg.auth, "mode", "none") || env("SLOWSHIELD_AUTH").is_some_and(|v| !v.eq_ignore_ascii_case("none")) {
        return fail("UI sign-in isn't in the Rust version yet: use the Python version");
    }
    let wall = ["SLOWSHIELD_JOIN", "SLOWSHIELD_JOIN_FILE"].iter().any(|n| env(n).is_some())
        || env("SLOWSHIELD_SHIELDWALL_ROLE").is_some_and(|v| !v.eq_ignore_ascii_case("standalone"));
    if wall || cfg.shieldwall.contains_key("join") || set(&cfg.shieldwall, "role", "standalone") {
        return fail("the shield wall isn't in the Rust version yet: use the Python version");
    }
    Ok(())
}

static PUBLIC_URL: LazyLock<Regex> = LazyLock::new(|| {
    // No character here can carry shell syntax: these URLs end up in copy-paste snippets.
    Regex::new(
        r"^https?://(?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~%/-]*)?$",
    )
    .expect("valid pattern")
});

fn validate(cfg: &Config) -> Result<(), ConfigError> {
    // Written so that NaN fails too.
    let check = |ok: bool, message: &str| if ok { Ok(()) } else { fail(message) };
    check(cfg.default_delay_days >= 0.0, "default_delay_days must be >= 0")?;
    check(cfg.metadata_cache_ttl_hours > 0.0, "metadata_cache_ttl_hours must be > 0")?;
    check(cfg.workers >= 1, "workers must be >= 1")?;
    check(
        cfg.cache.metadata_max_mb > 0.0 && cfg.cache.metadata_memory_mb > 0.0,
        "cache.metadata_max_mb and cache.metadata_memory_mb must be > 0",
    )?;
    let port = cfg.bind_address.rsplit_once(':').filter(|(host, _)| !host.is_empty());
    if port.is_none_or(|(_, p)| p.parse::<u16>().is_err()) {
        return fail(format!("bind_address must be host:port, got '{}'", cfg.bind_address));
    }
    for (name, url) in [("public_url", &cfg.public_url), ("setup_url", &cfg.setup_url)] {
        if url.as_ref().is_some_and(|u| !PUBLIC_URL.is_match(u)) {
            return fail(format!("{name} must be a plain http(s)://host[:port][/path] URL"));
        }
    }
    check(!cfg.upstreams.pypi.mirrors.is_empty(), "upstreams.pypi.mirrors must not be empty")?;
    for url in cfg.upstreams.pypi.mirrors.iter().chain([&cfg.upstreams.pypi.files_url]) {
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return fail(format!("upstreams.pypi: not an http(s) URL: '{url}'"));
        }
    }
    for rule in &cfg.exceptions {
        if rule.delay_days.is_nan() || rule.delay_days < 0.0 {
            return fail(format!("exception for {}: delay_days must be >= 0", rule.package));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(text: &str, env: &[(&str, &str)]) -> Result<Loaded, ConfigError> {
        let env: HashMap<String, String> = env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        parse(text, None, &move |n| env.get(n).cloned())
    }

    #[test]
    fn the_shipped_example_loads() {
        let c = cfg(include_str!("../../config.example.toml"), &[]).unwrap();
        assert_eq!(c.raw.default_delay_days, 7.0);
    }

    #[test]
    fn the_compose_config_loads() {
        cfg(include_str!("../../deploy/docker/config.toml"), &[]).unwrap();
    }

    #[test]
    fn environment_wins() {
        let c = cfg(
            "default_delay_days = 3\nfail_open = true",
            &[("SLOWSHIELD_DEFAULT_DELAY_DAYS", "10"), ("SLOWSHIELD_FAIL_OPEN", "off")],
        )
        .unwrap();
        assert_eq!(c.raw.default_delay_days, 10.0);
        assert!(!c.fail_open(Eco::Pypi));
    }

    #[test]
    fn exceptions() {
        let c = cfg(
            r#"
            exceptions = [
              { ecosystem = "pypi", package = "My_Pkg", delay_days = 0, note = "ours" },
              { ecosystem = "pypi", package = "my-pkg", delay_days = 30, version = "2.0" },
              { ecosystem = "go", package = "example.com/x", delay_days = 1 },
            ]"#,
            &[],
        )
        .unwrap();
        assert_eq!(c.delay_days(Eco::Pypi, "my-pkg", Some("1.0")), 0.0);
        assert_eq!(c.delay_days(Eco::Pypi, "my-pkg", Some("2.0")), 30.0);
        assert_eq!(c.delay_days(Eco::Pypi, "other", None), 7.0);
    }

    #[test]
    fn refused() {
        for (text, env) in [
            ("typo_key = 1", &[][..]),
            ("default_delay_days = -1", &[]),
            ("default_delay_days = nan", &[]),
            ("bind_address = \"8080\"", &[]),
            ("public_url = \"https://x/$(id)\"", &[]),
            ("trusted_proxies = [\"10.0.0.0/99\"]", &[]),
            ("[auth]\nmode = \"oidc\"", &[]),
            ("[shieldwall]\nrole = \"follower\"", &[]),
            ("", &[("SLOWSHIELD_AUTH", "password")]),
            ("", &[("SLOWSHIELD_JOIN", "x")]),
            ("", &[("SLOWSHIELD_FAIL_OPEN", "maybe")]),
        ] {
            assert!(cfg(text, env).is_err(), "{text} {env:?}");
        }
    }
}
