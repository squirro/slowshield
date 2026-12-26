//! SlowShield: a supply-chain defence proxy. The Python version in src/slowshield is the reference while this port is
//! under way (https://github.com/squirro/slowshield/issues/112).

use std::sync::{Mutex, MutexGuard, PoisonError};

pub mod artifacts;
pub mod blocklist;
pub mod clock;
pub mod config;
pub mod db;
pub mod documents;
pub mod integrity;
pub mod log;
pub mod memory;
pub mod names;
pub mod policy;
pub mod pypi;
pub mod recorder;
pub mod server;
pub mod upstream;
pub mod versions;
pub mod web;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The ecosystems that are ported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Eco {
    Pypi,
    Npm,
}

impl Eco {
    /// The name used in the database, the config and the metrics.
    pub fn id(self) -> &'static str {
        match self {
            Eco::Pypi => "pypi",
            Eco::Npm => "npm",
        }
    }
}

/// Lock a mutex. A panic elsewhere while it was held doesn't matter: nothing here leaves half-made state behind.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
pub(crate) mod testing {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A new directory, removed at the end of the test.
    pub struct TempDir(PathBuf);

    impl TempDir {
        pub fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("slowshield-test-{}-{n}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            TempDir(dir)
        }

        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
