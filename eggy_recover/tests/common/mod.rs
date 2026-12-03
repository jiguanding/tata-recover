//! Shared by the integration tests. Works in both layouts: inside the app repository (vectors under the repo root) and in
//! the public repository (the same files copied under `vectors/`).
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;

/// Directory that `backend/...` and `frontend/...` vector paths are relative to.
pub fn vec_root() -> PathBuf {
    let m = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let app = m.join("../../..");
    if app.join("backend/vectors/keys").is_dir() {
        app
    } else {
        m.join("../vectors")
    }
}

/// Root of the source tree whose relative paths are listed in sync/core-files.sha256 (public-repo paths).
pub fn layout() -> (PathBuf, bool) {
    let m = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let app = m.join("../../..");
    if app.join("backend/vectors/keys").is_dir() {
        (app, true)
    } else {
        (m.join(".."), false)
    }
}

pub fn load(rel: &str) -> Value {
    let p = vec_root().join(rel);
    let t = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&t).unwrap()
}

pub fn s<'a>(v: &'a Value, ptr: &str) -> &'a str {
    v.pointer(ptr)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no string at {ptr}"))
}

static N: AtomicU32 = AtomicU32::new(0);

/// A fresh private directory under the system temp dir (removed by [Tmp::drop]).
pub struct Tmp(pub PathBuf);

impl Tmp {
    pub fn new() -> Self {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("tata-recover-test-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    pub fn write(&self, name: &str, data: &[u8], private: bool) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, data).unwrap();
        set_mode(&p, if private { 0o600 } else { 0o644 });
        p
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_p: &Path, _mode: u32) {}

/// Runs the real binary with a clean environment (no proxy variables, no locale).
pub fn run(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tata-recover"))
        .args(args)
        .env_clear()
        .envs(std::env::var_os("SYSTEMROOT").map(|v| ("SYSTEMROOT", v)))
        .output()
        .unwrap()
}
