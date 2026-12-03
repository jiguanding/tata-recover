//! The copies stay identical to the app: every file listed in sync/core-files.sha256 is hashed where it lives in this
//! layout (app repository: frontend/rust/eggy_keys_core/... and the vectors under the repo root; public repository: the
//! copies under eggy_keys_core/ and vectors/) and must match. In the app this fails as soon as a key-core file the tool
//! uses changes: re-run `python3 tool/opentool_export.py --update-manifest` and release a new version of the tool.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use eggy_keys_core::hash::sha256;
use eggy_keys_core::hexs::hex_bare;

const MANIFEST: &str = include_str!("../sync/core-files.sha256");

#[test]
fn copies_match_manifest() {
    let (root, app) = common::layout();
    let mut n = 0;
    let mut bad = Vec::new();
    for line in MANIFEST
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (h, p) = line.split_once("  ").unwrap();
        let local = match (app, p.strip_prefix("vectors/")) {
            (true, Some(v)) => root.join(v),
            (true, None) => root.join("frontend/rust").join(p),
            (false, _) => root.join(p),
        };
        let data = std::fs::read(&local).unwrap_or_else(|e| panic!("{}: {e}", local.display()));
        if hex_bare(&sha256(&[&data])) != h {
            bad.push(p.to_owned());
        }
        n += 1;
    }
    assert!(
        bad.is_empty(),
        "changed since the export manifest (re-export, new tool release): {bad:?}"
    );
    assert!(n >= 30, "manifest too short: {n}");
}

#[test]
fn manifest_lists_every_copied_core_file() {
    // Public layout only: every file under eggy_keys_core/src is either in the manifest or one of the written ones.
    let (root, app) = common::layout();
    if app {
        return;
    }
    const WRITTEN: [&str; 7] = [
        "lib.rs",
        "prefix.rs",
        "backup/mod.rs",
        "account/mod.rs",
        "sol/mod.rs",
        "recovery/mod.rs",
        "config/mod.rs",
    ];
    let src = root.join("eggy_keys_core/src");
    let mut stack = vec![src.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let rel = p
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let listed = MANIFEST
                .lines()
                .any(|l| l.ends_with(&format!("  eggy_keys_core/src/{rel}")));
            assert!(
                listed || WRITTEN.contains(&rel.as_str()),
                "not in manifest: {rel}"
            );
        }
    }
}
