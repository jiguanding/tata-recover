//! The header is read the strict way FORMAT.md section 1 gives (the key core's own reader, shared with the content):
//! numbers by their syntax only, escapes decoded, nesting counted from the outermost value. A version-1 header carrying
//! `1e400` or `1.5` is still the earlier format (it used to be `not-backup`); 17 levels is not a backup file, 16 is.
//! Skipped when the key core does not read v3 (`recover_v3::ON` false: the app's default build).
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{load, s};
use eggy_keys_core::recover_v3::ON;
use eggy_recover::fail::Fail;
use eggy_recover::open3::{Stop, precheck};

/// The backslash of a JSON escape is written `~` here.
fn e(t: &str) -> String {
    t.replace('~', "\u{5c}")
}

#[test]
fn header_numbers_escapes_depth() {
    if !ON {
        return;
    }
    let v1 = |extra: &str| format!("{{\"v\":\"1\",\"x\":{extra}}}");
    for x in [
        "1e400",
        "-1e400",
        "1.5",
        "123456789012345678901234567890",
        "1E+2",
    ] {
        assert_eq!(precheck(v1(x).as_bytes()), Err(Stop::OldFormat), "{x}");
    }
    assert_eq!(
        precheck(e(r#"{"~u0076":"~u0031"}"#).as_bytes()),
        Err(Stop::OldFormat)
    );
    assert_eq!(precheck(br#"{"v":"9","x":1e400}"#), Err(Stop::NewFormat));
    let deep = |n: usize| v1(&format!("{}{}", "[".repeat(n), "]".repeat(n)));
    assert_eq!(
        precheck(deep(15).as_bytes()),
        Err(Stop::OldFormat),
        "16 levels"
    );
    assert_eq!(
        precheck(deep(16).as_bytes()),
        Err(Fail::NotBackup.into()),
        "17 levels"
    );
    // A byte-order mark at the start: still not-backup, with a message that names it (guard3).
    assert_eq!(
        precheck("\u{feff}{\"v\":\"1\"}".as_bytes()),
        Err(Stop::NotBackupBom)
    );
    for bad in [
        e(r#"{"v":"1","x":"~ud800"}"#),
        e(r#"{"v":"1","~u0076":"1"}"#),
        "{\"v\":\"1\",\"x\":01}".to_owned(),
    ] {
        assert_eq!(
            precheck(bad.as_bytes()),
            Err(Fail::NotBackup.into()),
            "{bad:?}"
        );
    }
    // The v1 file of opentool-3 with a big number added to its header: still the earlier format.
    let all = load("backend/vectors/keys/opentool-3.json");
    let c = all["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| s(c, "/id") == "v1-file")
        .unwrap();
    let f = s(c, "/file").replacen("{", "{\"z\":1e400,", 1);
    assert_eq!(precheck(f.as_bytes()), Err(Stop::OldFormat));
}
