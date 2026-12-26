//! guard3: the binary on a v3 backup file that starts with a UTF-8 byte-order mark (moved out of cli3.rs, which may
//! not grow). Still `not-backup`, exit 2, the same `--json` stdout; only the message on stderr says one more thing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::ffi::OsStr;

use common::{Tmp, load, run, s};
use eggy_keys_core::recover_v3::ON;
use eggy_recover::fail::Fail;
use eggy_recover::msg::Lang;
use eggy_recover::open3::Stop;

const OT: &str = "backend/vectors/keys/opentool-3.json";

fn case(id: &str) -> (String, String) {
    let all = load(OT);
    let c = all["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| s(c, "/id") == id)
        .unwrap()
        .clone();
    (s(&c, "/file").to_owned(), s(&c, "/code").to_owned())
}

/// guard3: a backup file that starts with a UTF-8 byte-order mark is still `not-backup` (exit 2, the same `--json`
/// stdout), and the message on stderr also names the mark; a `not-backup` file without it does not.
#[test]
fn backup_file_with_a_byte_order_mark() {
    for l in [Lang::Zh, Lang::En] {
        let more = Stop::NotBackupBom.text(l);
        let first = Fail::NotBackup.text(l);
        assert!(
            more.starts_with(&format!("{first}\n")) && more.contains("U+FEFF"),
            "{more}"
        );
    }
    assert_eq!(Stop::NotBackupBom.code(), "not-backup");
    assert_eq!(Stop::NotBackupBom.exit_code(), 2);
    if !ON {
        return;
    }
    let tmp = Tmp::new();
    let (file, code) = case("v3-main");
    let rc = tmp.write("code.txt", code.as_bytes(), true);
    let bom = tmp.write("bom.json", format!("\u{feff}{file}").as_bytes(), false);
    let cut = tmp.write("cut.json", &file.as_bytes()[..file.len() / 2], false);
    for (lang, l) in [("zh", Lang::Zh), ("en", Lang::En)] {
        let go = |f: &std::path::Path| {
            let a = [
                OsStr::new("--json"),
                OsStr::new("--lang"),
                OsStr::new(lang),
                OsStr::new("--rc-file"),
                rc.as_os_str(),
                f.as_os_str(),
            ];
            let o = run(&a);
            (
                o.status.code(),
                String::from_utf8(o.stdout).unwrap(),
                String::from_utf8(o.stderr).unwrap(),
            )
        };
        let (c, o, e) = go(&bom);
        assert_eq!(
            (c, o.as_str()),
            (
                Some(2),
                "{\"error\":\"not-backup\",\"outputVersion\":\"2\"}\n"
            ),
            "{lang}"
        );
        assert!(e.contains(Stop::NotBackupBom.text(l)), "{lang}: {e}");
        let (c, o, e) = go(&cut);
        assert_eq!(
            (c, o.as_str()),
            (
                Some(2),
                "{\"error\":\"not-backup\",\"outputVersion\":\"2\"}\n"
            ),
            "{lang}"
        );
        assert!(
            e.contains(Fail::NotBackup.text(l)) && !e.contains("U+FEFF"),
            "{lang}: {e}"
        );
    }
}
