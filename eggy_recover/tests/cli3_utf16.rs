//! guard4: the binary on a v3 backup file saved as UTF-16 (FF FE or FE FF at the start, Windows Notepad's "Unicode").
//! Still `not-backup`, exit 2, the same `--json` stdout; only the message on stderr says one more thing (the chain's
//! guard4 review, readings 8, should 7). Its own file: cli3.rs and cli3_bom.rs may not grow.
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
use eggy_recover::open3::{Stop, precheck};

const OT: &str = "backend/vectors/keys/opentool-3.json";
const NOT_BACKUP: &str = "{\"error\":\"not-backup\",\"outputVersion\":\"2\"}\n";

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

/// UTF-16 of `text`, little or big endian, with or without the byte-order mark an editor writes first.
fn utf16(text: &str, le: bool, mark: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for u in (mark.then_some(0xFEFF_u16))
        .into_iter()
        .chain(text.encode_utf16())
    {
        out.extend(if le { u.to_le_bytes() } else { u.to_be_bytes() });
    }
    out
}

/// The message: the first line is `not-backup`'s word for word, the second names UTF-16; the code and the exit code are
/// those of `not-backup`.
#[test]
fn utf16_message_is_not_backup_plus_one_line() {
    for l in [Lang::Zh, Lang::En] {
        let more = Stop::NotBackupUtf16.text(l);
        let first = Fail::NotBackup.text(l);
        assert!(
            more.starts_with(&format!("{first}\n"))
                && more.contains("UTF-16")
                && more.contains("FF FE"),
            "{more}"
        );
        assert!(!more.contains("U+FEFF"), "{more}");
    }
    assert_eq!(Stop::NotBackupUtf16.code(), "not-backup");
    assert_eq!(Stop::NotBackupUtf16.exit_code(), 2);
}

/// precheck: FF FE / FE FF at the start → NotBackupUtf16; UTF-16 without the mark, a UTF-8 byte-order mark and other
/// files that are not a backup keep what they gave before.
#[test]
fn precheck_names_utf16_only_with_its_mark() {
    if !ON {
        return;
    }
    let head = "{\"v\":\"1\"}";
    for (le, mark, want) in [
        (true, true, Stop::NotBackupUtf16),
        (false, true, Stop::NotBackupUtf16),
        (true, false, Stop::Was(Fail::NotBackup)),
        (false, false, Stop::Was(Fail::NotBackup)),
    ] {
        assert_eq!(
            precheck(&utf16(head, le, mark)),
            Err(want),
            "le {le} mark {mark}"
        );
    }
    assert_eq!(precheck(&[0xFF, 0xFE]), Err(Stop::NotBackupUtf16));
    assert_eq!(precheck(&[0xFE, 0xFF]), Err(Stop::NotBackupUtf16));
    assert_eq!(
        precheck("\u{feff}{\"v\":\"1\"}".as_bytes()),
        Err(Stop::NotBackupBom)
    );
    for other in [
        &b"\xFF"[..],
        b"\xFE",
        b"\xFF\xFF{}",
        b"\xFE\xFE{}",
        b"x",
        b"",
    ] {
        assert_eq!(
            precheck(other),
            Err(Stop::Was(Fail::NotBackup)),
            "{other:?}"
        );
    }
}

/// The binary: a real v3 backup saved as UTF-16 (both byte orders) is `not-backup`, exit 2, the same `--json` stdout,
/// and stderr also names UTF-16; a cut file and UTF-16 without the mark do not.
#[test]
fn backup_file_saved_as_utf16() {
    if !ON {
        return;
    }
    let tmp = Tmp::new();
    let (file, code) = case("v3-main");
    let rc = tmp.write("code.txt", code.as_bytes(), true);
    let le = tmp.write("le.json", &utf16(&file, true, true), false);
    let be = tmp.write("be.json", &utf16(&file, false, true), false);
    let bare = tmp.write("bare.json", &utf16(&file, true, false), false);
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
        for f in [&le, &be] {
            let (c, o, e) = go(f);
            assert_eq!((c, o.as_str()), (Some(2), NOT_BACKUP), "{lang}");
            assert!(e.contains(Stop::NotBackupUtf16.text(l)), "{lang}: {e}");
        }
        for f in [&bare, &cut] {
            let (c, o, e) = go(f);
            assert_eq!((c, o.as_str()), (Some(2), NOT_BACKUP), "{lang}");
            assert!(
                e.contains(Fail::NotBackup.text(l)) && !e.contains("UTF-16"),
                "{lang}: {e}"
            );
        }
    }
}
