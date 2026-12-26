//! Command line, input handling and robustness: broken files never panic, every failure has a clear code and message.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::ffi::OsStr;

use common::{load, run, s};
use eggy_recover::args::{Cmd, parse};
use eggy_recover::fail::Fail;
use eggy_recover::msg::{Lang, Msg, t};
use eggy_recover::open;

fn main_case() -> (String, String) {
    let full = load("frontend/test/fixtures/keys/backup_full.json");
    (
        s(&full, "/cases/0/file").to_owned(),
        s(&full, "/recovery/code").to_owned(),
    )
}

#[test]
fn args() {
    let p = |a: &[&str]| parse(a.iter().map(std::ffi::OsString::from));
    assert_eq!(p(&["-h"]).cmd, Ok(Cmd::Help));
    assert_eq!(p(&["--version"]).cmd, Ok(Cmd::Version));
    assert!(p(&[]).cmd.is_err());
    assert!(p(&["a", "b"]).cmd.is_err());
    assert!(p(&["--rc-file"]).cmd.is_err());
    assert!(p(&["--nope", "a"]).cmd.is_err());
    assert!(p(&["--lang", "fr", "a"]).cmd.is_err());
    let x = p(&["--lang", "zh", "--json", "--rc-file", "c", "f"]);
    assert_eq!(x.lang, Some(Lang::Zh));
    let Ok(Cmd::Open(o)) = x.cmd else { panic!() };
    assert!(o.json);
    assert_eq!(o.rc_file.unwrap().to_str(), Some("c"));
    assert_eq!(o.file.to_str(), Some("f"));
}

#[test]
fn locale() {
    let l = |a: Option<&str>, b: Option<&str>, c: Option<&str>| {
        Lang::from_locale([a.map(Into::into), b.map(Into::into), c.map(Into::into)])
    };
    assert_eq!(l(None, None, Some("zh_CN.UTF-8")), Lang::Zh);
    assert_eq!(l(Some("en_US.UTF-8"), None, Some("zh_CN.UTF-8")), Lang::En);
    assert_eq!(l(Some(""), None, Some("zh_TW.UTF-8")), Lang::Zh);
    assert_eq!(l(None, None, None), Lang::En);
}

#[test]
fn every_truncation_and_bit_flip_fails_cleanly() {
    let (file, code) = main_case();
    let b = file.as_bytes();
    for n in 0..b.len() {
        assert!(open::open(&b[..n], code.as_bytes()).is_err(), "prefix {n}");
    }
    let mut opened = 0;
    for i in 0..b.len() {
        let mut x = b.to_vec();
        x[i] ^= 0x01;
        // Must not panic. Fields outside the recovery-code lock (seq, times, the password lock, Argon2 / OPRF header)
        // are not bound to it, so a flip there may still open: then it must be the same wallet.
        if let Ok(o) = open::open(&x, code.as_bytes()) {
            assert_eq!(
                o.derived[0].address, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
                "flip {i}"
            );
            opened += 1;
        }
    }
    assert!(opened < b.len() / 2, "{opened} flips still opened");
}

/// Too large and unreadable files are in cli3.rs (0.2 reads v3; the size limit is now 512 KiB).
#[test]
fn usage() {
    let out = run(&["--bogus".as_ref()]);
    assert_eq!(out.status.code(), Some(1));
    let out = run(&["--help".as_ref(), "--lang".as_ref(), "zh".as_ref()]);
    assert!(String::from_utf8(out.stdout).unwrap().starts_with("用法"));
}

/// The v1 text form (0.1, history: the library still has it). The binary's text / pipe checks are in cli3.rs.
#[test]
fn text_output_and_warnings() {
    let (file, code) = main_case();
    let opened = open::open(file.as_bytes(), code.as_bytes()).unwrap();
    for (lang, l) in [("zh", Lang::Zh), ("en", Lang::En)] {
        let o = eggy_recover::report::text_ok(&opened, l);
        assert!(
            o.contains(t(l, Msg::WarnTop)) && o.contains(t(l, Msg::WarnBottom)),
            "{lang}"
        );
        assert!(
            o.contains(" 1. abandon") && o.contains("12. about"),
            "{lang}"
        );
        assert!(
            o.contains("HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"),
            "{lang}"
        );
    }
}

#[test]
fn printable_hides_control_characters() {
    use eggy_recover::report::printable;
    assert_eq!(printable("m/44'/60'/0'/0/1"), "m/44'/60'/0'/0/1");
    assert_eq!(printable("0x12\u{1b}[2J\u{7}"), "0x12?[2J?");
    assert_eq!(printable("a\u{202e}b\u{200b}c\r\n"), "a?b?c??");
    assert_eq!(printable("中文"), "中文");
}

/// The code-file and no-lock cases are in cli3.rs (they need a file 0.2 opens).
#[test]
fn input_edge_cases() {
    // A path that is not valid UTF-8 does not panic: it is just a file that is not there.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let o = run(&[
            OsStr::new("--json"),
            OsStr::from_bytes(b"/nonexistent/\xb1\xb8\xb7\xdd.json"),
        ]);
        let out = String::from_utf8(o.stdout).unwrap();
        assert_eq!(out, "{\"error\":\"io\",\"outputVersion\":\"2\"}\n");
        assert_eq!(o.status.code(), Some(3));
    }
}

/// Every failure has a message in both languages (the piped-code run is in cli3.rs).
#[test]
fn failure_messages() {
    for f in [
        Fail::WrongCode,
        Fail::NoCodeLock,
        Fail::Damaged,
        Fail::Version,
    ] {
        assert!(!f.text(Lang::Zh).is_empty() && !f.text(Lang::En).is_empty());
    }
}
