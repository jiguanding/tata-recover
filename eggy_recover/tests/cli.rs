//! Command line, input handling and robustness: broken files never panic, every failure has a clear code and message.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::ffi::OsStr;

use common::{Tmp, load, run, s};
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

#[test]
fn too_large_missing_and_usage() {
    let tmp = Tmp::new();
    let (file, code) = main_case();
    let rc = tmp.write("code.txt", code.as_bytes(), true);
    let mut big = file.clone().into_bytes();
    big.resize(64 * 1024 + 10, b' ');
    let f = tmp.write("big.json", &big, false);
    let out = run(&[
        "--json".as_ref(),
        "--rc-file".as_ref(),
        rc.as_os_str(),
        f.as_os_str(),
    ]);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "{\"error\":\"too-large\",\"outputVersion\":\"1\"}\n"
    );
    assert_eq!(out.status.code(), Some(2));
    let missing = tmp.0.join("nope.json");
    let out = run(&[
        "--json".as_ref(),
        "--rc-file".as_ref(),
        rc.as_os_str(),
        missing.as_os_str(),
    ]);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "{\"error\":\"io\",\"outputVersion\":\"1\"}\n"
    );
    assert_eq!(out.status.code(), Some(3));
    let out = run(&["--bogus".as_ref()]);
    assert_eq!(out.status.code(), Some(1));
    let out = run(&["--help".as_ref(), "--lang".as_ref(), "zh".as_ref()]);
    assert!(String::from_utf8(out.stdout).unwrap().starts_with("用法"));
}

#[test]
fn text_output_and_warnings() {
    let tmp = Tmp::new();
    let (file, code) = main_case();
    let f = tmp.write("b.json", file.as_bytes(), false);
    let loose = tmp.write("loose.txt", code.as_bytes(), false);
    let opened = open::open(file.as_bytes(), code.as_bytes()).unwrap();
    for (lang, l) in [("zh", Lang::Zh), ("en", Lang::En)] {
        // The text form (the phrase between the warnings), straight from the library.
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
        // The binary refuses text output into a pipe (this test's stdout) before reading anything.
        let out = run(&[
            OsStr::new("--lang"),
            OsStr::new(lang),
            OsStr::new("--rc-file"),
            loose.as_os_str(),
            f.as_os_str(),
        ]);
        assert_eq!(out.status.code(), Some(1), "{lang}");
        assert!(out.stdout.is_empty(), "{lang}");
        let e = String::from_utf8(out.stderr).unwrap();
        assert!(e.contains(t(l, Msg::NotTerminal)), "{lang}: {e}");
        // --json into a pipe is allowed; a code file others can read is warned about.
        let out = run(&[
            OsStr::new("--json"),
            OsStr::new("--lang"),
            OsStr::new(lang),
            OsStr::new("--rc-file"),
            loose.as_os_str(),
            f.as_os_str(),
        ]);
        assert_eq!(out.status.code(), Some(0), "{lang}");
        let e = String::from_utf8(out.stderr).unwrap();
        if cfg!(unix) {
            assert!(e.contains(t(l, Msg::RcFilePerm)), "{lang}: {e}");
        }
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

#[test]
fn input_edge_cases() {
    let tmp = Tmp::new();
    let (file, code) = main_case();
    let f = tmp.write("b.json", file.as_bytes(), false);
    let json = |args: &[&OsStr]| {
        let mut a = vec![OsStr::new("--json")];
        a.extend_from_slice(args);
        let o = run(&a);
        (String::from_utf8(o.stdout).unwrap(), o.status.code())
    };
    // A code file written by old Windows Notepad (UTF-8 byte-order mark, CRLF) opens.
    let bom = tmp.write("bom.txt", format!("\u{feff}{code}\r\n").as_bytes(), true);
    let (o, c) = json(&[OsStr::new("--rc-file"), bom.as_os_str(), f.as_os_str()]);
    assert_eq!(c, Some(0), "{o}");
    // A missing code file: io (exit 3), with the message naming the code file.
    let nope = tmp.0.join("no-code.txt");
    let o = run(&[
        OsStr::new("--lang"),
        OsStr::new("en"),
        OsStr::new("--json"),
        OsStr::new("--rc-file"),
        nope.as_os_str(),
        f.as_os_str(),
    ]);
    assert_eq!(o.status.code(), Some(3));
    let e = String::from_utf8(o.stderr).unwrap();
    assert!(e.contains(Fail::IoCode.text(Lang::En)), "{e}");
    // A file without a recovery-code lock is refused before the code is asked for (stdin is empty here).
    let ar = load("backend/vectors/keys/addr-restore-1.json");
    let pw_only = tmp.write("pw.json", s(&ar, "/cases/0/request/file").as_bytes(), false);
    let (o, c) = json(&[pw_only.as_os_str()]);
    assert_eq!(o, "{\"error\":\"no-code-lock\",\"outputVersion\":\"1\"}\n");
    assert_eq!(c, Some(2));
    // A path that is not valid UTF-8 does not panic: it is just a file that is not there.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let (o, c) = json(&[OsStr::from_bytes(b"/nonexistent/\xb1\xb8\xb7\xdd.json")]);
        assert_eq!(o, "{\"error\":\"io\",\"outputVersion\":\"1\"}\n");
        assert_eq!(c, Some(3));
    }
}

#[test]
fn piped_code_and_failure_messages() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let tmp = Tmp::new();
    let (file, code) = main_case();
    let f = tmp.write("b.json", file.as_bytes(), false);
    let mut child = Command::new(env!("CARGO_BIN_EXE_tata-recover"))
        .args([OsStr::new("--json"), f.as_os_str()])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{code}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    for f in [
        Fail::WrongCode,
        Fail::NoCodeLock,
        Fail::Damaged,
        Fail::Version,
    ] {
        assert!(!f.text(Lang::Zh).is_empty() && !f.text(Lang::En).is_empty());
    }
}
