//! The binary with v3 backups (0.2): the command-line checks that need a file the tool opens (moved here from cli.rs /
//! ot3.rs when 0.2 stopped opening v1 files). Too large, unreadable files and usage need no openable file and run in
//! every build; the rest is skipped when the key core does not read v3 (`recover_v3::ON` false: the app's default build).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::ffi::OsStr;
use std::io::Write;
use std::process::{Command, Stdio};

use common::{Tmp, load, run, s};
use eggy_keys_core::recover_v3::{MAX_FILE, ON};
use eggy_recover::fail::Fail;
use eggy_recover::msg::{Lang, Msg, t};
use eggy_recover::open3::Stop;
use eggy_recover::report3;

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

fn piped(file: &OsStr, input: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tata-recover"))
        .args([
            OsStr::new("--json"),
            OsStr::new("--lang"),
            OsStr::new("en"),
            file,
        ])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn too_large_and_unreadable_in_every_build() {
    let tmp = Tmp::new();
    let rc = tmp.write("code.txt", b"0000", true);
    let big = tmp.write("big.json", &vec![b' '; MAX_FILE + 10], false);
    let out = run(&[
        "--json".as_ref(),
        "--rc-file".as_ref(),
        rc.as_os_str(),
        big.as_os_str(),
    ]);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        report3::json_fail(Fail::TooLarge.into())
    );
    assert_eq!(
        report3::json_fail(Fail::TooLarge.into()),
        "{\"error\":\"too-large\",\"outputVersion\":\"2\"}\n"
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
        "{\"error\":\"io\",\"outputVersion\":\"2\"}\n"
    );
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn text_refused_into_a_pipe_json_allowed() {
    if !ON {
        return;
    }
    let tmp = Tmp::new();
    let (file, code) = case("v3-main");
    let f = tmp.write("b.json", file.as_bytes(), false);
    let loose = tmp.write("loose.txt", code.as_bytes(), false);
    for (lang, l) in [("zh", Lang::Zh), ("en", Lang::En)] {
        let a = |json: bool| {
            let mut v = vec![
                OsStr::new("--lang"),
                OsStr::new(lang),
                OsStr::new("--rc-file"),
                loose.as_os_str(),
            ];
            if json {
                v.push(OsStr::new("--json"));
            }
            v.push(f.as_os_str());
            run(&v)
        };
        let out = a(false);
        assert_eq!(out.status.code(), Some(1), "{lang}");
        assert!(out.stdout.is_empty(), "{lang}");
        assert!(
            String::from_utf8(out.stderr)
                .unwrap()
                .contains(t(l, Msg::NotTerminal)),
            "{lang}"
        );
        let out = a(true);
        assert_eq!(out.status.code(), Some(0), "{lang}");
        let e = String::from_utf8(out.stderr).unwrap();
        if cfg!(unix) {
            assert!(e.contains(t(l, Msg::RcFilePerm)), "{lang}: {e}");
        }
    }
}

#[test]
fn code_file_and_header_edge_cases() {
    if !ON {
        return;
    }
    let tmp = Tmp::new();
    let (file, code) = case("v3-main");
    let f = tmp.write("b.json", file.as_bytes(), false);
    let json = |args: &[&OsStr]| {
        let mut a = vec![OsStr::new("--json")];
        a.extend_from_slice(args);
        let o = run(&a);
        (
            String::from_utf8(o.stdout).unwrap(),
            o.status.code(),
            String::from_utf8(o.stderr).unwrap(),
        )
    };
    // A code file written by old Windows Notepad (UTF-8 byte-order mark, CRLF) opens.
    let bom = tmp.write("bom.txt", format!("\u{feff}{code}\r\n").as_bytes(), true);
    let (o, c, _) = json(&[OsStr::new("--rc-file"), bom.as_os_str(), f.as_os_str()]);
    assert_eq!(c, Some(0), "{o}");
    // A missing code file: io (exit 3), with the message naming the code file.
    let nope = tmp.0.join("no-code.txt");
    let (_, c, e) = json(&[
        OsStr::new("--lang"),
        OsStr::new("en"),
        OsStr::new("--rc-file"),
        nope.as_os_str(),
        f.as_os_str(),
    ]);
    assert_eq!(c, Some(3));
    assert!(e.contains(Fail::IoCode.text(Lang::En)), "{e}");
    // No recovery-code lock, or a v1 header: refused before the code is asked for (stdin is empty here).
    for (id, stop) in [
        ("no-code-lock", Stop::Was(Fail::NoCodeLock)),
        ("v1-file", Stop::OldFormat),
    ] {
        let pw = tmp.write("pw.json", case(id).0.as_bytes(), false);
        let (o, c, e) = json(&[OsStr::new("--lang"), OsStr::new("zh"), pw.as_os_str()]);
        assert_eq!(o, report3::json_fail(stop), "{id}");
        assert_eq!(c, Some(2), "{id}");
        assert!(e.contains(stop.text(Lang::Zh)), "{id}: {e}");
    }
}

#[test]
fn code_from_standard_input() {
    if !ON {
        return;
    }
    let tmp = Tmp::new();
    let (file, code) = case("v3-main");
    let code: String = code.chars().filter(|c| *c != '-').collect();
    let f = tmp.write("b.json", file.as_bytes(), false);
    let o = piped(f.as_os_str(), format!("{code}\n").as_bytes());
    assert_eq!(o.status.code(), Some(0));
    let o = piped(
        f.as_os_str(),
        format!("{}\r\n{}\r\n", &code[..16], &code[16..]).as_bytes(),
    );
    assert_eq!(o.status.code(), Some(0));
    assert!(
        String::from_utf8(o.stderr)
            .unwrap()
            .contains("12 more characters to go")
    );
    let o = piped(f.as_os_str(), format!("{}\n", &code[..16]).as_bytes());
    assert_eq!(
        String::from_utf8(o.stdout).unwrap(),
        report3::json_fail(Fail::CodeShort.into())
    );
    assert_eq!(o.status.code(), Some(2));
}

/// Standard input is read straight from the descriptor, a byte at a time: given a file as standard input, the tool
/// leaves the file position right after the line that brought the code to 28 characters (nothing more is read).
#[cfg(unix)]
#[test]
fn stdin_reads_nothing_after_the_code() {
    use std::io::Seek;
    if !ON {
        return;
    }
    let tmp = Tmp::new();
    let (file, code) = case("v3-main");
    let code: String = code.chars().filter(|c| *c != '-').collect();
    let f = tmp.write("b.json", file.as_bytes(), false);
    let input = format!("{}\n{}\n{}\n", &code[..16], &code[16..], "x".repeat(9000));
    let code_in = tmp.write("in.txt", input.as_bytes(), false);
    let stdin = std::fs::File::open(code_in).unwrap();
    let mut seen = stdin.try_clone().unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_tata-recover"))
        .args([OsStr::new("--json"), f.as_os_str()])
        .env_clear()
        .stdin(Stdio::from(stdin))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(seen.stream_position().unwrap(), 30);
}
