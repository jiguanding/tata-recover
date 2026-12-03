//! opentool-3 additions, none of which shows in the --json vectors: reading the code from standard input line by line
//! until 28 characters are in (FORMAT.md section 2), the message for an older Argon2 version in the header, and an odd
//! number of hex digits in `oprf.serverPub`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::ffi::OsStr;

use common::{Tmp, load, s};
use eggy_recover::fail::Fail;
use eggy_recover::msg::{Lang, Msg, t};
use eggy_recover::tty::keep_typing;
use eggy_recover::{open, report, tty};

const OT: &str = "backend/vectors/keys/opentool-2.json";
/// The code of the main opentool-2 cases (full-main and the header cases built from it).
const CODE: &str = "208H44RM2MB1E60S38DHR78Y3YVJ";

fn case_file(id: &str) -> String {
    let all = load(OT);
    let c = all["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| s(c, "/id") == id)
        .unwrap();
    s(c, "/file").to_owned()
}

/// Reads `input` as standard input; gives back the bytes kept and everything said on stderr.
fn read(input: &[u8], term: Option<bool>, lang: Lang) -> (Vec<u8>, String) {
    let mut said = String::new();
    let code = tty::read_code_lines(input, term, lang, &mut |m: &str| said.push_str(m)).unwrap();
    (code.to_vec(), said)
}

fn open_with(code: &[u8]) -> Result<(), Fail> {
    open::open(case_file("full-main").as_bytes(), code).map(|_| ())
}

fn keep(n: usize) -> String {
    format!("{}\n", keep_typing(Lang::En, n))
}

#[test]
fn stdin_lines_add_up_to_28() {
    let (a, b) = CODE.split_at(20);
    // Two lines (20 + 8): one message, then the code opens.
    let (code, said) = read(format!("{a}\n{b}\n").as_bytes(), None, Lang::En);
    assert_eq!(said, keep(8));
    assert_eq!(open_with(&code), Ok(()));
    // Three lines (10 + 1 + 17), CRLF, groups with spaces and dashes, an empty line first.
    let input = format!(
        "\r\n{}\r\n{}\r\n{}-{}\r\n",
        &CODE[..10],
        &CODE[10..11],
        &CODE[11..15],
        &CODE[15..]
    );
    let (code, said) = read(input.as_bytes(), None, Lang::En);
    assert_eq!(said, format!("{}{}{}", keep(28), keep(18), keep(17)));
    assert_eq!(open_with(&code), Ok(()));
    // 28 on the first line: the next line is never read, even one with characters that are not allowed.
    let (code, said) = read(format!("{CODE}\nUUUU\n").as_bytes(), None, Lang::En);
    assert_eq!(
        (code, said),
        (format!("{CODE}\n").into_bytes(), String::new())
    );
    // More than 28 over two lines: reading stops once 28 are in, and the extra characters are code-typo.
    let (code, said) = read(format!("{a}\n{b}XY\n").as_bytes(), None, Lang::En);
    assert_eq!(said, keep(8));
    assert_eq!(open_with(&code), Err(Fail::CodeTypo));
    // Singular in English; Chinese says the same.
    assert_eq!(
        keep(1),
        "1 more character to go, keep typing; if you typed one wrong, press Ctrl+C and start over\n"
    );
    assert!(keep_typing(Lang::Zh, 8).starts_with("还差 8 位，接着输入"));
}

#[test]
fn stdin_char_not_allowed_stops_at_once() {
    // In the second line: one message for the first line, then code-char without reading on.
    let (code, said) = read(
        format!("{}\n{}U\n{}\n", &CODE[..8], &CODE[8..10], &CODE[10..]).as_bytes(),
        None,
        Lang::En,
    );
    assert_eq!(said, keep(20));
    // That line is read to its end and nothing after it.
    assert_eq!(
        code,
        format!("{}\n{}U\n", &CODE[..8], &CODE[8..10]).into_bytes()
    );
    assert_eq!(open_with(&code), Err(Fail::CodeChar));
    // In the first line, short as it is: no message.
    let (code, said) = read(b"U08H\n208H\n", None, Lang::En);
    assert_eq!((code.as_slice(), said.as_str()), (&b"U08H\n"[..], ""));
    assert_eq!(open_with(&code), Err(Fail::CodeChar));
}

#[test]
fn stdin_short_at_the_end() {
    // A line break, then the end of the input: one message, then code-short.
    let (code, said) = read(b"208H44\n", None, Lang::En);
    assert_eq!(said, keep(22));
    assert_eq!(open_with(&code), Err(Fail::CodeShort));
    // No line break at the end: nothing more to wait for, so no message.
    let (code, said) = read(b"208H44", None, Lang::En);
    assert_eq!(said, "");
    assert_eq!(open_with(&code), Err(Fail::CodeShort));
    // Empty input.
    let (code, _) = read(b"", None, Lang::En);
    assert_eq!(open_with(&code), Err(Fail::CodeShort));
}

#[test]
fn stdin_reads_1024_bytes_in_all() {
    // 1,100 spaces and then the code, on one line: only the first 1,024 bytes are read.
    let input = format!("{}{CODE}\n", " ".repeat(1100));
    let (code, _) = read(input.as_bytes(), None, Lang::En);
    assert_eq!(code.len(), 1024);
    assert_eq!(open_with(&code), Err(Fail::CodeShort));
    // Over several lines the limit counts all of them together.
    let input = format!("{}\n{}\n{CODE}\n", " ".repeat(600), " ".repeat(600));
    let (code, said) = read(input.as_bytes(), None, Lang::En);
    assert_eq!((code.len(), said), (1024, keep(28)));
    assert_eq!(open_with(&code), Err(Fail::CodeShort));
    // A line ending right at byte 1,024: the limit is used up, so no message and nothing more is read.
    let input = format!("{}\n{CODE}\n", " ".repeat(1023));
    let (code, said) = read(input.as_bytes(), None, Lang::En);
    assert_eq!((code.len(), said.as_str()), (1024, ""));
    // The code itself within the limit, after 990 spaces over two lines.
    let input = format!("{}\n{}\n{CODE}\n", " ".repeat(495), " ".repeat(495));
    let (code, _) = read(input.as_bytes(), None, Lang::En);
    assert_eq!(open_with(&code), Ok(()));
}

#[test]
fn stdin_terminal_prompt() {
    let (a, b) = CODE.split_at(20);
    let input = format!("{a}\n{b}\n");
    // Not a terminal: no prompt at all.
    let (_, said) = read(input.as_bytes(), None, Lang::En);
    assert!(!said.contains(t(Lang::En, Msg::Prompt)));
    // A terminal with the echo off: the prompt first, and a line break for every Enter (it is not echoed).
    let (code, said) = read(input.as_bytes(), Some(true), Lang::En);
    assert_eq!(said, format!("{}\n{}\n", t(Lang::En, Msg::Prompt), keep(8)));
    assert_eq!(open_with(&code), Ok(()));
    // A terminal where the echo cannot be turned off: say so, then the prompt.
    let (_, said) = read(input.as_bytes(), Some(false), Lang::Zh);
    let head = format!("{}\n{}", t(Lang::Zh, Msg::NoHide), t(Lang::Zh, Msg::Prompt));
    assert_eq!(said, format!("{head}{}\n", keep_typing(Lang::Zh, 8)));
}

#[test]
fn stdin_piped_into_the_binary() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let tmp = Tmp::new();
    let f = tmp.write("b.json", case_file("full-main").as_bytes(), false);
    let run = |input: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tata-recover"))
            .args([
                OsStr::new("--json"),
                OsStr::new("--lang"),
                OsStr::new("en"),
                f.as_os_str(),
            ])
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
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let o = run(&format!("{}\r\n{}\r\n", &CODE[..16], &CODE[16..]));
    assert_eq!(o.status.code(), Some(0));
    assert!(
        String::from_utf8(o.stderr)
            .unwrap()
            .contains("12 more characters to go")
    );
    let o = run(&format!("{}\n", &CODE[..16]));
    assert_eq!(
        String::from_utf8(o.stdout).unwrap(),
        report::json_fail(Fail::CodeShort)
    );
    assert_eq!(o.status.code(), Some(2));
}

/// Standard input is read straight from the descriptor, a byte at a time: given a file as standard input, the tool
/// leaves the file position right after the line that brought the code to 28 characters (nothing more is read).
#[cfg(unix)]
#[test]
fn stdin_reads_nothing_after_the_code() {
    use std::io::Seek;
    use std::process::{Command, Stdio};
    let tmp = Tmp::new();
    let f = tmp.write("b.json", case_file("full-main").as_bytes(), false);
    let input = format!("{}\n{}\n{}\n", &CODE[..16], &CODE[16..], "x".repeat(9000));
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

#[test]
fn older_argon2_version_has_its_own_message() {
    let base = case_file("hdr-kdf-ver");
    assert!(base.contains(r#""alg":"argon2id""#) && base.contains(r#""ver":"16""#));
    let with = |alg: &str, ver: &str| {
        let f = base
            .replace(r#""alg":"argon2id""#, &format!(r#""alg":"{alg}""#))
            .replace(r#""ver":"16""#, &format!(r#""ver":"{ver}""#));
        open::precheck(f.as_bytes()).unwrap_err()
    };
    for ver in ["16", "0", "18"] {
        assert_eq!(with("argon2id", ver), Fail::HeaderOldArgon2, "{ver}");
    }
    // A newer or unreadable version, or another algorithm: maybe a newer app, get the latest tool.
    for (alg, ver) in [
        ("argon2id", "20"),
        ("argon2id", "016"),
        ("argon2id", "x"),
        ("argon2i", "16"),
    ] {
        assert_eq!(with(alg, ver), Fail::UnsupportedHeader, "{alg} {ver}");
    }
    assert_eq!(
        report::json_fail(Fail::HeaderOldArgon2),
        report::json_fail(Fail::UnsupportedHeader)
    );
    for lang in [Lang::Zh, Lang::En] {
        let m = Fail::HeaderOldArgon2.text(lang);
        assert!(m != Fail::UnsupportedHeader.text(lang) && m != Fail::HeaderBelowFloor.text(lang));
        assert!(m.contains("Argon2"));
    }
    assert!(!Fail::HeaderOldArgon2.text(Lang::Zh).contains("最新版"));
    assert!(
        Fail::HeaderOldArgon2
            .text(Lang::En)
            .contains("changed or damaged")
    );
}

#[test]
fn server_pub_any_number_of_bytes_but_whole_bytes() {
    let base = case_file("hdr-serverpub-empty");
    assert!(base.contains(r#""serverPub":"0x""#));
    let with = |hex: &str| {
        let f = base.replace(r#""serverPub":"0x""#, &format!(r#""serverPub":"0x{hex}""#));
        // The header alone (the context binds serverPub, so a changed one no longer opens the payload).
        open::precheck(f.as_bytes())
    };
    // An odd number of hex digits is not a whole number of bytes: not-backup.
    for hex in ["123", "c", "c803e"] {
        assert_eq!(with(hex), Err(Fail::NotBackup), "{hex}");
    }
    for hex in ["", "12", "C803E2"] {
        assert_eq!(with(hex), Ok(()), "{hex}");
    }
}
