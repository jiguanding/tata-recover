//! Tata Recover 0.2 against keys/opentool-3.json (v3 backups, output version 2): every case through the real binary and
//! through the library (stdout byte for byte, exit code), every file traced back to keys/backup-full-2.json, the results
//! cross-checked against the values written there, and the text form. A key core built without v3 reading
//! (`recover_v3::ON` false: the app's default build) skips all of it; the public repository always reads v3.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{Tmp, load, run, s};
use eggy_keys_core::recover_v3::ON;
use eggy_recover::msg::{Lang, Msg, t};
use eggy_recover::open3::{self, Stop};
use eggy_recover::report3::{self, M3, t3};
use serde_json::Value;

const OT: &str = "backend/vectors/keys/opentool-3.json";
const BF2: &str = "backend/vectors/keys/backup-full-2.json";

fn cases() -> Vec<Value> {
    load(OT)["cases"].as_array().unwrap().clone()
}

fn case(id: &str) -> Value {
    cases().into_iter().find(|c| s(c, "/id") == id).unwrap()
}

fn opened(id: &str) -> open3::Opened3 {
    let c = case(id);
    open3::open(s(&c, "/file").as_bytes(), s(&c, "/code").as_bytes()).unwrap()
}

#[test]
fn every_case_through_the_binary_and_the_library() {
    if !ON {
        return;
    }
    let t = Tmp::new();
    let all = cases();
    assert_eq!(all.len(), 60);
    for c in &all {
        let id = s(c, "/id");
        let f = t.write("backup.json", s(c, "/file").as_bytes(), false);
        let rc = t.write("code.txt", s(c, "/code").as_bytes(), true);
        let out = run(&[
            "--json".as_ref(),
            "--rc-file".as_ref(),
            rc.as_os_str(),
            f.as_os_str(),
        ]);
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            s(c, "/stdout"),
            "{id}"
        );
        assert_eq!(
            i64::from(out.status.code().unwrap()),
            c["exit"].as_i64().unwrap(),
            "{id}"
        );
        let code = eggy_recover::tty::code_file_bytes(s(c, "/code").as_bytes());
        let lib = match open3::open(s(c, "/file").as_bytes(), &code) {
            Ok(o) => report3::json_ok(&o).to_string(),
            Err(f) => report3::json_fail(f),
        };
        assert_eq!(lib, s(c, "/stdout"), "{id}");
    }
}

/// A header as JSON without its payload (content cases keep the header and only change the payload).
fn head(file: &str) -> Value {
    let mut v: Value = serde_json::from_str(file).unwrap();
    v.as_object_mut().unwrap().remove("payload");
    v
}

#[test]
fn files_come_from_backup_full_2() {
    if !ON {
        return;
    }
    for c in &cases() {
        let id = s(c, "/id");
        let from = &c["from"];
        if !common::vec_root().join(s(from, "/path")).exists() {
            continue;
        }
        let src = load(s(from, "/path"));
        if let Some(p) = from["file"].as_str() {
            assert_eq!(s(&src, p), s(c, "/file"), "{id}");
        }
        if let Some(p) = from["code"].as_str() {
            assert_eq!(s(&src, p), s(c, "/code"), "{id}");
        }
        if let Some(p) = from["codeEditOf"].as_str() {
            assert_ne!(s(&src, p), s(c, "/code"), "{id}");
        }
        if let Some(p) = from["editOf"].as_str() {
            assert_ne!(s(&src, p), s(c, "/file"), "{id}");
        }
        if let Some(p) = from["header"].as_str() {
            // Re-sealed content (the Node check opens it with the DK and compares `content`): same header, new payload.
            assert_eq!(head(s(&src, p)), head(s(c, "/file")), "{id}");
            assert_ne!(s(&src, s(from, "/contentEditOf")), s(c, "/content"), "{id}");
        }
    }
}

#[test]
fn cross_check_with_backup_full_2() {
    if !ON {
        return;
    }
    let bf2 = load(BF2);
    for (id, i) in [
        ("v3-main", 0),
        ("v3-test-first", 1),
        ("v3-test-changed", 2),
        ("v3-imported", 3),
    ] {
        let o: Value = serde_json::from_str(s(&case(id), "/stdout")).unwrap();
        let b = &bf2["cases"][i];
        assert_eq!(s(&o, "/account"), s(b, "/account"), "{id}");
        assert_eq!(s(&o, "/eggy/0/address"), s(b, "/eggy"), "{id}");
        assert_eq!(s(&o, "/derived/0/address"), s(b, "/address"), "{id}");
        assert_eq!(s(&o, "/mnemonic"), s(b, "/mnemonic"), "{id}");
        assert_eq!(s(&o, "/backupId"), s(b, "/backupId"), "{id}");
        assert_eq!(s(&o, "/env"), s(b, "/env"), "{id}");
        assert_eq!(
            s(&o, "/mnemonic").split(' ').count(),
            b["words"].as_u64().unwrap() as usize
        );
    }
}

#[test]
fn text_form() {
    if !ON {
        return;
    }
    for lang in [Lang::Zh, Lang::En] {
        for (id, n) in [("v3-main", 24), ("v3-imported", 12), ("ct-mn15", 15)] {
            let text = report3::text_ok(&opened(id), lang);
            assert!(
                text.contains(&t3(lang, M3::Phrase).replace("{n}", &n.to_string())),
                "{id}"
            );
            assert!(
                text.contains(&format!("{n:>2}. ")) && !text.contains(&format!("{:>2}. ", n + 1)),
                "{id}"
            );
            assert!(
                text.contains(t(lang, Msg::WarnTop)) && text.contains(t(lang, Msg::WarnBottom)),
                "{id}"
            );
            assert!(text.contains("eggy1"), "{id}");
        }
        let o = opened("ct-key-main");
        let text = report3::text_ok(&o, lang);
        let eggy_recover_secret = match &o.r.secret {
            eggy_keys_core::recover_v3::Recovered::Key { key, pq_seed } => {
                (key.expose().to_owned(), pq_seed.expose().to_owned())
            }
            eggy_keys_core::recover_v3::Recovered::Phrase(_) => panic!("key"),
        };
        assert!(text.contains(t3(lang, M3::KeyHead)) && text.contains(t3(lang, M3::KeyTop)));
        assert!(text.contains(&eggy_recover_secret.0) && text.contains(&eggy_recover_secret.1));
        assert!(!text.contains(t(lang, Msg::WarnTop)));
        let o = opened("ct-all-warnings");
        let text = report3::text_ok(&o, lang);
        assert!(text.contains(&t3(lang, M3::Dropped).replace("{n}", "1")));
        let a = text.find(t(lang, Msg::NoGen)).unwrap();
        let b = text.find(t(lang, Msg::RcSignMismatch)).unwrap();
        let c = text.find(t(lang, Msg::RcLockMismatch)).unwrap();
        assert!(a < b && b < c);
        assert!(text.contains(t(lang, Msg::TestEnv)));
    }
}

#[test]
fn unsupported_header_says_which_tool() {
    if !ON {
        return;
    }
    let stop = |id: &str| {
        let c = case(id);
        open3::precheck(s(&c, "/file").as_bytes()).unwrap_err()
    };
    for id in ["v1-file", "hdr-v1", "hdr-v2"] {
        assert_eq!(stop(id), Stop::OldFormat, "{id}");
    }
    assert_eq!(stop("hdr-v4"), Stop::NewFormat);
    for id in ["hdr-kdf-t9", "hdr-kdf-m-ceiling"] {
        assert_eq!(
            stop(id),
            Stop::Was(eggy_recover::fail::Fail::UnsupportedHeader),
            "{id}"
        );
    }
    for id in ["hdr-kdf-t2", "hdr-kdf-p3"] {
        assert_eq!(
            stop(id),
            Stop::Was(eggy_recover::fail::Fail::HeaderBelowFloor),
            "{id}"
        );
    }
    for s in [Stop::OldFormat, Stop::NewFormat] {
        assert_eq!(s.code(), "unsupported-header");
        assert_eq!(s.exit_code(), 2);
    }
    assert!(
        Stop::OldFormat.text(Lang::Zh).contains("0.1.x")
            && Stop::OldFormat.text(Lang::En).contains("0.1.x")
    );
    assert!(Stop::NewFormat.text(Lang::Zh).contains("最新版"));
    assert_ne!(
        Stop::OldFormat.text(Lang::En),
        Stop::NewFormat.text(Lang::En)
    );
}

/// The public repository's key core always reads v3 (its build.rs turns the switches on); only the app's default build
/// may skip the tests above.
#[test]
fn public_layout_reads_v3() {
    if !common::layout().1 {
        assert!(
            std::hint::black_box(ON),
            "the public build must read v3 backups"
        );
    }
}
