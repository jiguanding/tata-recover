//! 0.1's vectors (v1 backups) as history: keys/opentool-2.json (0.1's output) through the library's v1 reader and the binary (which now refuses v1),
//! opentool-1 as history of -2, provenance and cross-checks against the original vectors. The v3 vectors are in tests/ot_v3.rs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{Tmp, load, run, s};
use eggy_keys_core::backup::{file, locks};
use eggy_keys_core::recovery::{code, keys::RecoveryKeys};
use eggy_keys_core::{json::Strict, seed::KeyEnv};
use eggy_recover::{open, open3::Stop, report3};
use serde_json::Value;

const OT: &str = "backend/vectors/keys/opentool-2.json";
const OT1: &str = "backend/vectors/keys/opentool-1.json";

fn cases() -> Vec<Value> {
    load(OT)["cases"].as_array().unwrap().clone()
}

/// The code file's bytes: `code`, or `codeHex` for bytes that are not UTF-8.
fn code_of(c: &Value) -> Vec<u8> {
    c["codeHex"].as_str().map_or_else(
        || s(c, "/code").as_bytes().to_vec(),
        |h| eggy_keys_core::hexs::unhex0x(&format!("0x{h}")).unwrap(),
    )
}

/// opentool-2 is history too (0.1 read v1; 0.2 reads only v3): the library's v1 reader still gives every case byte for
/// byte ([library_matches_binary]), and the binary (when the key core reads v3) gives none of them as opened: a v1
/// header is `unsupported-header` (use the earlier tool), anything else fails as 0.2 reads it (tests/ot_v3.rs).
#[test]
fn every_case_through_the_binary() {
    if !eggy_keys_core::recover_v3::ON {
        return;
    }
    let t = Tmp::new();
    let all = cases();
    assert_eq!(all.len(), 153);
    let old = report3::json_fail(Stop::OldFormat);
    let mut n_old = 0;
    for c in &all {
        let id = s(c, "/id");
        let f = t.write("backup.json", s(c, "/file").as_bytes(), false);
        let rc = t.write("code.txt", &code_of(c), true);
        let out = run(&[
            "--json".as_ref(),
            "--rc-file".as_ref(),
            rc.as_os_str(),
            f.as_os_str(),
        ]);
        let got = String::from_utf8(out.stdout).unwrap();
        assert_ne!(out.status.code(), Some(0), "{id}");
        let v1 = serde_json::from_str::<Strict>(s(c, "/file")).is_ok_and(|v| v.0["v"] == "1");
        assert!(!v1 || got == old, "{id}: {got}");
        n_old += usize::from(v1);
    }
    assert_eq!(n_old, 140);
}

/// opentool-1 is history: its 49 cases are the first 49 of -2 with the same inputs, and its output is -2's without the
/// `rc-lock-mismatch` warning (added in opentool-2). Nothing else may differ.
#[test]
fn opentool_1_is_history_of_2() {
    let old = load(OT1)["cases"].as_array().unwrap().clone();
    let new = cases();
    assert_eq!(old.len(), 49);
    let mut changed = 0;
    for (a, b) in old.iter().zip(&new) {
        for k in ["id", "file", "code", "from", "exit"] {
            assert_eq!(a[k], b[k], "{} {k}", s(a, "/id"));
        }
        let mut want: Value = serde_json::from_str(s(b, "/stdout")).unwrap();
        if let Some(w) = want.get_mut("warnings").and_then(Value::as_array_mut) {
            w.retain(|x| x != "rc-lock-mismatch");
        }
        let mut text = want.to_string();
        text.push('\n');
        assert_eq!(text, s(a, "/stdout"), "{}", s(a, "/id"));
        changed += usize::from(s(a, "/stdout") != s(b, "/stdout"));
    }
    assert_eq!(changed, 7);
}

#[test]
fn files_come_from_frozen_vectors() {
    for c in &cases() {
        let id = s(c, "/id");
        let from = &c["from"];
        if !common::layout().1 && !common::vec_root().join(s(from, "/path")).exists() {
            continue;
        }
        let src = load(s(from, "/path"));
        if let Some(p) = from["file"].as_str() {
            assert_eq!(s(&src, p), s(c, "/file"), "{id}: file differs from {p}");
        }
        if let Some(p) = from["code"].as_str() {
            assert_eq!(s(&src, p), s(c, "/code"), "{id}: code differs from {p}");
        }
        if let Some(p) = from["editOf"].as_str() {
            assert_ne!(s(&src, p), s(c, "/file"), "{id}");
        }
        let (edited, p) = match (from["content"].as_str(), from["contentEditOf"].as_str()) {
            (Some(p), _) => (false, Some(p)),
            (None, Some(p)) => (true, Some(p)),
            _ => (false, None),
        };
        if let Some(p) = p {
            // Re-sealed content: opening the file gives the frozen content byte for byte (or, for an edited one, not).
            let text = s(c, "/file").as_bytes();
            let f = file::parse(text, KeyEnv::Main)
                .or_else(|_| file::parse(text, KeyEnv::Test))
                .unwrap();
            let k = RecoveryKeys::of(&code::decode(s(c, "/code").as_bytes()).unwrap()).unwrap();
            let (enc, ct) = f.rc.unwrap();
            let dk = locks::open_rc(&k.lock_hpke_sk().unwrap(), &enc, &ct, &f.ctx_rc().unwrap())
                .unwrap();
            let pt =
                locks::open_bytes(&dk, &f.payload.0, &f.payload.1, &f.ctx_pl().unwrap()).unwrap();
            assert_eq!(pt.expose() == s(&src, p).as_bytes(), !edited, "{id}");
        }
    }
}

fn ok_json(id: &str) -> Value {
    let c = cases().into_iter().find(|c| s(c, "/id") == id).unwrap();
    serde_json::from_str(s(&c, "/stdout")).unwrap()
}

#[test]
fn cross_check_with_original_vectors() {
    // BIP-39 official vector (Trezor) for the all-zero entropy of backup_full.json.
    let trezor = load("frontend/rust/eggy_keys_core/tests/data/bip39_trezor_128.json");
    let full = load("frontend/test/fixtures/keys/backup_full.json");
    assert_eq!(s(&full, "/entropy"), "0x00000000000000000000000000000000");
    assert_eq!(s(&trezor, "/0/0"), "00000000000000000000000000000000");
    let m = ok_json("full-main");
    assert_eq!(s(&m, "/mnemonic"), s(&trezor, "/0/1"));
    assert_eq!(s(&m, "/derived/0/address"), s(&full, "/cases/0/address"));
    assert_eq!(s(&m, "/backupId"), s(&full, "/cases/0/backupId"));
    assert_eq!(s(&m, "/fileSha256"), s(&full, "/cases/0/fileSha256"));
    for (id, i) in [("full-test-first", 1), ("full-test-changed", 2)] {
        let o = ok_json(id);
        for k in ["address", "backupId", "fileSha256"] {
            let got = if k == "address" {
                s(&o, "/derived/0/address")
            } else {
                s(&o, &format!("/{k}"))
            };
            assert_eq!(got, s(&full, &format!("/cases/{i}/{k}")), "{id} {k}");
        }
    }
    // lostrev-2: the sealed fixtures record the account address of files A and B.
    let lr2 = load("backend/vectors/keys/lostrev-2.json");
    for (id, k) in [
        ("lostrev2-a", "withA"),
        ("lostrev2-b", "withB"),
        ("lostrev2-wrong-sign-pub", "withA"),
    ] {
        let want = s(&lr2, &format!("/fixtures/sealed/{k}/address"));
        assert_eq!(s(&ok_json(id), "/derived/0/address"), want, "{id}");
    }
    // fresh-wait-1: its setup records the address and file hash, and the other account is backup_full's main one.
    let fw = load("backend/vectors/keys/fresh-wait-1.json");
    let o = ok_json("fresh-wait");
    assert_eq!(s(&o, "/derived/0/address"), s(&fw, "/setup/address"));
    assert_eq!(s(&o, "/fileSha256"), s(&fw, "/setup/fileSha256"));
    assert_eq!(s(&m, "/derived/0/address"), s(&fw, "/setup/otherAddress"));
    // W-14 second backup: EVM and Solana index 0 written in the vector.
    let w14 = load("backend/vectors/keys/w14-seed-1.json");
    for (id, i) in [("w14-second-test", 0), ("w14-second-main", 1)] {
        let o = ok_json(id);
        assert_eq!(
            s(&o, "/derived/0/address"),
            s(&w14, &format!("/cases/{i}/expect/evm")),
            "{id}"
        );
        assert_eq!(
            s(&o, "/derived/1/address"),
            s(&w14, &format!("/cases/{i}/expect/sol")),
            "{id}"
        );
        assert_eq!(
            s(&o, "/env"),
            s(&w14, &format!("/cases/{i}/expect/env")),
            "{id}"
        );
    }
    // Content v2: the listed keys are the ones the app's decoder keeps (backup-v2-1 decode.keys), all "match".
    let v2 = load("backend/vectors/keys/backup-v2-1.json");
    for (i, c) in v2["cases"].as_array().unwrap().iter().enumerate() {
        if c["decode"]["code"].as_i64() != Some(0)
            || c["decode"]["warn"]["keysDropped"].as_i64() != Some(0)
        {
            continue;
        }
        let o = ok_json(&format!("content-{}", s(c, "/name")));
        let want: Vec<&str> = c["decode"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| s(k, "/address"))
            .collect();
        let got: Vec<&str> = o["listed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| s(k, "/address"))
            .collect();
        assert_eq!(got, want, "backup-v2-1 #{i}");
        assert!(
            o["listed"]
                .as_array()
                .unwrap()
                .iter()
                .all(|k| s(k, "/status") == "match")
        );
    }
    // The decoder drops 4 bad keys in this case; the tool still lists all 8 and marks them.
    let o = ok_json("content-v2-bad-keys-dropped");
    let bad = o["listed"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| s(k, "/status") != "match")
        .count();
    assert_eq!(bad, 4);
    assert!(
        o["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "list-mismatch")
    );
}

#[test]
fn library_matches_binary() {
    for c in &cases() {
        let got = match open::open(
            s(c, "/file").as_bytes(),
            &eggy_recover::tty::code_file_bytes(&code_of(c)),
        ) {
            Ok(o) => eggy_recover::report::json_ok(&o).to_string(),
            Err(f) => eggy_recover::report::json_fail(f),
        };
        assert_eq!(got, s(c, "/stdout"), "{}", s(c, "/id"));
    }
}
