//! opentool-2 additions that the --json vectors cannot show: the text messages. The `rc-lock-mismatch` warning is printed
//! in both languages, and `unsupported-header` (one code) has two messages: a newer app (unknown algorithm or version,
//! above the ceiling) or a changed / damaged header (below the floor, `p` not 4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load, s};
use eggy_recover::fail::Fail;
use eggy_recover::msg::{Lang, Msg, t};
use eggy_recover::open::{self, Warn};
use eggy_recover::report;

const OT: &str = "backend/vectors/keys/opentool-2.json";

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

fn fail_of(id: &str) -> Fail {
    let (f, c) = case(id);
    open::open(f.as_bytes(), c.as_bytes()).unwrap_err()
}

#[test]
fn unsupported_header_has_three_messages() {
    for id in ["hdr-kdf-alg", "hdr-kdf-m-ceiling", "file-kdf-ceiling"] {
        assert_eq!(fail_of(id), Fail::UnsupportedHeader, "{id}");
    }
    for id in [
        "hdr-kdf-p3",
        "hdr-kdf-p5",
        "hdr-kdf-m-floor",
        "file-kdf-floor",
    ] {
        assert_eq!(fail_of(id), Fail::HeaderBelowFloor, "{id}");
    }
    // ver 16 (Argon2 1.0, older than the app's 19): a third message, same code (added in opentool-3, tests/ot3.rs).
    assert_eq!(fail_of("hdr-kdf-ver"), Fail::HeaderOldArgon2);
    assert_eq!(Fail::HeaderBelowFloor.code(), "unsupported-header");
    assert_eq!(
        report::json_fail(Fail::HeaderBelowFloor),
        report::json_fail(Fail::UnsupportedHeader)
    );
    for lang in [Lang::Zh, Lang::En] {
        assert_ne!(
            Fail::HeaderBelowFloor.text(lang),
            Fail::UnsupportedHeader.text(lang)
        );
    }
    assert!(Fail::UnsupportedHeader.text(Lang::Zh).contains("最新版"));
    assert!(!Fail::HeaderBelowFloor.text(Lang::Zh).contains("最新版"));
    assert!(
        Fail::HeaderBelowFloor
            .text(Lang::Zh)
            .contains("被改过或坏了")
    );
    assert!(
        Fail::HeaderBelowFloor
            .text(Lang::En)
            .contains("changed or damaged")
    );
    assert!(
        Fail::UnsupportedHeader
            .text(Lang::En)
            .contains("latest tool")
    );
}

#[test]
fn rc_lock_mismatch_is_printed_and_ordered() {
    let (f, c) = case("ct-rcsign-ok-rclock-other");
    let o = open::open(f.as_bytes(), c.as_bytes()).unwrap();
    assert_eq!(o.warnings, vec![Warn::RcLockMismatch]);
    for lang in [Lang::Zh, Lang::En] {
        let text = report::text_ok(&o, lang);
        assert!(text.contains(t(lang, Msg::RcLockMismatch)));
        assert!(!text.contains(t(lang, Msg::RcSignMismatch)));
    }
    // Both warnings: rc-sign-mismatch first, then rc-lock-mismatch (ci/INDEPENDENT.md order).
    let (f, c) = case("content-v1-read-main");
    let o = open::open(f.as_bytes(), c.as_bytes()).unwrap();
    assert_eq!(o.warnings, vec![Warn::RcSignMismatch, Warn::RcLockMismatch]);
    let text = report::text_ok(&o, Lang::En);
    let a = text.find(t(Lang::En, Msg::RcSignMismatch)).unwrap();
    let b = text.find(t(Lang::En, Msg::RcLockMismatch)).unwrap();
    assert!(a < b);
    // The right lock key: no warning at all.
    let (f, c) = case("ct-both-pubs-ok");
    assert!(
        open::open(f.as_bytes(), c.as_bytes())
            .unwrap()
            .warnings
            .is_empty()
    );
}
