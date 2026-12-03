//! Output. `--json` prints one line of JSON with keys in sorted order (serde_json's default map) and a final newline: this
//! exact byte string is what the independent-implementation check compares (ci/INDEPENDENT.md). The text form is for people.

use std::fmt::Write as _;

use eggy_keys_core::hexs::hex0x;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::fail::Fail;
use crate::msg::{Lang, Msg, t};
use crate::open::{ListStatus, Opened, Warn};

/// Version of the JSON layout below (bumped only when the layout changes).
pub const OUTPUT_VERSION: &str = "1";

/// `--json` for an opened file. Contains the recovery phrase.
#[must_use]
pub fn json_ok(o: &Opened) -> Zeroizing<String> {
    let derived: Vec<Value> = o
        .derived
        .iter()
        .map(|d| json!({"chain": d.chain, "index": d.index, "path": d.path, "address": d.address}))
        .collect();
    let listed: Vec<Value> = o
        .listed
        .iter()
        .map(|l| {
            json!({"curve": l.curve, "path": l.path, "address": l.address, "index": l.index,
                   "status": l.status.code()})
        })
        .collect();
    let warnings: Vec<&str> = o.warnings.iter().map(|w| w.code()).collect();
    let mut v = json!({
        "outputVersion": OUTPUT_VERSION,
        "format": "eggy-seed",
        "v": "1",
        "env": o.env.wire(),
        "backupId": hex0x(&o.backup_id),
        "seq": o.seq.to_string(),
        "updatedAt": o.updated_at.to_string(),
        "fileSha256": hex0x(&o.file_sha256),
        "hasPasswordLock": o.has_password_lock,
        "content": {
            "v": o.content_v,
            "gen": o.gen_tag,
            "origin": o.origin,
            "createdAt": o.created_at.to_string(),
        },
        "mnemonic": o.mnemonic.expose(),
        "derived": derived,
        "listed": listed,
        "warnings": warnings,
    });
    let mut s = Zeroizing::new(v.to_string());
    s.push('\n');
    // The phrase was copied into the Value tree too; overwrite it before dropping.
    if let Some(Value::String(m)) = v.get_mut("mnemonic") {
        zeroize::Zeroize::zeroize(m);
    }
    s
}

/// `--json` for a failure.
#[must_use]
pub fn json_fail(f: Fail) -> String {
    let mut s = json!({"outputVersion": OUTPUT_VERSION, "error": f.code()}).to_string();
    s.push('\n');
    s
}

/// Strings copied from the file (the `keys` list) are not checked by the key core when they do not match: in the text form
/// every control character and every invisible formatting / direction character is shown as `?`, so a crafted file cannot
/// rewrite what the terminal shows. (`--json` escapes control characters anyway.)
#[must_use]
pub fn printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            let invisible = matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}');
            if c.is_control() || invisible { '?' } else { c }
        })
        .collect()
}

/// The text form for people. Contains the recovery phrase.
#[must_use]
pub fn text_ok(o: &Opened, lang: Lang) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::new());
    let w = &mut *s;
    let _ = writeln!(w, "{}", t(lang, Msg::Opened));
    let _ = writeln!(
        w,
        "{}: backupId {}  seq {}",
        t(lang, Msg::File),
        hex0x(&o.backup_id),
        o.seq
    );
    if o.warnings.contains(&Warn::TestEnv) {
        let _ = writeln!(w, "{}", t(lang, Msg::TestEnv));
    }
    let _ = writeln!(w, "\n{}\n", t(lang, Msg::WarnTop));
    let _ = writeln!(w, "{}", t(lang, Msg::Mnemonic));
    let words: Vec<&str> = o.mnemonic.expose().split(' ').collect();
    for row in 0..4 {
        let mut line = String::new();
        for col in 0..3 {
            let i = row * 3 + col;
            if let Some(word) = words.get(i) {
                let _ = write!(line, "  {:>2}. {:<10}", i + 1, word);
            }
        }
        let _ = writeln!(w, "{}", line.trim_end());
        zeroize::Zeroize::zeroize(&mut line);
    }
    let _ = writeln!(w, "\n{}\n", t(lang, Msg::WarnBottom));
    let _ = writeln!(w, "{}", t(lang, Msg::Derived));
    for d in &o.derived {
        let _ = writeln!(w, "  {:<7} {:<20} {}", d.chain, d.path, d.address);
    }
    let _ = writeln!(w, "{}", t(lang, Msg::Listed));
    for l in &o.listed {
        let mark = match l.status {
            ListStatus::Match => "",
            ListStatus::Mismatch => t(lang, Msg::ListedMismatch),
            ListStatus::Unknown => t(lang, Msg::ListedUnknown),
            ListStatus::Duplicate => t(lang, Msg::ListedDuplicate),
        };
        let line = format!(
            "  {:<9} {:<20} {} {}",
            printable(&l.curve),
            printable(&l.path),
            printable(&l.address),
            mark
        );
        let _ = writeln!(w, "{}", line.trim_end());
    }
    for warn in &o.warnings {
        let m = match warn {
            Warn::NoGen => Some(Msg::NoGen),
            Warn::RcSignMismatch => Some(Msg::RcSignMismatch),
            Warn::RcLockMismatch => Some(Msg::RcLockMismatch),
            Warn::TestEnv | Warn::ListMismatch => None,
        };
        if let Some(m) = m {
            let _ = writeln!(w, "{}", t(lang, m));
        }
    }
    if o.has_password_lock {
        let _ = writeln!(w, "{}", t(lang, Msg::PasswordLockToo));
    }
    s
}
