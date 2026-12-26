//! Output for v3 backups. `--json` prints one line of JSON with keys in sorted order (serde_json's default map) and a
//! final newline; this exact byte string is what the independent-implementation check compares (ci/INDEPENDENT.md,
//! output version 2). The text form is for people.

use std::fmt::Write as _;

use eggy_keys_core::hexs::hex0x;
use eggy_keys_core::recover_v3::{Addr, Recovered};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::msg::{Lang, Msg, t};
use crate::open::Warn;
use crate::open3::{Opened3, Stop};

mod msg;
pub use msg::{M3, t3};

/// Version of the JSON layout below (1 was the v1-backup layout of tata-recover 0.1).
pub const OUTPUT_VERSION: &str = "2";

fn addrs(list: &[Addr]) -> Vec<Value> {
    list.iter()
        .map(|a| json!({"address": a.address, "chain": a.chain, "index": a.index, "path": a.path}))
        .collect()
}

/// `--json` for an opened file. Contains the recovery phrase (or the private key and pqSeed).
#[must_use]
pub fn json_ok(o: &Opened3) -> Zeroizing<String> {
    let r = &o.r;
    let (mnemonic, key, pq_seed) = match &r.secret {
        Recovered::Phrase(m) => (Some(m.expose()), None, None),
        Recovered::Key { key, pq_seed } => (None, Some(key.expose()), Some(pq_seed.expose())),
    };
    let eggy: Vec<Value> = r
        .eggy
        .iter()
        .map(|e| json!({"account": hex0x(&e.account), "address": e.address, "index": e.index}))
        .collect();
    let warnings: Vec<&str> = o.warnings.iter().map(|w| w.code()).collect();
    let mut v = json!({
        "outputVersion": OUTPUT_VERSION,
        "format": "eggy-seed",
        "v": "3",
        "env": r.env.wire(),
        "backupId": hex0x(&r.backup_id),
        "seq": r.seq.to_string(),
        "updatedAt": r.updated_at.to_string(),
        "fileSha256": hex0x(&o.file_sha256),
        "hasPasswordLock": r.has_password_lock,
        "content": {"v": "3", "gen": r.gen_mark, "origin": r.origin, "createdAt": r.created_at.to_string()},
        "account": hex0x(&r.account),
        "eggy": eggy,
        "mnemonic": mnemonic,
        "key": key,
        "pqSeed": pq_seed,
        "derived": addrs(&r.derived),
        "listed": addrs(&r.listed),
        "keysDropped": r.keys_dropped,
        "warnings": warnings,
    });
    let mut s = Zeroizing::new(v.to_string());
    s.push('\n');
    // The secrets were copied into the Value tree too; overwrite them before dropping.
    for k in ["mnemonic", "key", "pqSeed"] {
        if let Some(Value::String(m)) = v.get_mut(k) {
            zeroize::Zeroize::zeroize(m);
        }
    }
    s
}

/// `--json` for a failure.
#[must_use]
pub fn json_fail(f: Stop) -> String {
    let mut s = json!({"outputVersion": OUTPUT_VERSION, "error": f.code()}).to_string();
    s.push('\n');
    s
}

fn with_n(s: &str, n: impl std::fmt::Display) -> String {
    s.replace("{n}", &n.to_string())
}

fn addr_lines(w: &mut String, list: &[Addr]) {
    for a in list {
        let _ = writeln!(w, "  {:<7} {:<20} {}", a.chain, a.path, a.address);
    }
}

/// The text form for people. Contains the recovery phrase (or the private key and pqSeed).
#[must_use]
pub fn text_ok(o: &Opened3, lang: Lang) -> Zeroizing<String> {
    let r = &o.r;
    let mut s = Zeroizing::new(String::new());
    let w = &mut *s;
    let _ = writeln!(w, "{}", t(lang, Msg::Opened));
    let _ = writeln!(
        w,
        "{}: backupId {}  seq {}",
        t(lang, Msg::File),
        hex0x(&r.backup_id),
        r.seq
    );
    if o.warnings.contains(&Warn::TestEnv) {
        let _ = writeln!(w, "{}", t(lang, Msg::TestEnv));
    }
    match &r.secret {
        Recovered::Phrase(m) => {
            let _ = writeln!(w, "\n{}\n", t(lang, Msg::WarnTop));
            let words: Vec<&str> = m.expose().split(' ').collect();
            let _ = writeln!(w, "{}", with_n(t3(lang, M3::Phrase), words.len()));
            for row in words.chunks(3).enumerate() {
                let mut line = String::new();
                for (col, word) in row.1.iter().enumerate() {
                    let _ = write!(line, "  {:>2}. {:<10}", row.0 * 3 + col + 1, word);
                }
                let _ = writeln!(w, "{}", line.trim_end());
                zeroize::Zeroize::zeroize(&mut line);
            }
        }
        Recovered::Key { key, pq_seed } => {
            let _ = writeln!(w, "\n{}\n", t3(lang, M3::KeyTop));
            let _ = writeln!(w, "{}\n", t3(lang, M3::KeyHead));
            let _ = writeln!(w, "{}\n  {}", t3(lang, M3::Key), key.expose());
            let _ = writeln!(w, "{}\n  {}", t3(lang, M3::PqSeed), pq_seed.expose());
        }
    }
    let _ = writeln!(w, "\n{}\n", t(lang, Msg::WarnBottom));
    let _ = writeln!(w, "{}", t3(lang, M3::Eggy));
    for e in &r.eggy {
        let _ = writeln!(w, "  {:>2}  {}  {}", e.index, e.address, hex0x(&e.account));
    }
    let derived = match r.secret {
        Recovered::Phrase(_) => t(lang, Msg::Derived),
        Recovered::Key { .. } => t3(lang, M3::KeyDerived),
    };
    let _ = writeln!(w, "{derived}");
    addr_lines(w, &r.derived);
    let _ = writeln!(w, "{}", t(lang, Msg::Listed));
    addr_lines(w, &r.listed);
    if r.keys_dropped > 0 {
        let _ = writeln!(w, "{}", with_n(t3(lang, M3::Dropped), r.keys_dropped));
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
    if r.has_password_lock {
        let _ = writeln!(w, "{}", t(lang, Msg::PasswordLockToo));
    }
    s
}
