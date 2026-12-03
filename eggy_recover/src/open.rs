//! Opening a backup file with a recovery code. Every step is the key core's own code, the same the app runs
//! (`backup::file::parse`, `recovery::keys::RecoveryKeys`, `backup::locks::open_rc` / `open_bytes`, `backup::content::decode`,
//! `seed::bip39`, `seed::paths`, `seed::slip10`); this file only chains them and lists what it found.

use serde::Deserialize;

use eggy_keys_core::backup::content_keys::Family;
use eggy_keys_core::backup::{content, file, locks};
use eggy_keys_core::recovery::code;
use eggy_keys_core::recovery::keys::RecoveryKeys;
use eggy_keys_core::secret::{Secret16, SecretString};
use eggy_keys_core::seed::{KeyEnv, bip39, paths, slip10};
use eggy_keys_core::{error::Kind, hash::sha256};

use crate::fail::Fail;

/// One address derived from the phrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derived {
    /// `evm` (the same 0x address on every EVM chain) or `solana`.
    pub chain: &'static str,
    pub index: u32,
    pub path: String,
    pub address: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListStatus {
    /// Derived again from the phrase and equal.
    Match,
    /// The path is known but the derived address differs.
    Mismatch,
    /// Curve or path this tool does not know.
    Unknown,
    /// Same chain family and index as an earlier entry (the app drops the later one).
    Duplicate,
}

impl ListStatus {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Mismatch => "mismatch",
            Self::Unknown => "unknown",
            Self::Duplicate => "duplicate",
        }
    }
}

/// One entry of the `keys` list written inside the backup, checked against the phrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub curve: String,
    pub path: String,
    pub address: String,
    pub index: Option<u32>,
    pub status: ListStatus,
}

/// Warnings that do not stop the tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Warn {
    /// Test environment (testnet), not real money.
    TestEnv,
    /// No `gen` mark in the content (written before the key core; the release app refuses it).
    NoGen,
    /// The recovery signing key recorded in the content is not this code's (the app refuses such a file).
    RcSignMismatch,
    /// The recovery-lock public key recorded in the content (`rcLockPub`) is not this code's, or is absent. An honest
    /// writer cannot produce such a file (the app refuses it): the content may be an older version of the same backup
    /// sealed under a newer header, so its `keys` list may miss addresses added later. The phrase is still given.
    RcLockMismatch,
    /// At least one `keys` entry does not match the phrase.
    ListMismatch,
}

impl Warn {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TestEnv => "test-env",
            Self::NoGen => "no-gen",
            Self::RcSignMismatch => "rc-sign-mismatch",
            Self::RcLockMismatch => "rc-lock-mismatch",
            Self::ListMismatch => "list-mismatch",
        }
    }
}

/// What came out of the file.
pub struct Opened {
    pub env: KeyEnv,
    pub backup_id: [u8; 16],
    pub seq: u64,
    pub updated_at: u64,
    pub file_sha256: [u8; 32],
    pub has_password_lock: bool,
    pub content_v: String,
    pub gen_tag: Option<String>,
    pub origin: String,
    pub created_at: u64,
    pub mnemonic: SecretString,
    pub derived: Vec<Derived>,
    pub listed: Vec<Listed>,
    pub warnings: Vec<Warn>,
}

impl core::fmt::Debug for Opened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opened")
            .field("env", &self.env)
            .field("mnemonic", &"[redacted]")
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Peek {
    v: String,
    #[serde(default)]
    keys: Vec<RawKey>,
}

#[derive(Deserialize)]
struct RawKey {
    curve: String,
    path: String,
    address: String,
}

/// Header with the environment written in it: main first, then test.
fn parse_any(text: &[u8]) -> Result<file::SeedBackupFile, Fail> {
    match file::parse(text, KeyEnv::Main) {
        Err(e) if e.kind == Kind::Env => file::parse(text, KeyEnv::Test),
        r => r,
    }
    .map_err(|e| Fail::of_header(e, text))
}

/// Checks the file before the recovery code is asked for: a header this tool reads and a recovery-code lock. The same
/// checks, in the same order, are the first steps of [open], so the result is the same either way.
pub fn precheck(text: &[u8]) -> Result<(), Fail> {
    parse_any(text)?.rc.map(|_| ()).ok_or(Fail::NoCodeLock)?;
    words_ok(bip39::wordlist_ok())
}

/// The BIP-39 word list is compiled into the binary (`include_str!`). A build from a changed copy (for example a
/// checkout that turned its line ends into CRLF) would make other words, and every backup would then look damaged
/// (`content-mismatch`). Such a build refuses with `internal` before the code is asked for and before any phrase is made.
fn words_ok(ok: bool) -> Result<(), Fail> {
    if ok { Ok(()) } else { Err(Fail::Internal) }
}

/// Opens `text` (the backup file) with `code_input` (the recovery code as typed: spaces, `-`, line breaks allowed).
pub fn open(text: &[u8], code_input: &[u8]) -> Result<Opened, Fail> {
    let f = parse_any(text)?;
    let (enc, ct) = f.rc.ok_or(Fail::NoCodeLock)?;
    words_ok(bip39::wordlist_ok())?;
    let mut cleaned = zeroize::Zeroizing::new(Vec::with_capacity(code_input.len()));
    cleaned.extend(code_input.iter().copied().filter(|b| *b != b'\r'));
    let rc = code::decode(&cleaned).map_err(Fail::of_code)?;
    let keys = RecoveryKeys::of(&rc).map_err(|_| Fail::Internal)?;
    if f.rc_lock_fingerprint != Some(keys.lock_fingerprint()) {
        return Err(Fail::WrongCode);
    }
    let sk = keys.lock_hpke_sk().map_err(|_| Fail::Internal)?;
    let ctx_rc = f.ctx_rc().map_err(|_| Fail::Internal)?;
    let dk = locks::open_rc(&sk, &enc, &ct, &ctx_rc).map_err(|_| Fail::Damaged)?;
    let ctx_pl = f.ctx_pl().map_err(|_| Fail::Internal)?;
    let pt =
        locks::open_bytes(&dk, &f.payload.0, &f.payload.1, &ctx_pl).map_err(|_| Fail::Damaged)?;
    let c = content::decode(&pt, None).map_err(Fail::of_content)?;
    if c.env != f.env {
        return Err(Fail::ContentMismatch);
    }
    let peek: Peek = serde_json::from_slice(pt.expose()).map_err(|_| Fail::Damaged)?;
    let mnemonic = bip39::mnemonic(&c.entropy).map_err(|_| Fail::Internal)?;
    let derived = derive0(&c.entropy, c.env)?;
    let mut listed: Vec<Listed> = Vec::with_capacity(peek.keys.len());
    for k in &peek.keys {
        let mut l = check_listed(&c.entropy, c.env, k)?;
        let dup = listed.iter().any(|e| {
            e.status == ListStatus::Match
                && e.curve == l.curve
                && e.index.is_some()
                && e.index == l.index
        });
        if dup && l.status == ListStatus::Match {
            l.status = ListStatus::Duplicate;
        }
        listed.push(l);
    }
    let mut warnings = Vec::new();
    if c.env == KeyEnv::Test {
        warnings.push(Warn::TestEnv);
    }
    if c.gen_tag.is_none() {
        warnings.push(Warn::NoGen);
    }
    if c.rc_sign_pub != Some(keys.sign.pub_key) {
        warnings.push(Warn::RcSignMismatch);
    }
    if c.rc_lock_pub != Some(keys.lock.pub_key) {
        warnings.push(Warn::RcLockMismatch);
    }
    if listed.iter().any(|l| l.status != ListStatus::Match) {
        warnings.push(Warn::ListMismatch);
    }
    Ok(Opened {
        env: c.env,
        backup_id: f.backup_id,
        seq: f.seq,
        updated_at: f.updated_at,
        file_sha256: sha256(&[text]),
        has_password_lock: f.pw.is_some(),
        content_v: peek.v,
        gen_tag: c.gen_tag.clone(),
        origin: c.origin.clone(),
        created_at: c.created_at,
        mnemonic,
        derived,
        listed,
        warnings,
    })
}

/// Index 0 on each chain family, derived from the entropy (not taken from the file).
pub fn derive0(entropy: &Secret16, env: KeyEnv) -> Result<Vec<Derived>, Fail> {
    let internal = |_| Fail::Internal;
    Ok(vec![
        Derived {
            chain: "evm",
            index: 0,
            path: env.evm_path_str(0).map_err(internal)?,
            address: paths::evm_address(entropy, env, 0).map_err(internal)?,
        },
        Derived {
            chain: "solana",
            index: 0,
            path: env.sol_path_str(0).map_err(internal)?,
            address: slip10::sol_address(entropy, env, 0).map_err(internal)?,
        },
    ])
}

fn check_listed(entropy: &Secret16, env: KeyEnv, k: &RawKey) -> Result<Listed, Fail> {
    let found =
        Family::from_curve(&k.curve).and_then(|fam| Some((fam, fam.parse_path(env, &k.path)?)));
    let (index, status) = match found {
        None => (None, ListStatus::Unknown),
        Some((fam, i)) => {
            let a = match fam {
                Family::Evm => paths::evm_address(entropy, env, i),
                Family::Sol => slip10::sol_address(entropy, env, i),
            }
            .map_err(|_| Fail::Internal)?;
            let s = if a == k.address {
                ListStatus::Match
            } else {
                ListStatus::Mismatch
            };
            (Some(i), s)
        }
    };
    Ok(Listed {
        curve: k.curve.clone(),
        path: k.path.clone(),
        address: k.address.clone(),
        index,
        status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_word_list_is_internal() {
        assert!(bip39::wordlist_ok());
        assert_eq!(words_ok(true), Ok(()));
        assert_eq!(words_ok(false), Err(Fail::Internal));
    }
}
