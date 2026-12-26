//! Opening a v3 backup file (`eggy-seed` v3, FORMAT.md) with a recovery code. Every step is the key core's own code, the
//! same the app runs when it restores with a recovery code (`eggy_keys_core::recover_v3`: header, X-Wing recovery-code
//! lock, content v3, EGGY accounts, addresses); this file only maps its stage names to the tool's error codes and lists
//! the warnings. A file whose header is not v3 is `unsupported-header` (v1 / v2: use the earlier tool, 0.1.x).

use eggy_keys_core::error::{CoreError, Kind};
use eggy_keys_core::hash::sha256;
use eggy_keys_core::recover_v3::{self, MAX_FILE, RecoverV3};

use crate::fail::Fail;
use crate::open::Warn;

mod stop;
pub use stop::Stop;

/// What came out of the file.
pub struct Opened3 {
    pub r: RecoverV3,
    pub file_sha256: [u8; 32],
    /// In this order when present: test-env, no-gen, rc-sign-mismatch, rc-lock-mismatch, list-mismatch.
    pub warnings: Vec<Warn>,
}

/// Checks the file before the recovery code is asked for (size, header v3, a recovery-code lock). The same checks, in
/// the same order, are the first steps of [open], so the result is the same either way.
pub fn precheck(text: &[u8]) -> Result<(), Stop> {
    if text.len() > MAX_FILE {
        return Err(Fail::TooLarge.into());
    }
    recover_v3::precheck(text)
        .map(|_| ())
        .map_err(|e| of_header(e, text))
}

/// Opens `text` (the backup file) with `code_input` (the recovery code as typed: spaces, `-`, line breaks allowed).
pub fn open(text: &[u8], code_input: &[u8]) -> Result<Opened3, Stop> {
    precheck(text)?;
    let mut cleaned = zeroize::Zeroizing::new(Vec::with_capacity(code_input.len()));
    cleaned.extend(code_input.iter().copied().filter(|b| *b != b'\r'));
    let r = recover_v3::open_rc(text, &cleaned).map_err(of_open)?;
    let mut warnings = Vec::new();
    let checks = [
        (r.env == eggy_keys_core::seed::KeyEnv::Test, Warn::TestEnv),
        (r.gen_mark.is_none(), Warn::NoGen),
        (!r.sign_ok, Warn::RcSignMismatch),
        (!r.lock_ok, Warn::RcLockMismatch),
        (r.keys_dropped > 0, Warn::ListMismatch),
    ];
    warnings.extend(checks.into_iter().filter(|(on, _)| *on).map(|(_, w)| w));
    Ok(Opened3 {
        file_sha256: sha256(&[text]),
        warnings,
        r,
    })
}

/// Header stages (FORMAT.md section 1).
fn of_header(e: CoreError, text: &[u8]) -> Stop {
    match (e.kind, e.reason) {
        (Kind::Version, _) => match peek(text, &["v"]).as_deref() {
            Some("1" | "2") => Stop::OldFormat,
            Some(_) => Stop::NewFormat,
            None => Fail::NotBackup.into(),
        },
        (Kind::Env, _) => Fail::Env.into(),
        // kdf outside the bounds: above the ceiling a newer app may write it; below the floor (or p not 4) none does.
        (Kind::Weak, "params") => {
            let n = |k: &str| peek(text, &["kdf", k]).and_then(|s| s.parse::<u64>().ok());
            let above = n("t").is_some_and(|t| t > 8) || n("mKiB").is_some_and(|m| m > 262_144);
            if above {
                Fail::UnsupportedHeader
            } else {
                Fail::HeaderBelowFloor
            }
            .into()
        }
        (Kind::NotAllowed, "no-rc-lock") => Fail::NoCodeLock.into(),
        // A byte-order mark at the start is not JSON (FORMAT.md section 1): still `not-backup`, the message says why.
        (Kind::Shape | Kind::BadInput, _) if text.starts_with(&[0xEF, 0xBB, 0xBF]) => {
            Stop::NotBackupBom
        }
        // Saved as UTF-16 (FF FE or FE FF at the start, Notepad's "Unicode"): still `not-backup`, the message says why.
        (Kind::Shape | Kind::BadInput, _)
            if text.starts_with(&[0xFF, 0xFE]) || text.starts_with(&[0xFE, 0xFF]) =>
        {
            Stop::NotBackupUtf16
        }
        (Kind::Shape | Kind::BadInput, _) => Fail::NotBackup.into(),
        _ => Fail::Internal.into(),
    }
}

/// Stages after the header: the code, the lock, the content (FORMAT.md sections 2–4).
fn of_open(e: CoreError) -> Stop {
    match (e.kind, e.reason) {
        (_, "code-char") => Fail::CodeChar,
        (_, "code-short") => Fail::CodeShort,
        (_, "code-typo") => Fail::CodeTypo,
        (_, "rc-code-mismatch") => Fail::WrongCode,
        (_, "keys0" | "account-mismatch") => Fail::ContentMismatch,
        (Kind::Version, _) => Fail::ContentVersion,
        (_, "tag") | (Kind::Shape, _) => Fail::Damaged,
        _ => Fail::Internal,
    }
    .into()
}

/// A string at `path` in the file's JSON, read the core's strict way (FORMAT.md section 1: escapes decoded, numbers by
/// their syntax only), so a version-1 header carrying `1e400` is still told apart as the earlier format.
fn peek(text: &[u8], path: &[&str]) -> Option<String> {
    recover_v3::header_str(text, path)
}
