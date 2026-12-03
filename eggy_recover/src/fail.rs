//! Why a file could not be opened. Every failure has a stable code (printed as `{"error": code}` with `--json`, and used
//! by the independent-implementation check) and a message in both languages. Nothing here panics.

use eggy_keys_core::error::{CoreError, Kind};
use eggy_keys_core::recovery::code::Check;

use crate::msg::Lang;

mod text;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// The backup file could not be read.
    Io,
    /// The recovery-code file (`--rc-file`) or standard input could not be read. Same code `io` as [Fail::Io].
    IoCode,
    /// Larger than the 64 KiB the format allows.
    TooLarge,
    /// Not JSON, not an `eggy-seed` file, cut short, or a field has the wrong shape.
    NotBackup,
    /// `v` is not "1": written by a newer version of the format.
    Version,
    /// `env` is neither "main" nor "test".
    Env,
    /// The backup-password lock header has Argon2 settings this version does not know (unknown algorithm or version, or
    /// above the ceiling). That lock is not used here, but a newer app may write such a header: get the latest tool.
    UnsupportedHeader,
    /// Same code `unsupported-header`, but the Argon2 settings are below the floor (or `p` is not 4): no app version
    /// writes that, so the header was changed or damaged (only the message differs).
    HeaderBelowFloor,
    /// Same code `unsupported-header`: `kdf.alg` is `argon2id` but `kdf.ver` names an older Argon2 version than 19 (16 is
    /// Argon2 1.0). No app version writes that either, so the header was changed or damaged (only the message differs).
    HeaderOldArgon2,
    /// The file has no recovery-code lock (only the backup-password lock, which needs the server).
    NoCodeLock,
    /// The code is shorter than 28 characters.
    CodeShort,
    /// The code has a character outside the alphabet.
    CodeChar,
    /// The code has the right length but its check digits do not match (typo).
    CodeTypo,
    /// A valid code, but not the one this file is locked with.
    WrongCode,
    /// The lock matched but the encrypted data does not open: the file was changed or damaged.
    Damaged,
    /// The encrypted content uses a content version this tool does not know.
    ContentVersion,
    /// The content opened but its address does not belong to the phrase inside.
    ContentMismatch,
    /// Anything else from the core, or a broken build (its word list is not the published one). Should not happen.
    Internal,
}

impl Fail {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Io | Self::IoCode => "io",
            Self::TooLarge => "too-large",
            Self::NotBackup => "not-backup",
            Self::Version => "version",
            Self::Env => "env",
            Self::UnsupportedHeader | Self::HeaderBelowFloor | Self::HeaderOldArgon2 => {
                "unsupported-header"
            }
            Self::NoCodeLock => "no-code-lock",
            Self::CodeShort => "code-short",
            Self::CodeChar => "code-char",
            Self::CodeTypo => "code-typo",
            Self::WrongCode => "wrong-code",
            Self::Damaged => "damaged",
            Self::ContentVersion => "content-version",
            Self::ContentMismatch => "content-mismatch",
            Self::Internal => "internal",
        }
    }

    /// Reading the file header (`backup::file::parse`).
    #[must_use]
    pub fn of_parse(e: CoreError) -> Self {
        match e.kind {
            Kind::Version => Self::Version,
            Kind::Env => Self::Env,
            Kind::Shape if e.reason == "file too large" => Self::TooLarge,
            // Argon2 header of the password lock: below the floor or p not 4 (Weak "argon2 floor"), unknown algorithm /
            // version (Weak "alg"), above the ceiling (Shape "argon2 ceiling"). Same code; only the message differs.
            Kind::Weak if e.reason == "argon2 floor" => Self::HeaderBelowFloor,
            Kind::Weak => Self::UnsupportedHeader,
            Kind::Shape if e.reason == "argon2 ceiling" => Self::UnsupportedHeader,
            Kind::Shape | Kind::BadInput => Self::NotBackup,
            _ => Self::Internal,
        }
    }

    /// Reading the file header, as [Fail::of_parse], except that an unknown Argon2 algorithm or version (the core gives one
    /// reason, `alg`, for both) is told apart by looking at the header itself: `argon2id` with a decimal `ver` below 19
    /// is [Fail::HeaderOldArgon2]. The core has already checked by then that `text` is strict JSON (no duplicate keys).
    #[must_use]
    pub fn of_header(e: CoreError, text: &[u8]) -> Self {
        let f = Self::of_parse(e);
        if f == Self::UnsupportedHeader && e.kind == Kind::Weak && old_argon2(text) {
            Self::HeaderOldArgon2
        } else {
            f
        }
    }

    /// Reading the recovery code (`recovery::code::decode`).
    #[must_use]
    pub const fn of_code(c: Check) -> Self {
        match c {
            Check::Short => Self::CodeShort,
            Check::BadChar => Self::CodeChar,
            Check::Typo | Check::Ok => Self::CodeTypo,
        }
    }

    /// Decoding the content (`backup::content::decode`).
    #[must_use]
    pub fn of_content(e: CoreError) -> Self {
        match e.kind {
            Kind::Version => Self::ContentVersion,
            Kind::Address => Self::ContentMismatch,
            Kind::Shape | Kind::BadInput | Kind::Legacy => Self::Damaged,
            _ => Self::Internal,
        }
    }

    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Io | Self::IoCode => 3,
            _ => 2,
        }
    }

    #[must_use]
    pub const fn text(self, lang: Lang) -> &'static str {
        match lang {
            Lang::Zh => text::zh(self),
            Lang::En => text::en(self),
        }
    }
}

/// `kdf` is `argon2id` with a decimal `ver` (no leading zero) below 19.
fn old_argon2(text: &[u8]) -> bool {
    use serde_json::Value;
    let Ok(v) = serde_json::from_slice::<Value>(text) else {
        return false;
    };
    let field = |k: &str| v.get("kdf").and_then(|o| o.get(k)).and_then(Value::as_str);
    let decimal = |s: &str| {
        (s == "0" || (!s.starts_with('0') && s.bytes().all(|c| c.is_ascii_digit())))
            .then(|| s.parse::<u32>().ok())
            .flatten()
    };
    field("alg") == Some("argon2id") && field("ver").and_then(decimal).is_some_and(|n| n < 19)
}
