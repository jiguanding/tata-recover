//! Tata Recover: opens a wallet backup file (`eggy-seed` v1) with its recovery code, fully offline, and gives back the
//! recovery phrase plus the index-0 addresses derived from it. The opening is the app's own key-core code
//! (`eggy_keys_core`); this crate adds only the command line around it. No network code anywhere (ci/offline_check.sh).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::dbg_macro
)]

pub mod args;
pub mod fail;
pub mod msg;
pub mod open;
pub mod report;
pub mod tty;

/// Size limit when reading the file: one byte over what the format allows, so "too large" is still detected.
pub const READ_LIMIT: u64 = eggy_keys_core::backup::file::MAX_FILE as u64 + 1;
