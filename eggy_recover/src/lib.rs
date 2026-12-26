//! Tata Recover: opens a wallet backup file (`eggy-seed` v3) with its recovery code, fully offline, with the app's own key-core code (`eggy_keys_core`); no network code anywhere (ci/offline_check.sh).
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
pub mod open3;
pub mod report;
pub mod report3;
pub mod tty;

/// Size limit when reading the file: one byte over what the format allows, so "too large" is still detected.
pub const READ_LIMIT: u64 = eggy_keys_core::recover_v3::MAX_FILE as u64 + 1;
