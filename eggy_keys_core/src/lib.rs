//! Subset of the app's key core (written for this repository; the module files themselves are byte-for-byte copies).
//! Only what opening a backup file with a recovery code needs: backup v3 (`recover_v3`, `pqacct`: file header, the X-Wing
//! recovery-code lock, the content v3, ML-DSA-65 / Ed25519 account ids), the v1 reader kept for history (`backup`), BIP-39,
//! BIP-32, SLIP-0010, EIP-55, base58 and bech32 addresses. build.rs turns on the two switches that code is compiled under.
#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod account;
pub mod backup;
pub mod build;
pub mod config;
pub mod error;
pub mod hash;
pub mod hexs;
pub mod jcs;
pub mod json;
#[path = "seed/mldsa.rs"]
pub mod mldsa;
pub mod p256k;
pub mod pqacct;
pub mod prefix;
pub mod recover_v3;
pub mod recovery;
pub mod rng;
pub mod secret;
pub mod seed;
pub mod sol;

pub use error::{CoreError, Kind, Result};
