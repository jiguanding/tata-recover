//! Subset of the app's key core (written for this repository; the module files themselves are byte-for-byte copies).
//! Only what opening a backup file with a recovery code needs: file header, the recovery-code lock (HPKE), the content
//! (v1 / v2), BIP-39, BIP-32, SLIP-0010, EIP-55 and base58 addresses.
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
pub mod p256k;
pub mod prefix;
pub mod recovery;
pub mod rng;
pub mod secret;
pub mod seed;
pub mod sol;

pub use error::{CoreError, Kind, Result};
