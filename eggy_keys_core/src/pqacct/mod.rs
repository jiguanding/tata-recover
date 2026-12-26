//! Post-quantum account keys (subset, written for this repository; the module files are byte-for-byte copies): what opening
//! a v3 backup with its recovery code needs. Derivation info and HKDF (`pq_info`), the account key 0x0101 (ML-DSA-65 ‖
//! Ed25519) and its account id / `eggy1` address (`keys`, `id`, `fb`), the recovery code's two keys and the X-Wing lock
//! (`rc_keys`, `xwing`), and the reading side of backup v3 (`backup3`).
pub mod backup3;
mod chain;
pub mod fb;
pub mod id;
pub mod keys;
#[path = "../seed/pq_info.rs"]
pub mod pq_info;
pub mod rc_keys;
pub mod xwing;

pub use chain::Chain;
pub use keys::AcctKeys;
pub use rc_keys::RcPqKeys;
