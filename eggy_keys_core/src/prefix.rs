//! Written for this repository (the app's prefix.rs lists signing domains of modules this subset leaves out).
//! The tool never signs anything, so nothing is signable here: `p256k::sign_prefixed` always refuses.
#[must_use]
pub fn signable(_prefix: &str) -> bool {
    false
}
