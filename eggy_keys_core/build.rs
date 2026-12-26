// Written for this repository (not a copy). The app compiles its post-quantum account code (ML-DSA-65 account keys,
// backup v3, the X-Wing recovery-code lock) only when two build switches are on; this subset is only the reading side of
// that code, so it always turns them on. Nothing else is configured here.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(eggy_mldsa)");
    println!("cargo::rustc-check-cfg=cfg(eggy_acct_v3)");
    println!("cargo::rustc-cfg=eggy_mldsa");
    println!("cargo::rustc-cfg=eggy_acct_v3");
}
