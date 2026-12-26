# independent/

An independent implementation of `tata-recover` 0.2 (v3 backups, output version 2), written separately from
`tata-recover` and the Tata app so that CI can compare the two case by case (`ci/INDEPENDENT.md`). It was written
without looking at the source code of `tata-recover`, `eggy_keys_core` or the app. It follows the wallet backup
specification (summarized publicly in this repository's `FORMAT.md`), the output contract of `ci/INDEPENDENT.md` and
public standards: RFC 9180 (HPKE), draft-connolly-cfrg-xwing-kem (X-Wing), FIPS 203 (ML-KEM-768), FIPS 204 (ML-DSA-65),
RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 5869 (HKDF), RFC 8785 (JCS), BIP-39, BIP-32, SLIP-0010, EIP-55 and BIP-173
(bech32). Only test vectors were used to check the results: the X-Wing draft's own test vectors, and `opentool-3.json`,
`opentool-4.json`, `opentool-5.json`, `opentool-6.json` and `opentool-7.json` in `vectors/` (all 60, all 13, all 35,
all 27 and all 14 cases agree). `opentool-1.json` and `opentool-2.json` (v1 backups, tata-recover 0.1) are history: a v1 file is
`unsupported-header` here, as in the tool.

Usage: `independent/run <backup-file> <code-file>`; its stdout is byte for byte that of
`tata-recover --json --rc-file <code-file> <backup-file>`, and it exits with 0 (opened), 2 (could not open) or 3 (could
not read a file). `independent/run <backup-file> -` (or no second argument) reads the code from standard input, line by
line until it has 28 characters; standard input is not compared in CI.

It depends only on Node.js built-in modules (`fs`, `path`, `crypto`, `tty`) and installs nothing: ML-KEM-768, ML-DSA-65,
X25519, Ed25519, SHA-3 / SHAKE256, HKDF, PBKDF2 and AES-256-GCM come from `node:crypto`; secp256k1, Keccak-256, bech32
and base58 are implemented here with BigInt; the BIP-39 English word list is `english.txt` next to it (SHA-256
`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`, the official BIP-39 list). It needs Node.js 24
(ML-KEM and ML-DSA in `node:crypto`, OpenSSL 3.5) and has been tested with 24.15 and 24.19; CI should pin Node.js 24.
`run` is a CommonJS script, so do not put a `package.json` with `"type": "module"` at the repository root.

```sh
node --version                  # 24
sh ci/independent.sh            # or: independent/run <backup-file> <code-file>
```
