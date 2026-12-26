# Backup file format (`eggy-seed` v3)

What Tata Recover 0.2 reads, enough to write an independent reader. Byte strings are written as `0x` + lowercase hex.
`‖` is concatenation. JCS is the JSON Canonicalization Scheme (RFC 8785). Integers inside byte strings are big-endian.
Backups in the earlier format (header `"v":"1"`) are read by the earlier tool, tata-recover 0.1.x; that format is kept in
the appendix. The error codes and output are in [ci/INDEPENDENT.md](ci/INDEPENDENT.md) (output version 2).

## 1. The file

One JSON object, at most 512 KiB (524,288 bytes), UTF-8, written by the app in JCS form; readers accept any JSON layout
(whitespace, key order), and the `fileSha256` that Tata Recover prints is over the file's bytes as read. Numbers are
decimal strings: `"0"` or digits without a leading zero, fitting 64 bits. Byte strings are `0x` + **lowercase** hex of
exactly the stated length (uppercase is refused: v3 does not normalise). Duplicate keys and nesting deeper than 16 are
refused (every object and every array is a level; the outermost value is level 1). JSON escapes are decoded before
anything is compared or checked (duplicate keys included); an escape that does not give a whole Unicode character, such
as a lone surrogate (\ud800), is not JSON. A JSON number is checked against the RFC 8259 grammar only and is never
converted, whatever its size or form: `1e400`, `1.5`, `-0`, `1E+2` and an integer of any length are valid JSON; `NaN`,
`Infinity`, `01`, `+1`, `.5` and `1.` are not. No value this format defines is a number (they are strings, objects,
arrays or `null`), so a number can only appear inside `chainsOn`, which the tool does not read (the app writes integers
there); anywhere else it is a wrong form. A UTF-8 byte-order mark (U+FEFF) at the very start is not JSON (this holds for
the content too, section 4), unlike the code file, section 2. Exactly these 13 keys, each sub-object exactly the keys
shown:

| Key | Value |
|---|---|
| `format` | `"eggy-seed"` |
| `v` | `"3"` |
| `env` | `"main"` (real money, chain id 9988) or `"test"` (test networks, chain id 9989) |
| `backupId` | 16 bytes |
| `seq` | decimal, at least 1 |
| `createdAt`, `updatedAt` | decimal (seconds) |
| `kdf` | `null` or `{alg: "argon2id", ver: "19", mKiB, p, salt: 16 bytes, t}` (`mKiB`, `p`, `t` decimal, fitting 32 bits): backup-password lock |
| `oprf` | `null` or `{keyVersion: 1..65535, mode: "1", pkCommit: 32 bytes, suite: "ristretto255-SHA512", zSalt: 32 bytes, zk: 16 lowercase hex digits without 0x}`: backup-password lock (server part) |
| `rcLock` | `null` or `{hpke: "25722-1-2", lockFingerprint: 32 bytes}`: recovery-code lock |
| `pw` | `null` or `{ct: 48 bytes, nonce: 12 bytes}`: backup-password lock |
| `rc` | `null` or `{ct: 48 bytes, enc: 1,120 bytes}`: recovery-code lock |
| `payload` | `{ct: at least 16 bytes, nonce: 12 bytes}`: the encrypted content |

Checks, in this order; the first that fails decides the error code:

1. larger than 512 KiB: `too-large`; not UTF-8, not JSON, a duplicate key, too deep, not an object: `not-backup`;
2. `v` not `"3"`: when `v` is a string, `unsupported-header` (Tata Recover says: `"1"` or `"2"`, an earlier format, use
   tata-recover 0.1.x; anything else, a newer format, get the latest tool); when `v` is absent or not a string, `not-backup`;
3. `env` not `"main"` / `"test"`: `env`;
4. the 13 keys, every sub-object's keys, every value's form and length, `format`, `hpke`, `alg`, `ver`, `suite`, `mode`,
   `keyVersion`, `seq` ≥ 1: `not-backup`;
5. `kdf` outside the bounds the app reads (`65536 ≤ mKiB ≤ 262144`, `3 ≤ t ≤ 8`, `p` = `"4"`): `unsupported-header`. The
   password lock is not used by the tool, but the whole file is refused (the app does the same). Tata Recover's message:
   above the ceiling, a newer app may have written it; below the floor or `p` ≠ 4, the header was changed or damaged;
6. `kdf`, `oprf`, `pw` all present or all `null`; `rcLock`, `rc` both present or both `null`; at least one of `pw` /
   `rc`: `not-backup`;
7. no `rc`: `no-code-lock` (the password lock needs the Tata server: open it in the app).

The content is encrypted under a random 32-byte data key DK. DK is locked twice: by the backup password (needs the Tata
server's OPRF key, so it cannot be opened offline) and by the recovery code (`rc`). Context values bind the header to
the ciphertexts; they are computed from the values as read (JSON escapes decoded), written again as JCS:

```
ctxRc = SHA-256("EGGY-SEED-RC-V3" ‖ JCS({backupId, env, format, rcLock, v}))
ctxPl = SHA-256("EGGY-SEED-PL-V3" ‖ JCS({backupId, env, format, v}))
```

## 2. The recovery code

28 characters from the Crockford alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 5 bits each, most significant first:
140 bits = 16 bytes of entropy `E` ‖ 12-bit check, where the check is the first 12 bits of
`SHA-256("EGGY-RC-CHK-V1" ‖ E)`. Reading is unchanged from 0.1 (appendix A.2): spaces, `-`, tabs, CR, LF and a leading
UTF-8 byte-order mark are dropped, lowercase is read as uppercase, `O` as `0`, `I` / `L` as `1`; the first byte that is
none of these is `code-char` at once, then fewer than 28 characters `code-short`, then more than 28 or a wrong check
`code-typo`. From a code file only its first 1,024 bytes are read.

Keys from the code (HKDF with SHA-512, RFC 5869; `chainId` is 9988 for `env` `main`, 9989 for `test`):

```
info(keyType, alg, use, chainId, index, gen) = "EGGY-PQ-KDF-V1" ‖ keyType 2 ‖ alg 2 ‖ use 1 ‖ chainId 4 ‖ index 4 ‖ gen 2   (29 bytes)
rcPRK   = HKDF-Extract(SHA-512, salt = "EGGY-PQ-RC-V1", IKM = E)
xwSeed  = HKDF-Expand(SHA-512, rcPRK, info(0x0000, 0x647a, 0x03, chainId, 0, 0), 32)       recovery-code lock (X-Wing seed)
ξ_rc    = HKDF-Expand(SHA-512, rcPRK, info(0x0101, 0x0011, 0x01, chainId, 0, 0), 32)       signing key, ML-DSA-65 half
edSeed  = HKDF-Expand(SHA-512, rcPRK, info(0x0101, 0x0003, 0x01, chainId, 0, 0), 32)       signing key, Ed25519 half
codePubKey = ML-DSA-65.KeyGen_internal(ξ_rc).pk (1,952) ‖ Ed25519 public key of edSeed (32)             1,984 bytes
```

X-Wing (draft-connolly-cfrg-xwing-kem; the bytes of its three test vectors): `(d ‖ z ‖ skX) = SHAKE256(xwSeed, 96)`;
`(ekM, dkM) = ML-KEM-768.KeyGen_internal(d, z)`; `pkX = X25519(skX, 9)`; public key `pk = ekM (1,184) ‖ pkX (32)`. The
private key is `xwSeed` itself (not any HPKE DeriveKeyPair).

```
lockFingerprint = SHA-256("EGGY-PQ-RCLOCK-FP-V1" ‖ 0x647a ‖ 0x0001 ‖ 0x0002 ‖ len(pk) 2 ‖ pk)
```

## 3. Opening

1. The code's `lockFingerprint` must equal the header's; otherwise `wrong-code` (a code of another backup, or of the
   other environment: the keys depend on `env`).
2. `DK` = HPKE open (RFC 9180 base mode; KEM 0x647a X-Wing, KDF 0x0001 HKDF-SHA256, AEAD 0x0002 AES-256-GCM; single shot):
   X-Wing Decapsulate(`xwSeed`, `rc.enc`) gives the shared secret (`ssM = ML-KEM-768.Decaps(dkM, enc[0..1088))`,
   `ctX = enc[1088..1120)`, `ssX = X25519(skX, ctX)`, `ss = SHA3-256(ssM ‖ ssX ‖ ctX ‖ pkX ‖ "\.//^\")`); KeySchedule with
   `info = "EGGY-SEED-RCLOCK-V3"`; AES-256-GCM open of `rc.ct` (32 bytes of DK ‖ 16-byte tag) with `aad = ctxRc`.
   This is the standard X-Wing Decapsulate, which never fails: there is no X25519 non-contributory (all-zero) check, and
   an all-zero `ssX` is used as 32 zero bytes (libraries that refuse it, such as Node.js `crypto`, need a workaround).
3. `content = AES-256-GCM open(key = DK, nonce = payload.nonce, aad = ctxPl, payload.ct)`.

A failure in 2 or 3 is `damaged` (the file was changed; a changed `enc` is rejected implicitly and ends in the tag).

## 4. The content

UTF-8 JSON (the app writes JCS, which has no escapes in this content), read and checked strictly like the header
(section 1): escapes decoded, every check below on the decoded values. Checks, in this order:

1. not UTF-8, not JSON (as in section 1), a duplicate key, nesting deeper than 16, not an object, or `v` present (`null`
   included) but not a string: `damaged`; `v` not `"3"`: `content-version`;
2. exactly these 11 keys (`gen` may be left out in `test`): `damaged`;

| Key | |
|---|---|
| `v` | `"3"` |
| `account` | 32 bytes: the account id of index 0 (section 5) |
| `secret` | `{entropy, kind: "bip39"}` with 16, 20, 24, 28 or 32 bytes of entropy (12 to 24 words), or `{key: 32 bytes, kind: "secp256k1", pqSeed: 64 bytes}` (a wallet imported from a private key; its EGGY accounts come from `pqSeed`, never from `key`) |
| `keys` | an array of at most 400 entries, `keys[0]` first (below) |
| `chainsOn` | an object (not read by the tool) |
| `rcLock` | `null` or `{hpke: "<kem>-<kdf>-<aead>" (decimal, no leading zeros, each ≤ 65535), pub: 1,216 bytes}` |
| `rcSign` | `null` or `{pub: 1,984 bytes, t: "0x" + 4 lowercase hex digits}`; `rcLock`, `rcSign` both present or both `null` |
| `exports` | at most 1000: `{at, kind: "mnemonic" / "pqseed"}` or `{address, at, kind: "privkey", path}` (path of this environment or `"imported"`, address EIP-55 or base58 of 32 bytes) (`kind` is not checked against `secret`) |
| `origin` | `"generated"` or `"imported-mnemonic"` with bip39; `"imported-key"` with secp256k1 |
| `gen` | `null` or `eggy-keys-core/` followed by 1 to 4 digits without a leading zero; in `main` it must be there and not `null`; in `test` it may be `null` or left out (both give the warning `no-gen`) |
| `createdAt` | decimal |

3. any value not of the form above (uppercase hex included, `key` not a valid secp256k1 scalar, `gen` `null` in `main`
   included): `damaged`;
4. `keys` empty: `content-mismatch`; `keys[0]` not an object, neither shape below, or an EGGY entry written wrongly:
   `damaged`; `keys[0]` an address entry, or an EGGY entry that is not index `"0"`, `keyGen` `"0"`, `keyType` `"0x0101"`
   with `account` equal to the top-level one: `content-mismatch`;
5. the index-0 account id derived from the seed (section 5) differs from `account`: `content-mismatch`.

`keys` entries: EGGY `{account: 32 bytes, index: "0".."99", keyGen: "0".."65535", keyType: 2 bytes}`; EVM / Solana
`{address, curve: "secp256k1" / "ed25519", path}` (all strings). After `keys[0]`, an entry is dropped (counted in
`keysDropped`, the rest is read) when: it is not an object, it is neither shape, or an EGGY entry written wrongly; its
`keyType` is not `0x0101`; same EGGY index, same EVM index (or a second `"imported"`), or same Solana index as an entry
kept before it; its EGGY `account` is not the one derived for its index; an EVM path that is not this environment's
canonical path (`main` `m/44'/60'/0'/0/i`, `test` `m/44'/1'/0'/0/i`, `i` 0..99 without leading zeros) or `"imported"`;
`"imported"` in a bip39 backup, or any other EVM path in a secp256k1 one; a Solana path that is not `m/44'/501'/i'/0'`
(`test` `m/44'/1'/i'/0'`), or any Solana entry in a secp256k1 backup; an address that is not the derived one
(`"imported"`: the address of `key`); any other curve.

After opening with the code (section 2), two checks only warn (the phrase is still given; the app refuses such a file):
`rc-sign-mismatch` when `rcSign` is `null`, `t` is not `"0x0101"` or `pub` is not the code's `codePubKey`;
`rc-lock-mismatch` when `rcLock` is `null`, `hpke` is not the header's or `pub` is not the code's X-Wing `pk`.

## 5. Phrase, accounts and addresses

- Phrase: BIP-39, English word list, from the entropy (no passphrase). Seed: PBKDF2-HMAC-SHA512(phrase, "mnemonic", 2048,
  64 bytes). A secp256k1 backup's seed is its `pqSeed`.
- EGGY account `i` (0..99): `PRK = HKDF-Extract(SHA-512, salt = "EGGY-PQ-SEED-V1", IKM = seed)`;
  `ξ = HKDF-Expand(SHA-512, PRK, info(0x0101, 0x0011, 0x01, chainId, i, 0), 32)`,
  `edSeed = HKDF-Expand(SHA-512, PRK, info(0x0101, 0x0003, 0x01, chainId, i, 0), 32)`;
  `pubKey = ML-DSA-65.KeyGen_internal(ξ).pk (1,952) ‖ Ed25519 public key of edSeed (32)`;
  account id = `SHA-256(SHA-256("eggy.crypto.mldsa65ed25519.v1.PubKey") ‖ pubKey)`; its `eggy1…` address is BIP-173
  bech32 (not bech32m) with HRP `eggy` of the account id's first 20 bytes. The account id is always that of key
  generation 0.
- EVM index `i`: BIP-32 secp256k1, path above; address = last 20 bytes of Keccak-256 of the uncompressed public key,
  EIP-55. A secp256k1 backup's only EVM address is that of `key`.
- Solana index `i`: SLIP-0010 ed25519, path above; address = base58 of the public key.

Tata Recover prints the phrase (or `key` and `pqSeed`), the EGGY accounts (index 0 and the EGGY entries kept), EVM and
Solana index 0 derived from the seed (a secp256k1 backup: the address of `key`), the address entries kept, and how many
entries were dropped.

## Appendix A. Version 1 (`eggy-seed` v1, read by tata-recover 0.1.x)

What Tata Recover reads, enough to write an independent reader. Byte strings are written as `0x` + lowercase hex.
`‖` is concatenation. JCS is the JSON Canonicalization Scheme (RFC 8785).

### A.1. The file

One JSON object, at most 64 KiB (65,536 bytes), written by the app in JCS form; readers accept any JSON layout
(whitespace, key order), and the `fileSha256` that Tata Recover prints is over the file's bytes as read. Numbers are
decimal strings: `"0"` or digits without a leading zero, below 2^63. Byte strings in the header are `0x` + lowercase hex
of exactly the stated length (only `payload.ct` and `oprf.serverPub` also accept uppercase hex). Duplicate keys, nesting
deeper than 16 (the outermost object is level 1) and unknown keys are rejected. `kdf`, `oprf`, `rcLock`, `pw` and `rc`
may also be left out, which reads the same as `null`; every other key in the table must be there.

| Key | Value |
|---|---|
| `format` | `"eggy-seed"` |
| `v` | `"1"` (anything else: a newer format, refuse) |
| `env` | `"main"` (real money) or `"test"` (test networks) |
| `backupId` | 16 bytes |
| `seq`, `createdAt`, `updatedAt` | decimal strings (seconds) |
| `kdf` | `null` or `{alg: "argon2id", ver: "19", mKiB, t, p, salt: 16 bytes}`: backup-password lock |
| `oprf` | `null` or `{suite, mode: "1", keyVersion, serverPub}`: backup-password lock (server part). The app writes `suite` `"ristretto255-SHA512"` and a 32-byte `serverPub` (ristretto255 encoding); since that lock is not opened offline, readers only check that `suite` is a string, `keyVersion` a decimal string and `serverPub` `0x` + hex of any number of bytes (0 included; an odd number of hex digits, such as `0x123`, is not a whole number of bytes and is `not-backup`) |
| `rcLock` | `null` or `{lockFingerprint: 32 bytes, hpke: "16-1-2"}` |
| `pw` | `null` or `{nonce: 12 bytes, ct: 48 bytes}`: backup-password lock |
| `rc` | `null` or `{enc: 65 bytes, ct: 48 bytes}`: recovery-code lock |
| `payload` | `{nonce: 12 bytes, ct: at least 16 bytes}`: the encrypted content |

Checks, in this order; the first that fails decides the error code Tata Recover reports (ci/INDEPENDENT.md):

1. larger than 64 KiB: `too-large`; not JSON, duplicate key, too deep, not an object, `format` not `"eggy-seed"`: `not-backup`;
2. `v` not `"1"`: `version`; `env` not `"main"` / `"test"`: `env`;
3. a top-level key outside the table: `not-backup`;
4. `kdf` (when an object): `alg` not `"argon2id"` or `ver` not `"19"`: `unsupported-header`; a key outside the six:
   `not-backup`; `mKiB`, `t`, `p` not decimal strings fitting 32 bits, or `salt` not 16 bytes: `not-backup`; below the
   floor (`mKiB` < 65536, `t` < 3, or `p` ≠ 4) or above the ceiling (`mKiB` > 262144 or `t` > 8): `unsupported-header`.
   The password lock is not used by the tool, but a newer app may write other settings, hence its own code. The whole
   file is refused either way (the app does the same). Tata Recover's message: for an unknown `alg` / `ver` or values
   above the ceiling, a newer app may have written the file, get the latest tool; for values below the floor or `p` ≠ 4,
   and for `alg` `"argon2id"` with a decimal `ver` below 19 (an older Argon2 version, such as 16), which no app version
   writes, the header was changed or damaged;
5. everything else in the table (shapes, lengths, `oprf.mode` = `"1"`, `hpke` = `"16-1-2"`), and the lock combination:
   at least one of `pw` / `rc`; `kdf` present exactly when `pw` is; `oprf` only with `kdf`; `rc` present exactly when
   `rcLock` is: `not-backup`;
6. no `rc`: `no-code-lock` (Tata Recover needs `rc` and `rcLock`).

The content is encrypted under a random 32-byte data key DK. DK is locked twice: by the backup password (needs the Tata
server's OPRF key, so it cannot be opened offline) and by the recovery code (`rc`, this document). A file has at least
one of the two; Tata Recover needs `rc` and `rcLock`.

Context values (they bind the header to the ciphertexts):

```
ctxRc = SHA-256("EGGY-SEED-RC-V1" ‖ JCS({format, v, env, backupId, rcLock}))
ctxPl = SHA-256("EGGY-SEED-PL-V1" ‖ JCS({format, v, env, backupId}))
```

computed from the values as read, not from the file's bytes: JSON escapes decoded, each value written again in the form
of the table above (hex in lowercase), then JCS (`rcLock` is the same object, `{hpke, lockFingerprint}`). The fields bound
here accept only one spelling, so this differs from the file's text only when the file uses JSON escapes.

### A.2. The recovery code

28 characters from the Crockford alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, 5 bits each, most significant first:
140 bits = 16 bytes of entropy `E` ‖ 12-bit check, where the check is the first 12 bits of
`SHA-256("EGGY-RC-CHK-V1" ‖ E)`. The app reads a code typed on its own keyboard: uppercase, drop spaces and `-`, read `O`
as `0` and `I` / `L` as `1`. Tata Recover reads at most 1,024 bytes of the code: from the code file (`--rc-file`) its
first 1,024 bytes (a byte-order mark counts), and nothing after them is read; from standard input line by line, until
the lines read so far hold 28 characters (or more), at most 1,024 bytes in all (every line counts towards the same 1,024).
While they hold fewer than 28 and no byte that is not allowed, it says on stderr how many are still missing and reads the
next line; a byte that is not allowed is `code-char` as soon as its line is read, in the first line or any later one; at
the end of the input (or of the 1,024 bytes) with fewer than 28, `code-short`. It reads those bytes the same way and
also drops tabs, CR and LF (a final line break, Windows CRLF) and a UTF-8 byte-order mark at the very start. It reads
byte by byte (the file need not be UTF-8), in this order:

1. the first byte read that is none of the above (any other character, including `U`, a no-break space or any non-ASCII
   byte): `code-char` at once, whatever the length;
2. fewer than 28 characters: `code-short`;
3. more than 28, or a wrong check: `code-typo`.

A code file that can be opened and read is never `io`, whatever its length or bytes; `io` is only for a file that cannot
be opened or read.

Two P-256 key pairs come from `E`:

```
PRK      = HKDF-Extract(SHA-256, salt = "EGGY-RC-V1", IKM = E)
lock key = DeriveKeyPair(HKDF-Expand(PRK, "EGGY-RC-DEC-V1", 32))     RFC 9180 7.1.3, DHKEM(P-256, HKDF-SHA256)
sign key = DeriveKeyPair(HKDF-Expand(PRK, "EGGY-RC-SIGN-V1", 32))    same
lockFingerprint = SHA-256(lock public key, 65 bytes uncompressed)
```

### A.3. Opening

1. `lockFingerprint` in the file must equal the code's; otherwise this is not the code of this backup.
2. `DK = HPKE open` (RFC 9180 base mode; KEM 0x0010 DHKEM(P-256, HKDF-SHA256), KDF 0x0001 HKDF-SHA256, AEAD 0x0002
   AES-256-GCM; single shot) with the lock private key, `enc = rc.enc`, `info = "EGGY-SEED-RC-V1"`, `aad = ctxRc`,
   ciphertext `rc.ct` (32 bytes of DK ‖ 16-byte tag).
3. `content = AES-256-GCM open(key = DK, nonce = payload.nonce, aad = ctxPl, payload.ct)` (ciphertext ‖ 16-byte tag).

A failure in 2 or 3 after 1 succeeded means the file was changed or damaged.

After the content is read (section 4), Tata Recover compares two optional content fields with the code's own public keys
(65 bytes uncompressed): `rcSignPub` with the signing key and `rcLockPub` with the lock key. A field that is absent or
different only adds a warning (`rc-sign-mismatch`, `rc-lock-mismatch`); the phrase is still given. The app refuses such
a file, and an honest writer cannot produce one. A content whose `rcLockPub` is not this code's may be an older version
of the same backup put under a newer header (the content is bound to `backupId`, not to `seq` or the lock), so its
`keys` list may miss addresses added later: derive a few more addresses in the wallet you import the phrase into.

### A.4. The content

UTF-8 JSON (the app writes JCS). Every string value in it is read as written, without JSON escape sequences: a string
containing a backslash escape is rejected. Unknown keys (at any level), duplicate keys and wrong types are rejected.

| Key | |
|---|---|
| `v` | `"1"` or `"2"` |
| `address` | EVM address of index 0 (EIP-55) |
| `secret` | `{kind: "bip39", entropy}`; `entropy` is `0x` + 32 lowercase hex digits (16 bytes) |
| `keys` | `[{curve, path, address}]`, at least one, at most 200; `keys[0]` is EVM index 0 (`curve: "secp256k1"`, `address` equal to the top-level one). v1: exactly one entry |
| `rcLockPub`, `rcSignPub` | optional; `null` or `0x` + 130 lowercase hex digits (65 bytes) |
| `chainsOn` | optional, v2 only (`null` is the same as absent): `{chain key: {on: bool, sync?: [index, ...]}}` |
| `exports` | optional, at most 1000: `[{at, kind, path?, address?}]` (`null` is not accepted) |
| `origin` | optional string (absent or `null`: `"generated"`) |
| `createdAt` | optional string (`null` is the same as absent); when it reads as an unsigned 64-bit decimal (Rust `u64::from_str`: an optional `+`, leading zeros allowed) that number, otherwise 0 |
| `gen` | optional (`null` is the same as absent); `eggy-keys-core/` followed by 1 to 4 digits without a leading zero; absent in early backups |

Checks, in this order (the first that fails decides the error):

1. not JSON or no string `v`: `damaged`; `v` not `"1"` / `"2"`: `content-version`;
2. shape (unknown key, escape, wrong type, duplicate key), `keys` empty or longer than 200, v1 with more than one key or
   with a `chainsOn` object: `damaged`;
3. `secret.kind` not `"bip39"`, `keys[0].curve` not `"secp256k1"`, `keys[0].address` not equal to `address`: `damaged`;
4. the environment is `keys[0].path`: exactly `m/44'/60'/0'/0/0` is `main`, exactly `m/44'/1'/0'/0/0` is `test`; any other
   path: `content-mismatch`;
5. `gen` present but not of the form above, `entropy` not 16 bytes of lowercase hex: `damaged`;
6. the EVM index-0 address derived from the entropy (section 5) differs from `address`: `content-mismatch`;
7. `keys[1..]`: a `curve` other than `"secp256k1"` / `"ed25519"`: `damaged`. Any other problem with an entry (path not
   the canonical one of this environment, index over 99, address not the derived one, same curve and index as an
   earlier kept entry) only drops that entry from the app's view; Tata Recover lists it with its status;
8. `chainsOn`: for a chain key this environment knows (below), the value must be `{on, sync}` for EVM and `{on}` for
   Solana; `sync` strictly increasing, no 0, each at most 99, each fitting 32 bits. Keys the environment does not know
   are kept as written (still only `{on: bool, sync?: [non-negative 32-bit integers]}`). Otherwise `damaged`. More than
   32 keys is not an error: every value is still checked as above; the app keeps every key the environment knows and,
   of the others, the first ones in JCS key order up to 32 keys in all (the rest are only counted). Tata Recover does
   not print `chainsOn`;
9. `exports`: `at` a decimal string (`"0"` or no leading zero, fitting 64 bits); `path` and `address` either both
   absent or both present, present only in v2; `kind` `"mnemonic"` (without `path`) or `"privkey"`; with `path`, the path
   is the canonical EVM or Solana path of this environment (index at most 99) and the address is EIP-55 (EVM) or base58
   of 32 bytes (Solana). Otherwise `damaged`;
10. `rcLockPub` / `rcSignPub` present but not 65 bytes of lowercase hex: `damaged`;
11. the content's environment differs from the file's `env`: `content-mismatch`.

Chain keys an environment knows: `main`: EVM `"1"`, `"56"`, `"196"`, `"999"`, `"4663"`, `"9988"`, Solana
`"solana:mainnet"`; `test`: EVM `"9989"`, Solana `"solana:devnet"`; both: the EVM test networks `"11155111"`, `"97"`,
`"1952"`, `"998"`, `"46630"`.

### A.5. Phrase and addresses

- Phrase: BIP-39, English word list, from the 16-byte entropy (12 words; no passphrase).
- EVM index `i`: BIP-32 secp256k1, path `m/44'/60'/0'/0/i` (`test`: `m/44'/1'/0'/0/i`); address = last 20 bytes of
  Keccak-256 of the uncompressed public key (without the 0x04 prefix), EIP-55 checksummed. The same address is used on
  every EVM chain.
- Solana index `i`: SLIP-0010 ed25519, path `m/44'/501'/i'/0'` (`test`: `m/44'/1'/i'/0'`); address = base58 of the
  32-byte public key.
- Indexes are 0 to 99, written in decimal without leading zeros; any other spelling of a path is not a path of that
  family. `test` backups use coin type 1 on purpose, so ordinary wallets do not show their addresses (they never hold
  real money).

Tata Recover prints index 0 of both, derived from the entropy, and checks every entry of `keys` against the phrase.
