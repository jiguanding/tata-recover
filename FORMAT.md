# Backup file format (`eggy-seed` v1)

What Tata Recover reads, enough to write an independent reader. Byte strings are written as `0x` + lowercase hex.
`‖` is concatenation. JCS is the JSON Canonicalization Scheme (RFC 8785).

## 1. The file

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

## 2. The recovery code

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

## 3. Opening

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

## 4. The content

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

## 5. Phrase and addresses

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
