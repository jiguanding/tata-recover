# Independent implementation check

`tata-recover` reuses the app's own key-core code. To catch a mistake shared by the app and the tool, a second
implementation is compared with the tool on every test vector in CI (`independent` job in `.github/workflows/ci.yml`).
It is in `independent/` (see `independent/README.md`): written separately from `tata-recover` and the Tata app, in a
different language (JavaScript for Node.js), without looking at their source code; it follows `FORMAT.md`, this contract
and the public standards. CI runs it with Node.js 24 on Linux and macOS.

## Contract

Put an executable at `independent/run` (or point `INDEPENDENT_RUN` to one). It is called as

```
independent/run <backup-file> <code-file>
```

and must behave exactly like `tata-recover --json --rc-file <code-file> <backup-file>`:

- **stdout**: the same bytes. One line of JSON, keys sorted (byte order), no spaces, then `\n` (output version 2, tata-recover
  0.2, v3 backups). `index` and `keysDropped` as JSON numbers (`index` is `null` for the `"imported"` EVM address),
  `hasPasswordLock` as a boolean, everything else as strings, `null` where empty. Opened: `account, backupId,
  content{createdAt, gen, origin, v}, derived[{address, chain, index, path}], eggy[{account, address, index}], env,
  fileSha256, format, hasPasswordLock, key, keysDropped, listed[{address, chain, index, path}], mnemonic, outputVersion,
  pqSeed, seq, updatedAt, v, warnings[]`. Failed: `{"error":"<code>","outputVersion":"2"}`.
- **string escaping** (serde_json's): `"` → `\"`, `\` → `\\`, U+0008 → `\b`, U+000C → `\f`, U+000A → `\n`, U+000D → `\r`,
  U+0009 → `\t`, any other character below U+0020 → `\u00xx` (lowercase hex); everything else, including `/`, U+007F and
  all non-ASCII characters, as raw UTF-8 (so not Python's default `ensure_ascii`). In practice every printed string is
  ASCII.
- **exit code**: `0` opened, `2` could not open, `3` could not read a file.
- `mnemonic` is the phrase of a bip39 backup (words separated by one space), else `null`; `key` and `pqSeed` are the
  content's `secret.key` / `secret.pqSeed` of a secp256k1 backup, else `null`. `account` is the content's `account`.
  `eggy` is index 0 then the EGGY entries kept from `keys` (FORMAT.md section 4), sorted by index, each with its account
  id and `eggy1…` address. `derived` is EVM index 0 then Solana index 0 derived from the seed (`chain` `evm` / `solana`);
  for a secp256k1 backup only `{chain: "evm", index: null, path: "imported", address of key}`. `listed` is the EVM and
  Solana entries of `keys` that are kept, in the content's order; `keysDropped` counts the entries dropped after `keys[0]`.
  `content.v` is `"3"`; `content.gen` the content's `gen` or `null`; `seq`, `updatedAt`, `content.createdAt` the decimal
  strings as read (JSON escapes decoded).
- `warnings`, in this order when present: `test-env`, `no-gen` (content `gen` absent or `null`), `rc-sign-mismatch`,
  `rc-lock-mismatch` (FORMAT.md section 4, last paragraph), `list-mismatch` (`keysDropped` > 0).
- Error codes, in the order the checks run (FORMAT.md sections 1 to 4): `too-large`, `not-backup`, `unsupported-header`
  (a `v` other than `"3"`), `env`, `not-backup`, `unsupported-header` (`kdf` bounds), `not-backup`, `no-code-lock`, then
  the code: `code-char`, `code-short`, `code-typo`; then `wrong-code` (fingerprint differs), `damaged` (HPKE or AES-GCM
  fails, or the content fails FORMAT.md section 4 step 1: not UTF-8, not JSON, a duplicate key, too deep, not an object,
  or `v` present (`null` included) but not a string), `content-version` (`v` not `"3"`), then `damaged` and
  `content-mismatch` in the order of FORMAT.md section 4 steps 2 to 5. `io` (exit 3) only when the backup file or the
  code file cannot be opened or read; a code file that is read but is not UTF-8 is `code-char`. The backup file is read
  and checked first (FORMAT.md section 1, steps 1 to 7); only then is the code file opened. A header that fails gives
  its own error even when the code file cannot be opened; `io` for the code file comes only after the header passed.
- The code file is read as bytes, and only its first 1,024 bytes: whatever follows them is never read (not even a byte
  that is not allowed). A UTF-8 byte-order mark at the very start of the code file is dropped (FORMAT.md section 2); it
  counts towards the 1,024 bytes. Standard input (FORMAT.md appendix A.2) is not compared.

Implementation notes (not part of the contract). The usual JSON libraries differ from FORMAT.md section 1 in ways that
change the result: Python's `json` accepts `NaN`, `Infinity` and `-Infinity` (refuse them with `parse_constant`) and, in
current versions, raises an error on an integer of more than 4,300 digits (read integers by their syntax alone, for
example with `parse_int=str`); Python's `json.loads` given bytes drops a leading byte-order mark and accepts
UTF-8-encoded surrogates (decode the bytes as strict UTF-8 first); Go's `encoding/json` fails on `1e400` unless
`Decoder.UseNumber` is used, replaces bytes that are not UTF-8 with U+FFFD and matches struct field names without regard
to case; serde_json fails on `1e400` unless built with `arbitrary_precision`, and its `Value` keeps the last of two
duplicate keys; JavaScript's `JSON.parse`, Python's `json` and Go's `encoding/json` keep the last of two duplicate keys
without an error and accept a lone surrogate (Go turns it into U+FFFD), so both need a check of their own; `TextDecoder`
drops a leading byte-order mark unless `ignoreBOM: true` is given, and replaces bytes that are not UTF-8 unless
`fatal: true` is given; Python's `json.loads` given bytes also reads UTF-16 and UTF-32; Node.js
`Buffer#toString('utf8')` and `fs.readFileSync(path, 'utf8')` replace bytes that are not UTF-8 without an error (and
keep a leading byte-order mark); Go's `encoding/json` and serde's derived structs ignore unknown keys unless
`DisallowUnknownFields` / `deny_unknown_fields` is used.

The cases, with the exact expected stdout and exit code, are in `vectors/backend/vectors/keys/opentool-3.json`,
`vectors/backend/vectors/keys/opentool-4.json`, `vectors/backend/vectors/keys/opentool-5.json`,
`vectors/backend/vectors/keys/opentool-6.json` and `vectors/backend/vectors/keys/opentool-7.json` (output version 2; a
case gives the backup file as `file`, or as `fileHex` (the raw bytes in hex, when they are not UTF-8); it gives the code
file as `code`, or as `codeHex` (the raw bytes in hex, when they are not UTF-8), or as `"codeMissing": true` with `code`
`null`: the code-file argument is then a path where no file exists; a case whose content was edited and sealed again
also gives that content as `content`, or as `contentHex` when it is not UTF-8). A file larger than 512 KiB (`too-large`)
is not in the vectors (one case would be half a megabyte). `opentool-1.json` and `opentool-2.json` are the sets of
tata-recover 0.1 (v1 backups, output version 1), kept as history: 0.2 answers every v1 file with `unsupported-header`.
The file format is in [FORMAT.md](../FORMAT.md).

Run locally: `sh ci/independent.sh` (builds the release binary if needed; `INDEPENDENT_VECTORS` names other vector
files; `release/release.sh` ignores it and always checks `opentool-3.json`, `opentool-4.json`, `opentool-5.json`,
`opentool-6.json` and `opentool-7.json`, and a vector set with no cases fails).

CI runs the comparison with `INDEPENDENT_REQUIRED=1`: without an executable `independent/run` the CI job fails (run
locally without that variable, `ci/independent.sh` skips the comparison with a notice). `release/release.sh` also
requires it and refuses to release without it unless `ALLOW_NO_INDEPENDENT=1` is set, which it writes into
`dist/RELEASE-NOTES.txt`.
