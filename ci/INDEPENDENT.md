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

- **stdout**: the same bytes. One line of JSON, keys sorted (byte order), no spaces, then `\n`. `index` as a JSON number,
  `hasPasswordLock` as a boolean, everything else as strings, `null` where empty. Opened: `backupId, content{createdAt, gen,
  origin, v}, derived[{address, chain, index, path}], env, fileSha256, format, hasPasswordLock, listed[{address, curve,
  index, path, status}], mnemonic, outputVersion, seq, updatedAt, v, warnings[]`. Failed: `{"error":"<code>","outputVersion":"1"}`.
- **string escaping** (serde_json's): `"` → `\"`, `\` → `\\`, U+0008 → `\b`, U+000C → `\f`, U+000A → `\n`, U+000D → `\r`,
  U+0009 → `\t`, any other character below U+0020 → `\u00xx` (lowercase hex); everything else, including `/`, U+007F and
  all non-ASCII characters, as raw UTF-8 (so not Python's default `ensure_ascii`). In practice the content cannot hold
  escapes (FORMAT.md section 4), but `origin` and the `keys` strings may hold non-ASCII text.
- **exit code**: `0` opened, `2` could not open, `3` could not read a file.
- `derived` is EVM index 0 then Solana index 0 (`chain` is `evm` / `solana`), derived from the entropy. `listed` follows the
  content's `keys` in order, `keys[0]` included, with `index` the index in the path and `status` `match` (derived again,
  same address), `mismatch` (path of this environment, different address), `unknown` (path not of this environment;
  `index` is `null`), or `duplicate` (a `match` with the same curve and index as an earlier `match` entry).
  `content.v` is the content's `v`; `content.gen` its `gen` or `null`; `origin` / `createdAt` as in FORMAT.md section 4.
- `warnings`, in this order when present: `test-env`, `no-gen` (content has no `gen`), `rc-sign-mismatch` (content
  `rcSignPub` is not the code's signing key, or is absent), `rc-lock-mismatch` (content `rcLockPub` is not the code's lock
  key, or is absent; FORMAT.md section 3), `list-mismatch` (some `listed` entry is not `match`; `unknown` counts).
- Error codes, in the order the checks run (details in FORMAT.md sections 1 and 4): `too-large`, `not-backup`, `version`,
  `env`, `unsupported-header`, `no-code-lock`, then the code (FORMAT.md section 2): `code-char` (as soon as a byte that is
  not allowed is met within the bytes read, whatever the length), `code-short`, `code-typo`; then `wrong-code`
  (fingerprint differs), `damaged` (HPKE or AES-GCM fails, or the content is malformed), `content-version`,
  `content-mismatch`. `io` (exit 3) only when the backup file or the code file cannot be opened or read; a code file that
  is read but is not UTF-8 is `code-char`.
- The code file is read as bytes, and only its first 1,024 bytes: whatever follows them is never read (not even a byte
  that is not allowed). Dropping a UTF-8 byte-order mark at its start is the tool's own input handling and not part of
  this contract; the vector codes have no byte-order mark. Standard input (read line by line until 28 characters are in, at most 1,024 bytes in all; FORMAT.md
  section 2) is not compared.

The cases, with the exact expected stdout and exit code, are in `vectors/backend/vectors/keys/opentool-2.json` (current
output; a case gives the code file as `code`, or as `codeHex`, the raw bytes in hex, when they are not UTF-8).
`opentool-1.json` is the earlier set, kept as history: the same first 49 cases before the `rc-lock-mismatch` warning
existed (7 of them now also carry that warning). The file format is in [FORMAT.md](../FORMAT.md).

Run locally: `sh ci/independent.sh` (builds the release binary if needed; `INDEPENDENT_VECTORS` names other vector files;
`release/release.sh` ignores it and always checks `opentool-2.json`, and a vector set with no cases fails).

CI runs the comparison when `independent/run` exists and skips it (with a notice) otherwise; `release/release.sh`
refuses to release without it unless `ALLOW_NO_INDEPENDENT=1` is set, which it writes into `dist/RELEASE-NOTES.txt`.
