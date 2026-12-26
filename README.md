# Tata Recover

[中文说明](README.zh-CN.md)

Tata Recover opens your Tata wallet backup file with your **recovery code**, on your own computer, **without the
internet, the Tata app or any Tata server**, and shows the recovery phrase inside it (12 to 24 words; for a wallet that
was imported from a private key, that key and its pqSeed) together with the addresses and EGGY accounts it controls. With
that phrase you can move your money to any wallet you choose.

Use it if your phone is lost, the app no longer works for you, or Tata is not around any more. Your money never depended
on us: the backup file plus the recovery code are enough.

Published by Oovix Inc., the company behind Tata.

## What you need

- **The backup file**: `eggy-backup-xxxxxxxxxxxxxxxx.v1.json` (test-network backups end in `.test.v1.json`). The app keeps
  it in your iCloud Drive (or where you exported it). Any copy of the file works; it is encrypted.
- **The recovery code**: 28 letters and digits, shown in the app when you set it (it may be written in groups of four,
  like `208H-44RM-...`). Lowercase, spaces and dashes are fine; `O` is read as `0`, `I` and `L` as `1`.

**Which version.** This version (0.2 and later) opens backups in the post-quantum format v3 (header `"v":"3"`). Backups
written before it (header `"v":"1"`) are opened by the earlier tool, **tata-recover 0.1.x**, which stays on the release
page; given such a file this version stops with `unsupported-header` and says so.

A backup that only has a **backup password** and no recovery code cannot be opened with this tool: the password lock also
needs a key held by the Tata server. In that case open the backup in the app, or set a recovery code in the app first.

## Download and check the signature

Each release has one binary per platform, a `SHA256SUMS` file and its signature `SHA256SUMS.sig`:

| Platform | File |
|---|---|
| macOS, Apple silicon | `tata-recover-<version>-aarch64-apple-darwin` |
| macOS, Intel | `tata-recover-<version>-x86_64-apple-darwin` |
| Linux x86_64 (static, any distribution) | `tata-recover-<version>-x86_64-unknown-linux-musl` |
| Linux ARM64 (static) | `tata-recover-<version>-aarch64-unknown-linux-musl` |
| Windows x86_64 | `tata-recover-<version>-x86_64-pc-windows-msvc.exe` |

The signature is an OpenSSH Ed25519 signature (`ssh-keygen -Y`, namespace `tata-recover`), made with a key used only
for these releases. Its public key and fingerprint are published in three places that should all agree: the download
page on the Tata website, the **Recovery kit** page in the Tata app, and [`release/allowed_signers`](release/allowed_signers)
in this repository. **Trust only the key from these three places**: never a key file downloaded together with the
binaries (whoever can replace the downloads could replace it too). Then:

```sh
sh release/verify.sh SHA256SUMS SHA256SUMS.sig      # checks the signature, then the hashes of the files you downloaded
```

or by hand (`ssh-keygen` ships with macOS, Linux and Windows 10 and later):

```sh
ssh-keygen -Y verify -f release/allowed_signers -I release@tata-recover -n tata-recover -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c SHA256SUMS --ignore-missing         # Linux: sha256sum -c SHA256SUMS --ignore-missing
```

Windows (PowerShell): you need OpenSSH 8.1 or later (built into Windows 11; check with `ssh -V`: the 7.7 shipped with
early Windows 10 has no `ssh-keygen -Y`). Compare `Get-FileHash` with the line in `SHA256SUMS` (case does not matter):

```powershell
ssh-keygen -Y verify -f release\allowed_signers -I release@tata-recover -n tata-recover -s SHA256SUMS.sig < SHA256SUMS
Get-FileHash .\tata-recover-*.exe -Algorithm SHA256
```

(Windows PowerShell 5 has no `<` redirection: run it as `cmd /c "ssh-keygen -Y verify ... < SHA256SUMS"`.)

On macOS, a downloaded binary is quarantined: `xattr -d com.apple.quarantine tata-recover-*` and `chmod +x tata-recover-*`.

### Or build it yourself

The build is reproducible: the same source and toolchain give the same bytes.

```sh
rustup toolchain install 1.99.1          # the version in rust-toolchain.toml
cargo build --release --locked -p eggy_recover
sh release/build.sh                      # what releases use: fixed flags and paths, prints SHA256SUMS to compare
```

## Use it

Disconnecting from the internet first is a good idea (the tool never connects anyway).

```sh
tata-recover eggy-backup-xxxxxxxxxxxxxxxx.v1.json
```

It asks for the recovery code without showing what you type. You may type it in several pieces, pressing Enter after
each: until 28 characters are in, the tool says how many are still missing (a character that is not allowed is reported
at once; if you typed one wrong, press Ctrl+C and start over, and if the terminal then stops showing what you type,
see the Ctrl+C note under the options). Then it prints (to the screen only: when the output is
redirected to a file or a pipe the tool refuses; use `--json` if you really mean it):

- the **recovery phrase** (12 to 24 words, in order), between warnings; for a wallet imported from a private key, the
  **EVM private key and the pqSeed** instead (copy both: the EGGY account keys come from the pqSeed);
- the **EGGY accounts**: index 0 (derived from the phrase or the pqSeed and checked against the backup) and the ones the
  backup records, as `eggy1…` and as the 32-byte account id;
- the **addresses derived from the phrase**: index 0 for EVM chains (the same `0x` address on BNB Smart Chain, Ethereum,
  X Layer and the other EVM chains) and for Solana. These are computed from the phrase, not copied from the file;
- the **addresses recorded in the backup file** that derive again to the same address; entries that do not are counted
  and skipped.

Options:

| Option | |
|---|---|
| `--rc-file <file>` | read the code from a file instead of typing it (keep the file `chmod 600`; the tool warns otherwise) |
| `--json` | one line of JSON for scripts (it contains the phrase) |
| `--lang zh` / `--lang en` | message language (default: `LANG`; usually unset on Windows, so English) |

**Windows**: the typed code cannot be hidden (it shows on screen; the tool says so). Prefer `--rc-file`, and delete that
file afterwards. **If you press Ctrl+C while typing the code**, the terminal may stop showing what you type: type
`stty echo` and Enter (blind) to fix it.

Exit codes: `0` opened, `1` wrong usage (or text output not going to a terminal), `2` could not open (wrong code,
damaged file, ...), `3` could not read a file or write the output.
Every failure has a plain message, and with `--json` a stable code such as `{"error":"wrong-code","outputVersion":"2"}`.
`internal` means the tool itself is broken (for example its built-in word list is not the published one): your backup
is not the problem; get the tool again from the release page and check its signature.

## After you have the phrase

Import it into a wallet you trust that supports standard BIP-39 phrases (EVM path `m/44'/60'/0'/0/0`, Solana
`m/44'/501'/0'/0'`), check that it shows the addresses above, and move your funds to a **new** wallet whose phrase only
you have seen. Then close the terminal window and clear its history. A wallet imported from a private key: import that key; to get back
the same Eggy ID in the Tata app later, give the pqSeed together with it.

**Test-environment backups** (file names ending in `.test.v1.json`; the tool says "test-environment backup") use coin
type 1 paths (EVM `m/44'/1'/0'/0/0`, Solana `m/44'/1'/0'/0'`) on purpose, so wallets such as MetaMask or Phantom show
other addresses for that phrase. They never hold real money.

**Keep the phrase secret**: anyone who has it can take the money. Do not screenshot, photograph, paste into chats or
type it into websites. Tata staff will never ask for it.

## How it is checked

- **The same code as the app.** `eggy_keys_core/` is a subset of the app's key core, copied byte for byte; the list and
  hashes are in [`eggy_recover/sync/core-files.sha256`](eggy_recover/sync/core-files.sha256) and a test fails if any
  copy differs. Only `Cargo.toml` files, `eggy_keys_core/build.rs` (turns on the two switches the app's post-quantum code
  is compiled under), `eggy_keys_core/src/lib.rs`, `prefix.rs` and the `mod.rs` files of `backup/`, `account/`, `sol/`,
  `recovery/`, `config/`, `pqacct/` and `pqacct/backup3/` were written for this repository.
- **Offline.** No networking crate in the dependency tree and no networking code ([`ci/offline_check.sh`](ci/offline_check.sh));
  the tests also run with the network cut off ([`ci/offline_test.sh`](ci/offline_test.sh)). The tool reads no proxy
  settings; from the environment it only reads `LC_ALL`, `LC_MESSAGES` and `LANG` for the language.
- **Test vectors.** `vectors/` holds the app's frozen test vectors the tool is tested against, byte for byte
  (`vectors/backend/vectors/keys/opentool-3.json`, `opentool-4.json`, `opentool-5.json`, `opentool-6.json` and
  `opentool-7.json`: v3 backup files, codes, exact output; `opentool-1.json` / `-2.json` are the sets of 0.1, which read v1 backups, kept as
  history). They only contain public test values; never put money on them.
- **An independent implementation** (`independent/`, JavaScript for Node.js), written separately from the tool and the
  app without looking at their source code, is compared with the tool byte for byte on every vector in CI
  ([`ci/INDEPENDENT.md`](ci/INDEPENDENT.md)); a release is refused when the two disagree.

The file format is described in [FORMAT.md](FORMAT.md). To report a security problem, see [SECURITY.md](SECURITY.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
