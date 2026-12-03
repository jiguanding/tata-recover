# Release key

Releases are signed with one Ed25519 key that exists only on the release machine and is used for nothing else
(not the app's update-patch signing key, not the admin approval keys).

Generate it once, on the release machine, with a passphrase:

```sh
mkdir -p ~/.config/tata-recover && chmod 700 ~/.config/tata-recover
ssh-keygen -t ed25519 -C "tata-recover release" -f ~/.config/tata-recover/release_ed25519
ssh-keygen -lf ~/.config/tata-recover/release_ed25519.pub     # the fingerprint to publish
```

Keep an offline backup of the private key (encrypted, not in any repository or cloud drive). Then publish the public key
in three places, which must agree:

1. this repository: exactly one line in `release/allowed_signers`, committed **before** the first release:
   `release@tata-recover namespaces="tata-recover" ssh-ed25519 AAAA...`
2. the download page on the Tata website (public key and fingerprint);
3. the Recovery kit page in the Tata app (fingerprint).

Each release, from a clean checkout of a commit that has that line:
`sh release/release.sh ~/.config/tata-recover/release_ed25519 [windows binary from CI]`. A binary from CI also needs
`EXTRA_SUMS=<file>` with the `SHA256SUMS` lines that CI job printed (the job that built it twice and ran it on every
`opentool-2` case); a binary that does not match its line is refused. The script refuses a key that is
not the committed one, refuses to release without the independent-implementation check (`ci/INDEPENDENT.md`; only
`ALLOW_NO_INDEPENDENT=1` overrides, and says so in `dist/RELEASE-NOTES.txt`), and checks the signature against the
committed `release/allowed_signers`. Then upload the binaries, `SHA256SUMS` and `SHA256SUMS.sig` from `dist/`.
Never upload an `allowed_signers` file next to the binaries: whoever can replace the downloads could replace it too.
Users check against the key from the three places above.

If the key is ever replaced, sign a statement naming the new key with the old key, publish both, and update all three
places in the same release.
