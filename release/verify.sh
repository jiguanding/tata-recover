#!/bin/sh
# Checks a release: the signature over SHA256SUMS (OpenSSH Ed25519, namespace tata-recover), then the hashes of the
# downloaded files listed in it. Usage: sh release/verify.sh SHA256SUMS SHA256SUMS.sig [allowed_signers]
# The default allowed_signers is the one in this repository; compare its key with the Tata website download page and the
# app's Recovery kit page. Do not use an allowed_signers file that came with the download.
set -eu
[ $# -ge 2 ] || { echo "usage: sh release/verify.sh SHA256SUMS SHA256SUMS.sig [allowed_signers]"; exit 1; }
signers=${3:-$(dirname "$0")/allowed_signers}
grep -q '^release@tata-recover ' "$signers" || { echo "no release key in $signers"; exit 1; }
ssh-keygen -Y verify -f "$signers" -I release@tata-recover -n tata-recover -s "$2" < "$1"
cd "$(dirname "$1")"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c --ignore-missing "$(basename "$1")"
else
  shasum -a 256 -c --ignore-missing "$(basename "$1")"
fi
