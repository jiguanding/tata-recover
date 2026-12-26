#!/bin/sh
# Release: reproducible build, the independent-implementation check, SHA256SUMS, and an OpenSSH Ed25519 signature over
# SHA256SUMS made with the release key (release/KEYGEN.md). That key is used for nothing else: not the app's
# update-patch signing key, not the admin approval keys.
# The key must be the one committed in release/allowed_signers (exactly one line); the signature is checked against
# that committed file, never against one written now. dist/ gets no allowed_signers: users take the key only from the
# Tata website download page, the app's Recovery kit page and this repository.
# Usage: sh release/release.sh <private-key> [binary built elsewhere ...]
#   e.g. the Windows binary from the CI "reproducible" job (check that CI built it twice with the same hash).
#   A binary built elsewhere needs EXTRA_SUMS=<file>: the SHA256SUMS lines that CI job printed (copied from its log,
#   where the same job also ran that binary on every opentool-3, opentool-4, opentool-5, opentool-6 and opentool-7
#   case). Each such binary must match its line there.
# ALLOW_NO_INDEPENDENT=1 releases without the independent check (written into dist/RELEASE-NOTES.txt; never for 1.0).
set -eu
[ $# -ge 1 ] || { echo "usage: sh release/release.sh <private-key> [extra-binary ...]"; exit 1; }
key=$1
shift
[ -f "$key" ] && [ -f "$key.pub" ] || { echo "need $key and $key.pub"; exit 1; }
for x in "$@"; do [ -f "$x" ] || { echo "missing $x"; exit 1; }; done
if [ $# -gt 0 ]; then
  [ -f "${EXTRA_SUMS:-}" ] || { echo "binaries built elsewhere need EXTRA_SUMS=<SHA256SUMS lines printed by the CI job>"; exit 1; }
  if command -v sha256sum >/dev/null 2>&1; then h='sha256sum'; else h='shasum -a 256'; fi
  for x in "$@"; do
    # shellcheck disable=SC2086
    line="$($h "$x" | awk '{print $1}')  $(basename "$x")"
    grep -qxF "$line" "$EXTRA_SUMS" || { echo "$x: not the binary the CI job built and checked ($line not in $EXTRA_SUMS)"; exit 1; }
  done
fi
extras=$(for x in "$@"; do (cd "$(dirname "$x")" && printf '%s/%s\n' "$(pwd)" "$(basename "$x")"); done)
key=$(cd "$(dirname "$key")" && printf '%s/%s' "$(pwd)" "$(basename "$key")")
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain)" ] || { echo "working tree not clean: release only from a committed tree"; exit 1; }
lines=$(grep -v '^#' release/allowed_signers | grep -c . || true)
[ "$lines" = 1 ] || { echo "release/allowed_signers must hold exactly one key line (has $lines): commit the release key first"; exit 1; }
committed=$(grep -v '^#' release/allowed_signers | grep . | awk '{print $3" "$4}')
given=$(awk '{print $1" "$2}' "$key.pub")
[ "$committed" = "$given" ] || { echo "$key.pub is not the key committed in release/allowed_signers"; exit 1; }
if [ -x independent/run ] || [ -n "${INDEPENDENT_RUN:-}" ]; then
  independent=1
elif [ "${ALLOW_NO_INDEPENDENT:-}" = 1 ]; then
  independent=0
  echo "warning: releasing without the independent-implementation check (written into dist/RELEASE-NOTES.txt)"
else
  echo "no independent implementation (independent/run): refusing to release; ALLOW_NO_INDEPENDENT=1 overrides"
  exit 1
fi
sh release/build.sh
for x in $extras; do cp "$x" dist/; done
if [ "$independent" = 1 ]; then
  # The released binary for this machine (Linux releases are the static musl builds).
  host=$(rustc -vV | sed -n 's/^host: //p')
  version=$(sed -n 's/^version = "\(.*\)"/\1/p' eggy_recover/Cargo.toml | head -1)
  # Always the current vector files: an INDEPENDENT_VECTORS left in the environment must not pick what a release is
  # checked against (ci/independent.py also refuses a vector set with no cases).
  INDEPENDENT_VECTORS="vectors/backend/vectors/keys/opentool-3.json vectors/backend/vectors/keys/opentool-4.json
    vectors/backend/vectors/keys/opentool-5.json vectors/backend/vectors/keys/opentool-6.json
    vectors/backend/vectors/keys/opentool-7.json" \
    INDEPENDENT_REQUIRED=1 \
    TATA_RECOVER="$(pwd)/dist/tata-recover-$version-$(echo "$host" | sed 's/-gnu$/-musl/')" \
    sh ci/independent.sh
else
  echo "NOT CHECKED against an independent implementation (ALLOW_NO_INDEPENDENT=1); see ci/INDEPENDENT.md." \
    > dist/RELEASE-NOTES.txt
fi
sh release/sums.sh dist
ssh-keygen -Y sign -f "$key" -n tata-recover dist/SHA256SUMS
sh release/verify.sh dist/SHA256SUMS dist/SHA256SUMS.sig release/allowed_signers
echo "fingerprint (must equal the one on the download page, in the app's Recovery kit page and in release/allowed_signers):"
ssh-keygen -lf "$key.pub"
