#!/bin/sh
# Writes <dir>/SHA256SUMS for every tata-recover-* file in <dir>, sorted by name (same format as sha256sum / shasum).
set -eu
cd "$1"
if command -v sha256sum >/dev/null 2>&1; then h='sha256sum'; else h='shasum -a 256'; fi
# shellcheck disable=SC2086
$h tata-recover-* | LC_ALL=C sort -k2 > SHA256SUMS
