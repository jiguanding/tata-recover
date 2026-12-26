#!/bin/sh
# Compares tata-recover with an independent implementation on every vector case (ci/INDEPENDENT.md).
# Without an implementation it skips (exit 0, with a notice), unless INDEPENDENT_REQUIRED=1 (CI and release/release.sh
# set it, so there a missing independent/run fails).
set -eu
cd "$(dirname "$0")/.."
impl=${INDEPENDENT_RUN:-independent/run}
if [ ! -x "$impl" ]; then
  if [ "${INDEPENDENT_REQUIRED:-}" = 1 ]; then echo "no independent implementation at $impl"; exit 1; fi
  echo "::notice::no independent implementation at $impl; comparison skipped"
  exit 0
fi
bin=${TATA_RECOVER:-${CARGO_TARGET_DIR:-target}/release/tata-recover}
if [ ! -x "$bin" ]; then
  cargo build --release --locked -p eggy_recover
  bin=${CARGO_TARGET_DIR:-target}/release/tata-recover
fi
# opentool-3, opentool-4, opentool-5, opentool-6 and opentool-7 are the current output (0.2, v3 backups); opentool-1 /
# -2 are history (0.1 read v1 backups, which 0.2 refuses).
python3 ci/independent.py "$bin" "$impl" \
  ${INDEPENDENT_VECTORS:-vectors/backend/vectors/keys/opentool-3.json vectors/backend/vectors/keys/opentool-4.json
    vectors/backend/vectors/keys/opentool-5.json vectors/backend/vectors/keys/opentool-6.json
    vectors/backend/vectors/keys/opentool-7.json}
