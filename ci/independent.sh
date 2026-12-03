#!/bin/sh
# Compares tata-recover with an independent implementation on every vector case (ci/INDEPENDENT.md).
# Without an implementation it skips (exit 0, with a notice), unless INDEPENDENT_REQUIRED=1 (release/release.sh sets it).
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
# opentool-2 is the current output; opentool-1 is history (its 7 cases without rc-lock-mismatch no longer match the tool).
python3 ci/independent.py "$bin" "$impl" ${INDEPENDENT_VECTORS:-vectors/backend/vectors/keys/opentool-2.json}
