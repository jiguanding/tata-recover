#!/bin/sh
# Checks that each checkout (default: this one) is byte for byte what was committed: Git reports no file with CRLF or
# mixed line ends in the working tree, and the BIP-39 word list (compiled into the binary) is the published one.
# Without .gitattributes, Git on Windows (core.autocrlf=true) turns every line into CRLF and the tool then opens nothing.
# Usage: sh ci/checkout_check.sh [checkout ...]
set -eu
[ $# -gt 0 ] || set -- "$(cd "$(dirname "$0")/.." && pwd)"
want=2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda
if command -v sha256sum >/dev/null 2>&1; then h='sha256sum'; else h='shasum -a 256'; fi
for d in "$@"; do
  # A failing `git ls-files` (no .git at all) must fail here, not pass as "nothing found".
  eol=$(git -C "$d" ls-files --eol) || { echo "$d: git ls-files failed"; exit 1; }
  [ -n "$eol" ] || { echo "$d: no files listed"; exit 1; }
  bad=$(printf '%s\n' "$eol" | grep -E 'w/(crlf|mixed)' || true)
  [ -z "$bad" ] || { printf '%s: line ends changed by the checkout:\n%s\n' "$d" "$bad"; exit 1; }
  # shellcheck disable=SC2086
  got=$($h "$d/eggy_keys_core/src/seed/english.txt" | awk '{print $1}')
  [ "$got" = "$want" ] || { echo "$d: eggy_keys_core/src/seed/english.txt is $got, not $want"; exit 1; }
done
echo "checkout byte-for-byte: $*"
