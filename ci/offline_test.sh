#!/bin/sh
# Offline guarantee, part 2: fetch dependencies, then build and run every test with the network cut off.
# Linux: a fresh network namespace (unshare). macOS: sandbox-exec with all network access denied.
set -eu
cd "$(dirname "$0")/.."
cargo fetch --locked
run='cargo build --locked --offline && cargo test --locked --offline'
case "$(uname -s)" in
  Linux)
    if unshare -rn true 2>/dev/null; then
      unshare -rn sh -c "if getent hosts github.com >/dev/null 2>&1; then echo 'network still up'; exit 1; fi; $run"
    else
      sudo unshare -n sudo -u "$(id -un)" env "PATH=$PATH" "HOME=$HOME" sh -c \
        "if getent hosts github.com >/dev/null 2>&1; then echo 'network still up'; exit 1; fi; $run"
    fi ;;
  Darwin)
    sandbox-exec -p '(version 1)(allow default)(deny network*)' sh -c "$run" ;;
  *) echo "no network isolation on $(uname -s); run: $run"; exit 1 ;;
esac
echo "offline test ok"
