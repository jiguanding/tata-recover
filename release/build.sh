#!/bin/sh
# Reproducible release build: pinned rustc (rust-toolchain.toml), --locked, build paths removed from the binaries
# (--remap-path-prefix), no incremental state, symbols stripped, static Linux binaries linked with the toolchain's own
# rust-lld (no system linker or libc involved).
# Usage: sh release/build.sh [target ...]   default: every target this kind of machine can build.
# Output: dist/tata-recover-<version>-<target>[.exe] and dist/SHA256SUMS.
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
want=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
have=$(rustc --version | awk '{print $2}')
[ "$have" = "$want" ] || { echo "rustc $have, need $want (rust-toolchain.toml)"; exit 1; }
version=$(sed -n 's/^version = "\(.*\)"/\1/p' eggy_recover/Cargo.toml | head -1)
if [ $# -eq 0 ]; then
  case "$(uname -s)" in
    Darwin) set -- aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-musl aarch64-unknown-linux-musl ;;
    Linux) set -- x86_64-unknown-linux-musl aarch64-unknown-linux-musl ;;
    *) set -- x86_64-pc-windows-msvc ;;
  esac
fi
cargo_home=${CARGO_HOME:-$HOME/.cargo}
rustup_home=${RUSTUP_HOME:-$HOME/.rustup}
target_dir=${RELEASE_TARGET_DIR:-$root/target/release-build}
out_dir=$target_dir
# Git Bash on Windows: cargo and rustc are native programs and need native paths (C:\...) for the path remapping.
# (Not yet checked on a Windows machine: watch the first CI run of the windows job.)
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    root=$(cygpath -w "$root"); cargo_home=$(cygpath -w "$cargo_home"); rustup_home=$(cygpath -w "$rustup_home")
    target_dir=$(cygpath -w "$target_dir") ;;
esac
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct 2>/dev/null || echo 0)
export SOURCE_DATE_EPOCH CARGO_INCREMENTAL=0 ZERO_AR_DATE=1
export CARGO_TARGET_DIR="$target_dir"
cargo fetch --locked
rm -rf dist
mkdir -p dist
for t in "$@"; do
  rustup target list --installed | grep -qx "$t" || rustup target add "$t"
  flags="--remap-path-prefix=$root=/src --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rustup_home=/rustup"
  flags="$flags --remap-path-prefix=$CARGO_TARGET_DIR=/target -C strip=symbols"
  case "$t" in
    *-linux-musl) flags="$flags -C linker=rust-lld -C linker-flavor=ld.lld -C target-feature=+crt-static" ;;
    # -S: no debug map (it lists object files by build path) goes into the link, so Apple's ld computes the same LC_UUID
    # in every directory; stripping after the link (strip=symbols) is too late, the UUID is already set by then.
    *-apple-darwin) flags="$flags -C link-arg=-Wl,-S" ;;
    # /Brepro: no time stamp in the PE header, so two builds give the same bytes.
    *-windows-msvc) flags="$flags -C target-feature=+crt-static -C link-arg=/Brepro" ;;
  esac
  RUSTFLAGS="$flags" cargo build --release --locked --offline -p eggy_recover --target "$t"
  ext=
  case "$t" in *windows*) ext=.exe ;; esac
  cp "$out_dir/$t/release/tata-recover$ext" "dist/tata-recover-$version-$t$ext"
done
sh release/sums.sh dist
cat dist/SHA256SUMS
