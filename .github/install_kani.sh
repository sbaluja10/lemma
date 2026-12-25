#!/usr/bin/env bash
# Standalone Kani for the Linux x64 proof jobs. The published archive includes
# the driver, compiler and CBMC. Only its matching Rust toolchain is external.
set -euo pipefail
work=$(mktemp -d "$RUNNER_TEMP/kani.XXXXXXXX")
cd "$work"
release="kani-$KANI_VERSION"
curl -fsSL --retry 3 -o bundle.tar.gz \
  "https://github.com/model-checking/kani/releases/download/$release/$release-x86_64-unknown-linux-gnu.tar.gz"
echo "$KANI_SHA256  bundle.tar.gz" | sha256sum -c -
tar -xzf bundle.tar.gz
cd "$release"

# Reproduce the release launcher's toolchain link and environment.
toolchain=$(<rust-toolchain-version)
rustup toolchain install "$toolchain" --profile minimal --no-self-update
export RUSTUP_TOOLCHAIN="$toolchain"
sysroot=$(rustc --print sysroot)
[[ $(rustc --version) == "$(<rustc-version)" ]] || { echo "Kani rustc mismatch" >&2; exit 1; }
ln -s "$sysroot" toolchain
export PATH="$PWD/bin:$PATH"
version=$("$PWD/bin/kani-driver" --version)
echo "$version"
[[ "$version" == "Kani Rust Verifier $KANI_VERSION "* ]] || { echo "Kani version mismatch" >&2; exit 1; }

echo "$PWD/bin" >> "$GITHUB_PATH"
echo "KANI=$PWD/bin/kani-driver" >> "$GITHUB_ENV"
echo "RUSTUP_TOOLCHAIN=$toolchain" >> "$GITHUB_ENV"
