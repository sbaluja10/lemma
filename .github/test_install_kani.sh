#!/usr/bin/env bash
# Exercise the release checks without downloading or running external tools.
set -euo pipefail
installer="$PWD/.github/install_kani.sh"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
cd "$temp"
export RUNNER_TEMP="$temp" GITHUB_ENV="$temp/env" GITHUB_PATH="$temp/path"
export KANI_VERSION=0.69.0
mkdir -p kani-0.69.0/bin
echo test-toolchain > kani-0.69.0/rust-toolchain-version
echo "test compiler" > kani-0.69.0/rustc-version
printf '#!/usr/bin/env bash\necho "Kani Rust Verifier $BANNER (standalone)"\n' > kani-0.69.0/bin/kani-driver
chmod +x kani-0.69.0/bin/kani-driver
tar -czf fixture.tar.gz kani-0.69.0
digest=$(sha256sum fixture.tar.gz)
export KANI_SHA256="${digest%% *}"

curl() { cp "$RUNNER_TEMP/fixture.tar.gz" bundle.tar.gz; }
rustup() { [[ "$*" == "toolchain install test-toolchain --profile minimal --no-self-update" ]]; }
rustc() {
  [[ "$RUSTUP_TOOLCHAIN" == test-toolchain ]] || return 1
  if [[ "$*" == "--print sysroot" ]]; then echo "$temp"; else echo "$COMPILER"; fi
}
export temp
export -f curl rustup rustc
export BANNER="$KANI_VERSION" COMPILER="test compiler"
reject() {
  : > "$GITHUB_ENV"
  : > "$GITHUB_PATH"
  if bash "$installer" > log 2>&1; then echo "Unexpected setup success" >&2; exit 1; fi
  [[ ! -s "$GITHUB_ENV" && ! -s "$GITHUB_PATH" ]]
}
KANI_SHA256=$(printf '%064d' 0) reject
COMPILER="wrong compiler" reject
BANNER=0.69.01 reject
bash "$installer"
bin=$(<"$GITHUB_PATH")
[[ -x "$bin/kani-driver" && -L "$bin/../toolchain" ]]
grep -Fxq "KANI=$bin/kani-driver" "$GITHUB_ENV"
grep -Fxq "RUSTUP_TOOLCHAIN=test-toolchain" "$GITHUB_ENV"
