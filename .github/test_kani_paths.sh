#!/usr/bin/env bash
# Exercise the actual git diff, including both sides of renames.
set -euo pipefail
selector="$PWD/.github/kani_paths.sh"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
cd "$temp"
export RUNNER_TEMP="$temp" GITHUB_OUTPUT="$temp/output"
git init -q
commit() {
  git add -- "$@"
  git -c user.name=test -c user.email=test@example.org commit --quiet --no-gpg-sign -m fixture
}
check() {
  : > "$GITHUB_OUTPUT"
  BASE="$1" bash "$selector"
  [[ $(cat "$GITHUB_OUTPUT") == "$2" ]] || { echo "Unexpected scope for $1" >&2; exit 1; }
}
mkdir -p src .github/workflows benchmarks/vm-fault-lab
echo source > src/lib.rs
commit src
base=$(git rev-parse HEAD)
check "$base" ""
touch README.md .github/workflows/claims.yml .github/test_claims.sh
touch .github/workflows/pr.yml .github/pr.py .github/test_pr.py
touch benchmarks/boat_dns.py benchmarks/test_boat_dns.py benchmarks/vm-fault-lab/score.py
commit README.md .github benchmarks
check "$base" skip=true
check 0000000000000000000000000000000000000000 ""
check ffffffffffffffffffffffffffffffffffffffff "" 2> "$temp/missing-history"
check "" ""

# A rename out of src must include its deletion, even across multiple commits.
mv src/lib.rs benchmarks/vm-fault-lab/probe.rs
commit src benchmarks
check "$base" ""
for path in .github/workflows/kani.yml .github/kani_paths.sh benchmarks/Cargo.toml \
            proofs/example.rs scripts/verify.py $'src/new\nname.rs'; do
  base=$(git rev-parse HEAD)
  mkdir -p "$(dirname "$path")"
  touch "$path"
  echo edit >> README.md
  commit "$path" README.md
  check "$base" ""
done
