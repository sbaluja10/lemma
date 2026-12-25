#!/usr/bin/env bash
# Compare the merge tree with its base, or a whole push with its previous tip.
# Only an explicit skip permits the required check to pass without proofs.
set -euo pipefail
[[ "$BASE" =~ ^[0-9a-f]{40}$ && "$BASE" != 0000000000000000000000000000000000000000 ]] || exit 0
paths="$RUNNER_TEMP/kani-paths"
git diff --no-renames --name-only -z "$BASE" HEAD -- > "$paths" || exit 0
[[ -s "$paths" ]] || exit 0
while IFS= read -r -d '' path; do
  case "$path" in
    *.md|.github/workflows/pr.yml|.github/pr.py|.github/test_pr.py) ;;
    .github/workflows/claims.yml|.github/test_claims.sh) ;;
    benchmarks/boat_dns.py|benchmarks/test_boat_dns.py|benchmarks/vm-fault-lab/*) ;;
    *) exit 0 ;;
  esac
done < "$paths"
echo "skip=true" >> "$GITHUB_OUTPUT"
