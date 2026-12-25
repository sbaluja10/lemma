#!/usr/bin/env bash
# Run from the repository root with bash and jq.
set -euo pipefail
export GITHUB_REPOSITORY=example/repo ISSUE=42
endpoint=repos/example/repo/issues/42
script=$(sed -n '/^          endpoint=/,$p' .github/workflows/claims.yml)
gh() {
  shift
  case "$*" in
    --paginate*comments*) jq -r "${!#}" <<< "$comments" ;;
    "$endpoint/labels --paginate"*) echo "area"; echo "$current" ;;
    "-X POST $endpoint/labels -f labels[]=$expected --silent") echo add ;;
    "-X DELETE $endpoint/labels/$current --silent") echo remove ;;
    *) echo "Unexpected arguments $*" >&2; exit 1 ;;
  esac
}
check_claim() {
  local current=$1 comments=$2 expected=$3 result
  result=$(eval "$script")
  [[ "$result" == "$4" ]]
}
check_claim area '[]' unclaimed add
check_claim unclaimed '[{"body":"  CLAIMED\n","id":1}]' claimed $'add\nremove'
check_claim claimed '[{"body":"not claimed","id":2}]' unclaimed $'add\nremove'
check_claim claimed '[{"body":"edited","id":1},{"body":"claimed","id":2}]' claimed add
