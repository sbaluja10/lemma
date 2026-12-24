#!/usr/bin/env bash
set -euo pipefail
shopt -s failglob

# Keep laptop memory use predictable. Hosted runners can check independent
# files concurrently. Kani names each artifact after its proof file.
jobs=1
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
    jobs=2
fi

# Each invocation gets exactly one path. xargs continues after exit 1 and
# returns a failing status if any worker failed. Never split a filename.
proofs=(proofs/*.rs)
printf '%s\0' "${proofs[@]}" | xargs -0 -n 1 -P "$jobs" bash -c '
    echo "Verifying $1"
    if ! kani "$1"; then
        echo "Verification failed for $1" >&2
        exit 1
    fi
' verify
