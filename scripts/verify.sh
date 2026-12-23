#!/usr/bin/env bash
set -euo pipefail
shopt -s failglob

status=0
for proof in proofs/*.rs; do
    echo "Verifying $proof"
    if ! kani "$proof"; then
        echo "Verification failed for $proof" >&2
        status=1
    fi
done
exit "$status"
