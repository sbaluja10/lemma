#!/usr/bin/env bash
set -euo pipefail
shopt -s failglob
python3 scripts/evidence.py

# Keep the large SOA, referral and query SAT instances out of the
# concurrent group. Each proof file still runs once, even after failures.
jobs=1
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
    jobs=2
fi
status=0
proofs=(proofs/*.rs)
parallel=()
for proof in "${proofs[@]}"; do
    case "$proof" in
        proofs/rdata_writer.rs|proofs/referral.rs|proofs/transport.rs)
            echo "Verifying $proof"
            kani "$proof" || status=1
            ;;
        *) parallel+=("$proof") ;;
    esac
done

# xargs continues after exit 1 and fails if any worker failed.
if (( ${#parallel[@]} )); then
    printf '%s\0' "${parallel[@]}" | xargs -0 -n 1 -P "$jobs" bash -c '
        echo "Verifying $1"
        if ! kani "$1"; then
            echo "Verification failed for $1" >&2
            exit 1
        fi
    ' verify || status=1
fi
exit "$status"
