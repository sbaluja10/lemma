#!/bin/sh
# Offline DNS fixtures only. Cargo may fetch locked crates on a fresh host.
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo test --locked
cargo test --locked --release
cargo build --locked --release --examples
cargo run --locked --release --example resolve -- localhost A
cargo run --locked --release --example resolve -- --edns --minimise localhost AAAA
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo clippy --locked --all-targets -- -D warnings
sh evals/limits/check.sh
python3 evals/limits/mutate.py
python3 benchmarks/test_release.py
(
    cd benchmarks
    cargo fmt --all --check
    cargo bench --locked --bench headers -- --test
    cargo bench --locked --bench recursion -- --release-check
)
