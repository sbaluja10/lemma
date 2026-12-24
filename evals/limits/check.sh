#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
mkdir -p target/debug
rustc --edition=2021 --cfg test evals/limits/adapter.rs -o target/debug/limits-adapter
python3 evals/limits/run.py target/debug/limits-adapter
