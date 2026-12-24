#!/usr/bin/env bash
# Stable entry point for the Kani GitHub Action and local checks.
set -eu
exec python3 scripts/verify.py
