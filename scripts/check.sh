#!/usr/bin/env bash
# Local equivalent of CI: format check, lints, tests.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== cargo fmt --check"
cargo fmt --all -- --check

echo "== check workspace dependency boundaries"
./scripts/check-deps.sh
./scripts/test-check-deps.sh

echo "== cargo clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings

echo "== cargo test"
cargo test --workspace --locked

echo "All checks passed."
