#!/usr/bin/env bash
# An older runtime refuses a v2 journal and leaves its files alone (ADR 0175). Builds the source
# of <ref> in a throwaway worktree and runs hack/older-runtime/journal_v2_refused.rs there, on
# the frozen journal-log fixture of this tree.
#   hack/older-runtime-journal-check.sh 7c33432        # v0.2.27, the last release before logs
set -euo pipefail
cd "$(dirname "$0")/.."
ref=${1:?usage: older-runtime-journal-check.sh <git ref of the older runtime>}
work=$(mktemp -d)
trap 'git worktree remove --force "$work/tree" 2>/dev/null || true; rm -rf "$work"' EXIT INT TERM HUP
git worktree add --detach "$work/tree" "$ref" >&2
cp hack/older-runtime/journal_v2_refused.rs "$work/tree/crates/briqyard-api/tests/"
mkdir -p "$work/tree/crates/briqyard-api/tests/journal-log-v1"
cp crates/briqyard-api/tests/fixtures/journal-log-v1/journal.json \
   crates/briqyard-api/tests/fixtures/journal-log-v1/journal.log \
   "$work/tree/crates/briqyard-api/tests/journal-log-v1/"
cd "$work/tree"
CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$work/target} \
  cargo test -p briqyard-api --features execution-admission --test journal_v2_refused
