#!/usr/bin/env bash
set -euo pipefail

BASE_COMMIT="7d442c621ebfebf96b2a1e798add6da5bc58421d"
TARGET="${1:?usage: ROLLBACK.sh TARGET_WORKTREE}"

git -C "$TARGET" restore --source="$BASE_COMMIT" --staged --worktree -- \
  research/final-bootstrap-candidate-route/candidate_loopback_backend.py \
  research/final-bootstrap-candidate-route/test_candidate_loopback_backend.py

git -C "$TARGET" rm --cached --ignore-unmatch -- \
  research/final-bootstrap-candidate-route/CANDIDATE_RUNTIME_WIRING.md \
  >/dev/null 2>&1 || true
rm -f "$TARGET/research/final-bootstrap-candidate-route/CANDIDATE_RUNTIME_WIRING.md"

git -C "$TARGET" diff --quiet "$BASE_COMMIT" -- \
  research/final-bootstrap-candidate-route/candidate_loopback_backend.py \
  research/final-bootstrap-candidate-route/test_candidate_loopback_backend.py \
  research/final-bootstrap-candidate-route/CANDIDATE_RUNTIME_WIRING.md
git -C "$TARGET" diff --cached --quiet "$BASE_COMMIT" -- \
  research/final-bootstrap-candidate-route/candidate_loopback_backend.py \
  research/final-bootstrap-candidate-route/test_candidate_loopback_backend.py \
  research/final-bootstrap-candidate-route/CANDIDATE_RUNTIME_WIRING.md
printf 'ROLLBACK_RESULT=restored-source-to-%s\n' "$BASE_COMMIT"
