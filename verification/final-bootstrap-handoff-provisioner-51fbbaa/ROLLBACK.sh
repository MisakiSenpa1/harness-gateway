#!/usr/bin/env bash
# Restore only the sealed handoff-provisioner paths to exact base 51fbbaa.
set -euo pipefail
BASE_COMMIT="51fbbaa3643a2e3b3fd1f940c114134419a9a270"
TARGET="${1:?usage: ROLLBACK.sh TARGET_WORKTREE}"
TARGET="$(git -C "$TARGET" rev-parse --show-toplevel)"
git -C "$TARGET" cat-file -e "${BASE_COMMIT}^{commit}"
git -C "$TARGET" restore --source="$BASE_COMMIT" --staged --worktree -- \
  research/DEVLOG.md research/PROJECT_STATE.md
git -C "$TARGET" rm -r --cached --ignore-unmatch -- \
  research/final-bootstrap-handoff-provisioner \
  verification/final-bootstrap-handoff-provisioner-51fbbaa >/dev/null 2>&1 || true
rm -rf -- "$TARGET/research/final-bootstrap-handoff-provisioner" \
  "$TARGET/verification/final-bootstrap-handoff-provisioner-51fbbaa"
git -C "$TARGET" diff --quiet "$BASE_COMMIT" -- \
  research/DEVLOG.md research/PROJECT_STATE.md \
  research/final-bootstrap-handoff-provisioner \
  verification/final-bootstrap-handoff-provisioner-51fbbaa
git -C "$TARGET" diff --cached --quiet "$BASE_COMMIT" -- \
  research/DEVLOG.md research/PROJECT_STATE.md \
  research/final-bootstrap-handoff-provisioner \
  verification/final-bootstrap-handoff-provisioner-51fbbaa
printf 'ROLLBACK_RESULT=restored-base-51fbbaa\n'