#!/usr/bin/env bash
set -euo pipefail
BASE_COMMIT=c917f7512392e321d6faa7984a7ce053d78d103e
TARGET="${1:?rollback target worktree required}"
case "$TARGET" in
  *harness-gateway-handoff-checkout-rollback-eeac5d7) ;;
  *) printf 'ROLLBACK_TARGET_REJECTED\n' >&2; exit 64 ;;
esac
git -C "$TARGET" checkout "$BASE_COMMIT" -- \
  research/final-bootstrap-handoff-provisioner/handoff_provision.py \
  research/final-bootstrap-handoff-provisioner/README.md \
  research/final-bootstrap-handoff-provisioner/test_handoff_provision.py \
  research/DEVLOG.md research/PROJECT_STATE.md
git -C "$TARGET" diff --exit-code "$BASE_COMMIT" -- \
  research/final-bootstrap-handoff-provisioner/handoff_provision.py \
  research/final-bootstrap-handoff-provisioner/README.md \
  research/final-bootstrap-handoff-provisioner/test_handoff_provision.py \
  research/DEVLOG.md research/PROJECT_STATE.md
printf 'HANDOFF_CHECKOUT_ROLLBACK_OK base=%s\n' "$BASE_COMMIT"
