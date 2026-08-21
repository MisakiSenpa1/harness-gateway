#!/usr/bin/env bash
set -euo pipefail

BASE_COMMIT="fcb164ef4b90ed1b9c884bed6046c9f5b65eaaf2"
TARGET="${1:?usage: ROLLBACK.sh TARGET_WORKTREE}"

for path in \
  research/DEVLOG.md \
  research/PROJECT_STATE.md \
  src/harness_gateway/tools/coding_tools_adapter.py \
  src/harness_gateway/tools/coding_tools_catalog.py
do
  git -C "$TARGET" restore --source="$BASE_COMMIT" --staged --worktree -- "$path"
done

git -C "$TARGET" rm --cached --ignore-unmatch -- \
  src/harness_gateway/tools/catalog_lock_regeneration.py \
  tests/test_catalog_lock_regeneration.py >/dev/null 2>&1 || true
rm -f \
  "$TARGET/src/harness_gateway/tools/catalog_lock_regeneration.py" \
  "$TARGET/tests/test_catalog_lock_regeneration.py"

git -C "$TARGET" diff --quiet "$BASE_COMMIT" -- \
  research/DEVLOG.md \
  research/PROJECT_STATE.md \
  src/harness_gateway/tools/coding_tools_adapter.py \
  src/harness_gateway/tools/coding_tools_catalog.py \
  src/harness_gateway/tools/catalog_lock_regeneration.py \
  tests/test_catalog_lock_regeneration.py

git -C "$TARGET" diff --cached --quiet "$BASE_COMMIT" -- \
  research/DEVLOG.md \
  research/PROJECT_STATE.md \
  src/harness_gateway/tools/coding_tools_adapter.py \
  src/harness_gateway/tools/coding_tools_catalog.py \
  src/harness_gateway/tools/catalog_lock_regeneration.py \
  tests/test_catalog_lock_regeneration.py
printf 'ROLLBACK_RESULT=restored-source-to-%s\n' "$BASE_COMMIT"