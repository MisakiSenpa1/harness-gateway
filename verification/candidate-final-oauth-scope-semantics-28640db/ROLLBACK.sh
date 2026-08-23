#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORKTREE=$(CDPATH= cd -- "$ROOT/../.." && pwd)
PYTHON="$WORKTREE/.venv/Scripts/python.exe"
if [ ! -x "$PYTHON" ]; then
    PYTHON="$WORKTREE/.venv/bin/python"
fi
cp "$ROOT/BASELINE_FILE" "$ROOT/ROLLBACK_TARGET.py"
"$PYTHON" "$ROOT/BASELINE_PROBE.py" "$ROOT/ROLLBACK_TARGET.py"
printf '%s\n' "ROLLBACK_RESTORED_BASELINE=28640db"
printf 'ROLLBACK_TARGET_SHA256=%s\n' "$(sha256sum "$ROOT/ROLLBACK_TARGET.py" | awk '{print $1}')"
