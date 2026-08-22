#!/usr/bin/env bash
set -euo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
git -C "$REPO" show "52da191fd7971d44260d48daa5be1c27fe770585:research/final-bootstrap-candidate-final-glue/candidate_control.py" > "$HERE/ROLLBACK_TARGET.py"
printf 'ROLLBACK_RESTORED_BASELINE=52da191\n'