#!/usr/bin/env bash
set -euo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
git -C "$REPO" show "23617dc336bb1c0dd99bce0dd4bfa564c262d9e5:research/final-bootstrap-candidate-final-glue/candidate_control.py" > "$HERE/ROLLBACK_TARGET.py"
printf 'ROLLBACK_RESTORED_BASELINE=23617dc\n'