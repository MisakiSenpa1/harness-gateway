#!/usr/bin/env bash
set -euo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
git -C "$REPO" show "02ad1fd6c02611607abcb117edd2eda70688965d:research/final-bootstrap-candidate-final-glue/candidate_control.py" > "$HERE/ROLLBACK_TARGET.py"
printf 'ROLLBACK_RESTORED_BASELINE=02ad1fd\n'