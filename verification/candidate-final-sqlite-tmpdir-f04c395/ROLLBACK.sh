#!/usr/bin/env bash
set -euo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
git -C "$REPO" show "06c6bc5e022b1d8d1b3f9e811743cdac3c069a7b:research/final-bootstrap-candidate-final-glue/launch_gateway.py" > "$HERE/ROLLBACK_TARGET.py"
printf 'ROLLBACK_RESTORED_BASELINE=06c6bc5\n'