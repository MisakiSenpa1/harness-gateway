#!/usr/bin/env bash
set -euo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
git -C "$REPO" show "70b0047adad4e2a0726e773c37c6de25905687d7:research/final-bootstrap-candidate-final-glue/gateway_runtime.py" > "$HERE/ROLLBACK_TARGET.py"
printf 'ROLLBACK_RESTORED_BASELINE=70b0047\n'
