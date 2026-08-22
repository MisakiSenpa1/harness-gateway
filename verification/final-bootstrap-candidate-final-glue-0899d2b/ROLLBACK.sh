#!/usr/bin/env sh
# Restore the fixed public route to the retained Candidate-B deployment.
#
# Normal mode delegates only to this candidate's bounded Python controller.
# It never rolls a SQLite file backward, touches Coding Tools MCP, or starts
# Stable A.  The optional --copy-test mode is deliberately fixture-only: it
# proves the route-state transition on a separately supplied copy and asserts
# that neither copied database byte string changes.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PYTHON="$ROOT/../venv/bin/python"

if [ "${1-}" = "--copy-test" ]; then
    if [ "$#" -ne 2 ]; then
        printf '%s\n' 'usage: ROLLBACK.sh --copy-test COPY_ROOT' >&2
        exit 64
    fi
    COPY_ROOT=$2
    if [ ! -x "$PYTHON" ]; then
        printf '%s\n' 'rollback copy-test interpreter is unavailable' >&2
        exit 70
    fi
    exec "$PYTHON" - "$COPY_ROOT" <<'PY'
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
b_route = root / "candidate-b" / "route.state"
f_route = root / "candidate-final" / "route.state"
b_db = root / "candidate-b" / "data" / "gateway.sqlite3"
f_db = root / "candidate-final" / "data" / "gateway.sqlite3"
required = (b_route, f_route, b_db, f_db)
if any(not path.is_file() for path in required):
    raise SystemExit("rollback copy fixture is incomplete")
if b_route.read_text(encoding="ascii") != "candidate-b-stopped\n":
    raise SystemExit("rollback copy fixture does not begin with Candidate-B stopped")
if f_route.read_text(encoding="ascii") != "candidate-final-public\n":
    raise SystemExit("rollback copy fixture does not begin with Candidate-Final public")
before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in (b_db, f_db)}
f_route.write_text("candidate-final-stopped\n", encoding="ascii")
b_route.write_text("candidate-b-public\n", encoding="ascii")
after = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in (b_db, f_db)}
if before != after:
    raise SystemExit("rollback copy altered a database")
if (
    b_route.read_text(encoding="ascii") != "candidate-b-public\n"
    or f_route.read_text(encoding="ascii") != "candidate-final-stopped\n"
):
    raise SystemExit("rollback copy route verification failed")
print("CANDIDATE_FINAL_ROLLBACK_COPY_OK route=candidate-b database=unchanged")
PY
fi

if [ "$#" -ne 0 ]; then
    printf '%s\n' 'usage: ROLLBACK.sh [--copy-test COPY_ROOT]' >&2
    exit 64
fi
if [ ! -x "$PYTHON" ]; then
    printf '%s\n' 'rollback interpreter is unavailable' >&2
    exit 70
fi
exec "$PYTHON" "$ROOT/candidate_control.py" rollback
