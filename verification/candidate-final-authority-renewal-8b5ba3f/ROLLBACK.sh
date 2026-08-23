#!/usr/bin/env sh
set -eu
SOURCE="${1:?target copy path required}"
ORIGINAL="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/ORIGINAL_FILE"
cp -- "$ORIGINAL" "$SOURCE"
grep -Fq 'def _candidate_no_authority_renewal' "$SOURCE"
