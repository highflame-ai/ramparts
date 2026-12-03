#!/usr/bin/env bash
# Fail when a Linux binary needs a newer glibc than the floor we promise.
# Weak references (Rust std probes newer calls at runtime) do not count.
# Usage: scripts/check-glibc-floor.sh <binary> [max-version, default 2.28]
set -euo pipefail

BIN="${1:?usage: check-glibc-floor.sh <binary> [max-version]}"
MAX="${2:-2.28}"

# objdump -T columns: address, flags (w = weak), section, size, version, name.
required="$(objdump -T "$BIN" \
  | awk '$0 ~ /GLIBC_[0-9]/ && $2 != "w" { for (i = 1; i <= NF; i++) if ($i ~ /^\(?GLIBC_[0-9.]+\)?$/) { gsub(/[()]|GLIBC_/, "", $i); print $i } }' \
  | sort -uV | tail -1)"

if [[ -z "$required" ]]; then
  echo "::error::No GLIBC symbol versions found in $BIN; is it a dynamic glibc binary?"
  exit 1
fi

echo "$BIN needs glibc $required (floor $MAX)"
highest="$(printf '%s\n%s\n' "$required" "$MAX" | sort -V | tail -1)"
if [[ "$highest" != "$MAX" ]]; then
  echo "::error::$BIN needs glibc $required, newer than the $MAX floor. Symbols:"
  objdump -T "$BIN" | grep -E "GLIBC_${required//./\\.}([^0-9.]|$)" | awk '$2 != "w"' | head -20
  exit 1
fi
