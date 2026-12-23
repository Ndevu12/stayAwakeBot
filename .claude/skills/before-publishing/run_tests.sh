#!/bin/sh
# Run only the named test modules from the current checkout; refuse when none is named, when one is
# not a test file in this checkout, or when asked to discover. Never runs the whole suite.
set -eu
modules=0
for module in "$@"; do
  case "$module" in -v|-q|-f|-b) continue ;; esac
  modules=$((modules + 1))
  case "$module" in tests.*) ;; *) echo "refused: '$module' is not a module under tests"; exit 2 ;; esac
  candidate="$module"; found=""
  while [ -n "$candidate" ]; do
    [ -f "$(echo "$candidate" | tr . /).py" ] && { found=1; break; }
    case "$candidate" in *.*) candidate="${candidate%.*}" ;; *) candidate="" ;; esac
  done
  [ -n "$found" ] || { echo "refused: no test file for '$module' in $(pwd)"; exit 2; }
done
[ "$modules" -ge 1 ] || { echo "refused: no test module named; unittest would run the whole suite"; exit 2; }
cache="$(mktemp -d)"
trap 'rm -rf "$cache"' EXIT
trap 'exit 130' INT TERM
env -u SAW_GOVERN_SYSTEM -u SAW_GOVERN_HOLDING -u SAW_BIN PYTHONPATH=src:. \
  PYTHONPYCACHEPREFIX="$cache" nice -n 10 "${PYTHON:-python3}" -W ignore::ResourceWarning \
  -m unittest "$@" </dev/null
