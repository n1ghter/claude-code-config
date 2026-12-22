#!/bin/sh
# Runs checks/run.py with the Python this machine has. The hooks next to this file and GitHub Actions call it.
# It never skips silently: no working Python is a failure. On Windows `python3` can be a stub that only opens the Store,
# hence the trial run.
cd "$(git rev-parse --show-toplevel)" || exit 1
for python in python3 "py -3" python; do
    if $python -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1; then
        exec $python checks/run.py "$@"
    fi
done
echo "dot-claude checks: no Python 3.9 or newer (python3, py, python) on PATH, so nothing was checked. Install Python 3." >&2
exit 1
