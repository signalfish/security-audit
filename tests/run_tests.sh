#!/usr/bin/env bash
#
# Run everything: the unittest suite, a byte-compile of every Python script, and a
# syntax check of every shell script.
#
# All three sections always run. A failure in one does not stop the others, because a
# run that stops at the first error tells you one thing when it could have told you
# three, and this suite is most often run before pushing.
#
#   bash tests/run_tests.sh              # everything
#   SKILL_DIR=/path/to/skill bash tests/run_tests.sh
#   PYTHON=python3.9 bash tests/run_tests.sh
#   bash tests/run_tests.sh -v           # extra args go to unittest
#
# Exit status: 0 if every section passed, 1 otherwise.

set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(dirname "$here")
python=${PYTHON:-python3}

if ! command -v "$python" >/dev/null 2>&1; then
    echo "error: $python is not on PATH. Set PYTHON to the interpreter to use." >&2
    exit 1
fi

# Resolve the skill once and export it, so the Python half and the shell half of this
# script can never end up testing two different directories.
if [ -z "${SKILL_DIR:-}" ]; then
    if ! SKILL_DIR=$("$python" "$here/support.py" --skill-dir); then
        echo "error: could not locate the skill. Set SKILL_DIR and re-run." >&2
        exit 1
    fi
fi
export SKILL_DIR

# Byte-compiling writes a .pyc beside the source unless it is told otherwise, and this
# suite does not write into the skill directory it is reading.
PYTHONPYCACHEPREFIX="${TMPDIR:-/tmp}/security-audit-tests-pycache"
export PYTHONPYCACHEPREFIX

echo "python    $("$python" -c 'import sys; print(sys.version.split()[0])')"
echo "skill     $SKILL_DIR"
echo "tests     $here"
echo

failed=""

echo "== unittest =="
if "$python" -m unittest discover --start-directory "$here" --pattern 'test_*.py' "$@"; then
    echo "unittest: ok"
else
    failed="$failed unittest"
fi
echo

echo "== py_compile =="
compile_failed=0
for script in "$SKILL_DIR"/scripts/*.py; do
    [ -e "$script" ] || continue
    if "$python" -m py_compile "$script"; then
        echo "  ok   $(basename "$script")"
    else
        echo "  FAIL $(basename "$script")"
        compile_failed=1
    fi
done
[ "$compile_failed" -eq 0 ] || failed="$failed py_compile"
echo

echo "== bash -n =="
if command -v bash >/dev/null 2>&1; then
    shell_failed=0
    for script in "$SKILL_DIR"/scripts/*.sh "$SKILL_DIR"/assets/*.sh "$here"/*.sh; do
        [ -e "$script" ] || continue
        if bash -n "$script"; then
            echo "  ok   $(basename "$script")"
        else
            echo "  FAIL $(basename "$script")"
            shell_failed=1
        fi
    done
    [ "$shell_failed" -eq 0 ] || failed="$failed bash-n"
else
    echo "  skipped: bash is not available"
fi
echo

if [ -z "$failed" ]; then
    echo "all sections passed"
    exit 0
fi
# A plain string rather than an array: bash 3.2 (still the system bash on macOS)
# treats an empty array as unset under `set -u`, and this script has to run wherever
# the skill does.
echo "FAILED:$failed"
exit 1
