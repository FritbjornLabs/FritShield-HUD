#!/usr/bin/env bash
# publish.sh — Run Sentinel Console test suite, check clean git tree, and mirror to fritbjornlabs.com.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_SFTP="${HOME}/sentinel-stack/website-sentinel-agent/venv/bin/python"
if [ ! -x "${PYTHON_SFTP}" ]; then
    PYTHON_SFTP="/usr/bin/python3"
fi

echo "==> Running Sentinel Console test suite..."
(cd "${REPO_DIR}" && python3 -m unittest discover -s tests -v)

if [ "${1:-}" = "--test-only" ]; then
    exit 0
fi

cd "${REPO_DIR}"
if [ -n "$(git status --porcelain)" ]; then
    echo "[ERROR] Working tree has uncommitted changes. Commit before mirroring." >&2
    exit 1
fi

echo "==> Mirroring committed repository to https://fritbjornlabs.com/repos/sentinel-console.git ..."
"${PYTHON_SFTP}" "${REPO_DIR}/scripts/mirror_sftp.py" "$@"
