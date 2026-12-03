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

echo "==> [Privacy Check] Scanning tracked git files for accidental secrets or private host paths..."
PRIVACY_FAILED=0
TRACKED_ENVS="$(git -C "${REPO_DIR}" ls-files | grep -E '(^|/)\.env($|\.)' | grep -v '\.env\.example$' || true)"
if [ -n "${TRACKED_ENVS}" ]; then
    echo "[BLOCKED] Sensitive .env file(s) are tracked by git:" >&2
    printf "          %s\n" "${TRACKED_ENVS}" >&2
    PRIVACY_FAILED=1
fi
SECRET_HITS="$(git -C "${REPO_DIR}" grep -nI -E \
    'BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY|AIza[0-9A-Za-z_-]{20,}|AQ\.[A-Za-z0-9_-]{20,}|HOST_PASSWORD=[^[:space:]"'"'"']+|TELEGRAM_BOT_TOKEN=[0-9]+:[A-Za-z0-9_-]+|webspace-host\.com|clickandbuilds|/home/someone/' \
    -- ':!scripts/publish.sh' || true)"
if [ -n "${SECRET_HITS}" ]; then
    echo "[BLOCKED] Potential secret or private host detail found in tracked files:" >&2
    printf "%s\n" "${SECRET_HITS}" | sed 's/^/          /' >&2
    PRIVACY_FAILED=1
fi
if [ "${PRIVACY_FAILED}" -ne 0 ]; then
    echo "          Remove sensitive data before mirroring to a public repository." >&2
    exit 1
fi
echo "    [OK] No secrets or private hosting paths detected in tracked files."

echo "==> Mirroring committed repository to https://fritbjornlabs.com/repos/sentinel-console.git ..."
"${PYTHON_SFTP}" "${REPO_DIR}/scripts/mirror_sftp.py" "$@"
