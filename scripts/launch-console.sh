#!/usr/bin/env bash
# launch-console.sh — Ensure Sentinel Console is listening on 127.0.0.1:8787 and open it locally.
set -euo pipefail

URL="${SENTINEL_CONSOLE_URL:-http://127.0.0.1:8787/}"

if ! curl -fsS --max-time 1 "${URL}api/v1/health" >/dev/null 2>&1; then
    systemctl --user start sentinel-console.service 2>/dev/null || true
    for _ in $(seq 1 20); do
        if curl -fsS --max-time 1 "${URL}api/v1/health" >/dev/null 2>&1; then
            break
        fi
        sleep 0.25
    done
fi

if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "${URL}" >/dev/null 2>&1 &
else
    echo "Sentinel Console is ready at: ${URL}"
fi
