#!/usr/bin/env bash
# install-bridge.sh — Optional root installer for Sentinel Console's read-only telemetry bridge.
# Makes ZERO modifications to sentinel-stack; only installs a read-only 30s systemd timer
# that snapshots `sentinel-healer status --json`, `advice --json`, and `verify-ledger --json`
# into /run/sentinel-console-bridge/snapshot.json.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Please run via pkexec or sudo: pkexec $(readlink -f "$0")" >&2
    exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BRIDGE_DIR="/opt/sentinel-console-bridge"

install -d -m 0755 "${BRIDGE_DIR}"
install -m 0755 "${REPO_DIR}/bridge/sentinel_console_bridge.py" "${BRIDGE_DIR}/sentinel_console_bridge.py"
install -m 0644 "${REPO_DIR}/systemd/sentinel-console-bridge.service" /etc/systemd/system/sentinel-console-bridge.service
install -m 0644 "${REPO_DIR}/systemd/sentinel-console-bridge.timer" /etc/systemd/system/sentinel-console-bridge.timer

systemctl daemon-reload
systemctl enable --now sentinel-console-bridge.timer
systemctl start sentinel-console-bridge.service || true

echo "[OK] Optional read-only Sentinel Console Bridge installed."
echo "     Snapshot file: /run/sentinel-console-bridge/snapshot.json"
echo "     Timer status:  systemctl status sentinel-console-bridge.timer --no-pager"
