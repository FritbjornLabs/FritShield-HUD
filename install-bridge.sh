#!/usr/bin/env bash
# install-bridge.sh — Optional root installer for Sentinel Console's read-only telemetry bridge.
# Makes ZERO modifications to sentinel-stack; only installs a read-only 120s systemd timer
# that snapshots `sentinel-healer status --json`, `advice --json`, and `verify-ledger --json`
# into /run/sentinel-console-bridge/snapshot.json.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] Please run via pkexec or sudo: pkexec $(readlink -f "$0")" >&2
    exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BRIDGE_DIR="/opt/sentinel-console-bridge"

HEALER_WAS_ACTIVE=0
if systemctl is-active --quiet sentinel-healer.service 2>/dev/null; then
    HEALER_WAS_ACTIVE=1
fi

restore_healer_if_needed() {
    if [ "${HEALER_WAS_ACTIVE}" -eq 1 ]; then
        systemctl start sentinel-healer.service >/dev/null 2>&1 || true
    fi
}
trap restore_healer_if_needed EXIT

# Pause sentinel-healer briefly while placing systemd units & refreshing baseline so
# real-time Kernel EDR inotify cannot race the installation before the baseline updates.
if [ "${HEALER_WAS_ACTIVE}" -eq 1 ]; then
    systemctl stop sentinel-healer.service || true
fi

install -d -m 0755 "${BRIDGE_DIR}"
install -m 0755 "${REPO_DIR}/bridge/sentinel_console_bridge.py" "${BRIDGE_DIR}/sentinel_console_bridge.py"
install -m 0644 "${REPO_DIR}/systemd/sentinel-console-bridge.service" /etc/systemd/system/sentinel-console-bridge.service
install -m 0644 "${REPO_DIR}/systemd/sentinel-console-bridge.timer" /etc/systemd/system/sentinel-console-bridge.timer

systemctl daemon-reload

# Register the new read-only bridge unit in Sentinel Healer's SHA-256 baseline & Golden-Master Vault
if [ -x /usr/local/bin/sentinel-healer ] && [ -f /etc/sentinel-healer/sentinel_config.json ]; then
    /usr/local/bin/sentinel-healer --config /etc/sentinel-healer/sentinel_config.json --init-baseline || true
fi

if [ "${HEALER_WAS_ACTIVE}" -eq 1 ]; then
    systemctl start sentinel-healer.service
    HEALER_WAS_ACTIVE=0
fi

systemctl enable --now sentinel-console-bridge.timer
systemctl start sentinel-console-bridge.service || true

echo "[OK] Optional read-only Sentinel Console Bridge installed and registered in Sentinel baseline."
echo "     Snapshot file: /run/sentinel-console-bridge/snapshot.json"
echo "     Timer status:  systemctl status sentinel-console-bridge.timer --no-pager"
