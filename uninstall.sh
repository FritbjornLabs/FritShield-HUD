#!/usr/bin/env bash
# uninstall.sh — Cleanly remove Sentinel Console user service and launcher.
set -euo pipefail

systemctl --user disable --now sentinel-console.service 2>/dev/null || true
rm -f "${HOME}/.config/systemd/user/sentinel-console.service"
rm -f "${HOME}/.local/bin/sentinel-console" "${HOME}/.local/bin/sentinel-console-ui"
rm -f "${HOME}/.local/share/applications/sentinel-console.desktop"
systemctl --user daemon-reload 2>/dev/null || true

echo "[OK] Removed Sentinel Console user service and desktop launcher."
echo "     Note: Local telemetry history in ~/.local/state/sentinel-console and repo files were preserved."
echo "     If you installed the optional root bridge, remove it with:"
echo "       pkexec /usr/bin/systemctl disable --now sentinel-console-bridge.timer"
