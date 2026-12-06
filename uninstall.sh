#!/usr/bin/env bash
# uninstall.sh — Cleanly remove Sentinel Console user service and launcher.
set -euo pipefail

systemctl --user disable --now sentinel-console.service 2>/dev/null || true
rm -f "${HOME}/.config/systemd/user/sentinel-console.service"
rm -f "${HOME}/.local/bin/sentinel-console" "${HOME}/.local/bin/sentinel-console-ui" "${HOME}/.local/bin/sentinel-console-app"
rm -f "${HOME}/.local/share/applications/sentinel-console.desktop"
DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || echo "${HOME}/Desktop")"
if [ -n "${DESKTOP_DIR}" ] && [ "${DESKTOP_DIR}" != "${HOME}" ]; then
    rm -f "${DESKTOP_DIR}/sentinel-console.desktop"
fi
for sz in 64x64 128x128 192x192 256x256 512x512; do
    rm -f "${HOME}/.local/share/icons/hicolor/${sz}/apps/sentinel-console.png"
done
rm -f "${HOME}/.local/share/icons/hicolor/scalable/apps/sentinel-console.svg"
rm -rf "${HOME}/.local/state/sentinel-console/webapp-profile"
systemctl --user daemon-reload 2>/dev/null || true

echo "[OK] Removed Sentinel Console user service and desktop launcher."
echo "     Note: Local telemetry history in ~/.local/state/sentinel-console and repo files were preserved."
echo "     If you installed the optional root bridge, remove it cleanly and refresh Sentinel's baseline:"
echo "       pkexec /usr/bin/systemctl disable --now sentinel-console-bridge.timer"
echo "       pkexec /usr/bin/rm -f /etc/systemd/system/sentinel-console-bridge.service /etc/systemd/system/sentinel-console-bridge.timer"
echo "       pkexec /usr/bin/systemctl daemon-reload"
echo "       pkexec /usr/local/bin/sentinel-healer --config /etc/sentinel-healer/sentinel_config.json --init-baseline"
