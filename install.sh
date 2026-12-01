#!/usr/bin/env bash
# install.sh — Non-root user installation for Sentinel Console (strictly local-only).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
SYSTEMD_USER_DIR="${HOME}/.config/systemd/user"
DESKTOP_DIR="${HOME}/.local/share/applications"
CONFIG_DIR="${HOME}/.config/sentinel-console"

mkdir -p "${BIN_DIR}" "${SYSTEMD_USER_DIR}" "${DESKTOP_DIR}" "${CONFIG_DIR}"

# 1. Install CLI launcher (~/.local/bin/sentinel-console)
cat > "${BIN_DIR}/sentinel-console" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export PYTHONPATH="${REPO_DIR}\${PYTHONPATH:+:\${PYTHONPATH}}"
exec /usr/bin/python3 -m sentinel_console "\$@"
EOF
chmod +x "${BIN_DIR}/sentinel-console"

# 2. Install desktop quick-launch script (~/.local/bin/sentinel-console-ui)
ln -sf "${REPO_DIR}/scripts/launch-console.sh" "${BIN_DIR}/sentinel-console-ui"
chmod +x "${REPO_DIR}/scripts/launch-console.sh"

# 3. Install user-level systemd unit pointing at this repo checkout
sed "s|WorkingDirectory=%h/sentinel-console|WorkingDirectory=${REPO_DIR}|g" \
    "${REPO_DIR}/systemd/sentinel-console.service" \
    > "${SYSTEMD_USER_DIR}/sentinel-console.service"

# 4. Seed example custom actions config if user does not have one yet
if [ ! -f "${CONFIG_DIR}/actions.json" ]; then
    cp "${REPO_DIR}/config/actions.example.json" "${CONFIG_DIR}/actions.json"
fi

# 5. Create desktop application entry
cat > "${DESKTOP_DIR}/sentinel-console.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Sentinel Console
Comment=Local-Only Live Telemetry HUD & Terminal Command Deck for Sentinel Stack
Exec=${REPO_DIR}/scripts/launch-console.sh
Terminal=false
Categories=System;Monitor;Security;
Icon=utilities-system-monitor
StartupNotify=true
EOF

# 6. Enable and start user systemd service
systemctl --user daemon-reload
systemctl --user enable --now sentinel-console.service

echo ""
echo "[OK] Sentinel Console installed and started for user '$(whoami)'."
echo "     Local URL:      http://127.0.0.1:8787/"
echo "     CLI launcher:   ${BIN_DIR}/sentinel-console"
echo "     Open UI script: ${BIN_DIR}/sentinel-console-ui"
echo "     Service status: systemctl --user status sentinel-console.service --no-pager"
echo "     Optional root bridge (vault/ledger/advice): pkexec ${REPO_DIR}/install-bridge.sh"
