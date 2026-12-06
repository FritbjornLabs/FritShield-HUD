#!/usr/bin/env bash
# install-webapp.sh — One-step desktop Web App installer for Sentinel Console.
# Installs custom Sentinel Console icons, an App Menu entry, and a clickable
# Desktop shortcut link that opens http://127.0.0.1:8787/ in its own standalone,
# resizable web-app window (no address bar, no browser tabs, custom dock icon).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ICON_SRC_DIR="${REPO_DIR}/sentinel_console/static/icons"
LAUNCHER_SCRIPT="${REPO_DIR}/scripts/launch-console.sh"

DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
STATE_HOME="${XDG_STATE_HOME:-${HOME}/.local/state}"
BIN_DIR="${HOME}/.local/bin"
APPS_DIR="${DATA_HOME}/applications"
ICON_BASE="${DATA_HOME}/icons/hicolor"
WEBAPP_PROFILE_DIR="${STATE_HOME}/sentinel-console/webapp-profile"

CREATE_DESKTOP_LINK=1
ENSURE_SERVICE=1
LAUNCH_AFTER=0
UNINSTALL_MODE=0
WINDOW_SIZE=""

usage() {
    cat <<'EOF'
Usage: ./install-webapp.sh [OPTIONS]

Install Sentinel Console as a standalone desktop Web App (icon + desktop link +
app menu entry) that opens http://127.0.0.1:8787/ in its own adjustable window.

Options:
  --size WxH       Set a fixed/custom window size (default: 1240x820 on first
                   launch, then remembers your resized window automatically)
  --no-desktop     Skip creating the clickable Desktop shortcut link
  --no-service     Skip installing/restarting the background systemd user service
  --launch         Open the Sentinel Console web-app window right after install
  --uninstall      Remove the desktop web-app icon, links, and browser profile
  -h, --help       Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --size)
            [ "$#" -ge 2 ] || { echo "[ERROR] --size requires WxH (e.g. 1240x820)" >&2; exit 2; }
            if ! [[ "$2" =~ ^[0-9]+[xX,][0-9]+$ ]]; then
                echo "[ERROR] Invalid --size '$2'. Expected WxH (e.g. 1240x820)." >&2
                exit 2
            fi
            WINDOW_SIZE="$2"
            shift 2
            ;;
        --no-desktop)
            CREATE_DESKTOP_LINK=0
            shift
            ;;
        --no-service)
            ENSURE_SERVICE=0
            shift
            ;;
        --launch)
            LAUNCH_AFTER=1
            shift
            ;;
        --uninstall)
            UNINSTALL_MODE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

resolve_desktop_dir() {
    if [ -n "${SENTINEL_DESKTOP_DIR:-}" ]; then
        echo "${SENTINEL_DESKTOP_DIR}"
        return 0
    fi
    if command -v xdg-user-dir >/dev/null 2>&1; then
        local d
        d="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
        if [ -n "${d}" ] && [ "${d}" != "${HOME}" ]; then
            echo "${d}"
            return 0
        fi
    fi
    echo "${HOME}/Desktop"
}

DESKTOP_DIR="$(resolve_desktop_dir)"
APP_DESKTOP_FILE="${APPS_DIR}/sentinel-console.desktop"
DESKTOP_LINK_FILE="${DESKTOP_DIR}/sentinel-console.desktop"
PRIMARY_ICON_PATH="${ICON_BASE}/512x512/apps/sentinel-console.png"

refresh_desktop_caches() {
    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d "${ICON_BASE}" ]; then
        gtk-update-icon-cache -f -t "${ICON_BASE}" >/dev/null 2>&1 || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1 && [ -d "${APPS_DIR}" ]; then
        update-desktop-database "${APPS_DIR}" >/dev/null 2>&1 || true
    fi
}

if [ "${UNINSTALL_MODE}" -eq 1 ]; then
    rm -f "${APP_DESKTOP_FILE}" "${DESKTOP_LINK_FILE}" "${BIN_DIR}/sentinel-console-app"
    for sz in 64x64 128x128 192x192 256x256 512x512; do
        rm -f "${ICON_BASE}/${sz}/apps/sentinel-console.png"
    done
    rm -f "${ICON_BASE}/scalable/apps/sentinel-console.svg"
    rm -rf "${WEBAPP_PROFILE_DIR}"
    refresh_desktop_caches
    echo "[OK] Removed Sentinel Console web-app desktop icon, menu entry, and isolated app profile."
    echo "     Note: Your Sentinel Console background service and telemetry history were kept intact."
    exit 0
fi

# 1. Ensure backend service is installed and up-to-date
if [ "${ENSURE_SERVICE}" -eq 1 ]; then
    if [ ! -f "${HOME}/.config/systemd/user/sentinel-console.service" ]; then
        echo "==> Installing Sentinel Console local service first..."
        "${REPO_DIR}/install.sh"
    elif command -v systemctl >/dev/null 2>&1; then
        systemctl --user enable --now sentinel-console.service >/dev/null 2>&1 || true
    fi
fi

# 2. Install custom Sentinel Console icons into hicolor theme
mkdir -p \
    "${BIN_DIR}" \
    "${APPS_DIR}" \
    "${ICON_BASE}/scalable/apps" \
    "${ICON_BASE}/64x64/apps" \
    "${ICON_BASE}/128x128/apps" \
    "${ICON_BASE}/192x192/apps" \
    "${ICON_BASE}/256x256/apps" \
    "${ICON_BASE}/512x512/apps"

cp "${ICON_SRC_DIR}/sentinel-console.svg" "${ICON_BASE}/scalable/apps/sentinel-console.svg"
for sz in 64 128 192 256 512; do
    cp "${ICON_SRC_DIR}/icon-${sz}.png" "${ICON_BASE}/${sz}x${sz}/apps/sentinel-console.png"
done

# 3. Install CLI shortcut for the standalone web-app window
chmod +x "${LAUNCHER_SCRIPT}"
ln -sf "${LAUNCHER_SCRIPT}" "${BIN_DIR}/sentinel-console-app"
ln -sf "${LAUNCHER_SCRIPT}" "${BIN_DIR}/sentinel-console-ui"

# 4. Build Exec line for .desktop entries
EXEC_CMD="${LAUNCHER_SCRIPT} --app"
if [ -n "${WINDOW_SIZE}" ]; then
    EXEC_CMD="${EXEC_CMD} --size ${WINDOW_SIZE}"
fi

write_desktop_entry() {
    local dest="$1"
    cat > "${dest}" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=FritShield HUD
GenericName=Local Security Telemetry HUD
Comment=Local-Only Live Telemetry HUD & Terminal Command Deck for FritShield AI
Exec=${EXEC_CMD}
Icon=${PRIMARY_ICON_PATH}
Terminal=false
Categories=System;Monitor;Security;
Keywords=fritshield;sentinel;antivirus;edr;telemetry;hud;monitor;security;dashboard;webapp;
StartupNotify=true
StartupWMClass=SentinelConsole
EOF
    chmod +x "${dest}"
}

# 5. Install Application Menu launcher
write_desktop_entry "${APP_DESKTOP_FILE}"

# 6. Install clickable Desktop shortcut link (if Desktop directory exists)
DESKTOP_LINK_CREATED=0
if [ "${CREATE_DESKTOP_LINK}" -eq 1 ] && [ -d "${DESKTOP_DIR}" ]; then
    write_desktop_entry "${DESKTOP_LINK_FILE}"
    # Mark trusted on Ubuntu GNOME so double-clicking launches immediately
    if command -v gio >/dev/null 2>&1; then
        gio set "${DESKTOP_LINK_FILE}" metadata::trusted true 2>/dev/null || true
    fi
    DESKTOP_LINK_CREATED=1
fi

refresh_desktop_caches

# Resolve which browser engine will power the adjustable web-app window
RESOLVED_CMD="$("${LAUNCHER_SCRIPT}" --dry-run 2>/dev/null || true)"

echo ""
echo "[OK] Sentinel Console Web App installed!"
echo "     App Menu Entry:  ${APP_DESKTOP_FILE}"
if [ "${DESKTOP_LINK_CREATED}" -eq 1 ]; then
    echo "     Desktop Link:    ${DESKTOP_LINK_FILE}"
else
    echo "     Desktop Link:    (skipped)"
fi
echo "     Custom Icon:     ${PRIMARY_ICON_PATH}"
echo "     CLI Launcher:    ${BIN_DIR}/sentinel-console-app"
echo "     Local Web URL:   http://127.0.0.1:8787/"
if [ -n "${RESOLVED_CMD}" ]; then
    echo "     Window Engine:   ${RESOLVED_CMD}"
fi
echo ""
echo "Tip: Double-click 'FritShield HUD' on your Desktop or search 'FritShield HUD' in your"
echo "     App Menu. Drag any window edge/corner to resize — your window size is remembered!"

if [ "${LAUNCH_AFTER}" -eq 1 ]; then
    "${LAUNCHER_SCRIPT}" --app ${WINDOW_SIZE:+--size "${WINDOW_SIZE}"}
fi
