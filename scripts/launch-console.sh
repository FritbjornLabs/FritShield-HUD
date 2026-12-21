#!/usr/bin/env bash
# launch-console.sh — Ensure Sentinel Console is running on 127.0.0.1:8787 and
# open it in its own standalone, resizable web-app window (or regular browser tab).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
URL="${SENTINEL_CONSOLE_URL:-http://127.0.0.1:8787/}"
URL_EXPLICIT=0
if [ -n "${SENTINEL_CONSOLE_URL:-}" ]; then
    URL_EXPLICIT=1
fi
LEGACY_MODE="${SENTINEL_CONSOLE_LEGACY:-0}"
MODE="app"
WINDOW_SIZE_EXPLICIT="${SENTINEL_CONSOLE_WINDOW_SIZE:-}"
DEFAULT_WINDOW_SIZE="1240x820"
BROWSER_OVERRIDE="${SENTINEL_CONSOLE_BROWSER:-}"
PROFILE_DIR="${SENTINEL_CONSOLE_APP_PROFILE:-${HOME}/.local/state/sentinel-console/webapp-profile}"
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: launch-console.sh [OPTIONS]

Launch FritShield Unity HUD (when installed) or legacy Sentinel Console locally.

Options:
  --app, --window       Open in standalone resizable web-app window (default)
  --browser, --tab      Open in default browser tab via xdg-open
  --legacy              Open legacy Sentinel Console (:8787) without redirecting to Unity HUD
  --size WxH            Initial/override window size (e.g. 1240x820 or 980x720)
  --url URL             Override local URL (default: http://127.0.0.1:8787/)
  --browser-bin PATH    Explicit browser binary to use for web-app window
  --dry-run             Print the resolved launch command without starting GUI
  -h, --help            Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --app|--window)
            MODE="app"
            shift
            ;;
        --browser|--tab)
            MODE="browser"
            shift
            ;;
        --legacy)
            LEGACY_MODE=1
            shift
            ;;
        --size)
            [ "$#" -ge 2 ] || { echo "[ERROR] --size requires WxH (e.g. 1240x820)" >&2; exit 2; }
            WINDOW_SIZE_EXPLICIT="$2"
            shift 2
            ;;
        --url)
            [ "$#" -ge 2 ] || { echo "[ERROR] --url requires a URL" >&2; exit 2; }
            URL="$2"
            URL_EXPLICIT=1
            shift 2
            ;;
        --browser-bin)
            [ "$#" -ge 2 ] || { echo "[ERROR] --browser-bin requires a binary path or name" >&2; exit 2; }
            BROWSER_OVERRIDE="$2"
            shift 2
            ;;
        --dry-run|--print-command)
            DRY_RUN=1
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

# Redirect legacy HUD launchers to FritShield Unity HUD GUI when Unity is installed in HOME
UNITY_UI_BIN="${FRITSHIELD_UNITY_UI_BIN:-${HOME}/.local/bin/fritshield-unity-ui}"
UNITY_URL="${FRITSHIELD_UNITY_URL:-http://127.0.0.1:8797/}"
if [ "${LEGACY_MODE}" != "1" ] && [ "${URL_EXPLICIT}" -eq 0 ] && [ -x "${UNITY_UI_BIN}" ]; then
    if [ "${DRY_RUN}" -eq 1 ]; then
        if [ "${MODE}" = "browser" ]; then
            printf 'xdg-open %q\n' "${UNITY_URL}"
        else
            printf '%q\n' "${UNITY_UI_BIN}"
        fi
        exit 0
    fi
    if [ "${MODE}" = "browser" ] && command -v xdg-open >/dev/null 2>&1; then
        if command -v systemctl >/dev/null 2>&1; then
            systemctl --user start fritshield-unity-hud.service >/dev/null 2>&1 || true
        fi
        nohup xdg-open "${UNITY_URL}" >/dev/null 2>&1 &
        disown 2>/dev/null || true
        exit 0
    fi
    nohup "${UNITY_UI_BIN}" >/dev/null 2>&1 &
    disown 2>/dev/null || true
    exit 0
fi

# Normalize trailing slash for health probe
BASE_URL="${URL%/}"
HEALTH_URL="${BASE_URL}/api/v1/health"

parse_size() {
    local raw="$1"
    raw="${raw//,/,}"
    if [[ "${raw}" =~ ^([0-9]+)[xX,]([0-9]+)$ ]]; then
        echo "${BASH_REMATCH[1]},${BASH_REMATCH[2]}"
        return 0
    fi
    return 1
}

if [ -n "${WINDOW_SIZE_EXPLICIT}" ]; then
    WIN_DIM="$(parse_size "${WINDOW_SIZE_EXPLICIT}")" || {
        echo "[ERROR] Invalid --size '${WINDOW_SIZE_EXPLICIT}'. Expected WxH (e.g. 1240x820)." >&2
        exit 2
    }
else
    WIN_DIM="$(parse_size "${DEFAULT_WINDOW_SIZE}")"
fi

is_healthy() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsS --max-time 1 "${HEALTH_URL}" >/dev/null 2>&1
    else
        python3 -c "import urllib.request; urllib.request.urlopen('${HEALTH_URL}', timeout=1).read()" >/dev/null 2>&1
    fi
}

ensure_backend_running() {
    if is_healthy; then
        return 0
    fi

    # 1. Try user systemd service first
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user start sentinel-console.service 2>/dev/null || true
        for _ in $(seq 1 12); do
            if is_healthy; then
                return 0
            fi
            sleep 0.25
        done
    fi

    # 2. Fallback: start server directly if systemd user unit is not active
    if ! is_healthy; then
        if [ -x "${HOME}/.local/bin/sentinel-console" ]; then
            nohup "${HOME}/.local/bin/sentinel-console" >/dev/null 2>&1 &
        else
            PYTHONPATH="${REPO_DIR}${PYTHONPATH:+:${PYTHONPATH}}" \
                nohup /usr/bin/python3 -m sentinel_console >/dev/null 2>&1 &
        fi
        for _ in $(seq 1 20); do
            if is_healthy; then
                return 0
            fi
            sleep 0.25
        done
    fi
}

is_chromium_family() {
    local base
    base="$(basename "$1")"
    case "${base}" in
        google-chrome|google-chrome-stable|google-chrome-beta|chromium|chromium-browser|brave|brave-browser|microsoft-edge|microsoft-edge-stable|vivaldi|vivaldi-stable|opera)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

detect_app_browser() {
    if [ -n "${BROWSER_OVERRIDE}" ]; then
        if command -v "${BROWSER_OVERRIDE}" >/dev/null 2>&1; then
            command -v "${BROWSER_OVERRIDE}"
            return 0
        elif [ -x "${BROWSER_OVERRIDE}" ]; then
            echo "${BROWSER_OVERRIDE}"
            return 0
        fi
    fi

    local cand
    for cand in \
        google-chrome \
        google-chrome-stable \
        chromium \
        chromium-browser \
        brave-browser \
        microsoft-edge \
        microsoft-edge-stable \
        vivaldi \
        vivaldi-stable \
        opera \
        /snap/bin/chromium \
        epiphany \
        epiphany-browser \
        firefox
    do
        if command -v "${cand}" >/dev/null 2>&1; then
            command -v "${cand}"
            return 0
        elif [ -x "${cand}" ]; then
            echo "${cand}"
            return 0
        fi
    done
    return 1
}

build_launch_cmd() {
    LAUNCH_CMD=()
    if [ "${MODE}" = "browser" ]; then
        if command -v xdg-open >/dev/null 2>&1; then
            LAUNCH_CMD=(xdg-open "${URL}")
            return 0
        fi
        return 1
    fi

    local browser_bin=""
    if browser_bin="$(detect_app_browser)"; then
        local bname
        bname="$(basename "${browser_bin}")"
        if is_chromium_family "${browser_bin}"; then
            if [ "${DRY_RUN}" -eq 0 ]; then
                mkdir -p "${PROFILE_DIR}"
            fi
            LAUNCH_CMD=(
                "${browser_bin}"
                "--app=${URL}"
                "--class=SentinelConsole"
                "--name=SentinelConsole"
                "--user-data-dir=${PROFILE_DIR}"
                "--no-first-run"
                "--no-default-browser-check"
                "--disable-features=Translate"
            )
            # Apply initial window size on first launch or whenever --size is explicitly requested.
            # On subsequent launches without --size, Chromium restores the user's resized window bounds.
            if [ -n "${WINDOW_SIZE_EXPLICIT}" ] || [ ! -f "${PROFILE_DIR}/Default/Preferences" ]; then
                LAUNCH_CMD+=("--window-size=${WIN_DIM}")
            fi
            return 0
        elif [ "${bname}" = "epiphany" ] || [ "${bname}" = "epiphany-browser" ]; then
            LAUNCH_CMD=("${browser_bin}" "--application-mode" "${URL}")
            return 0
        elif [ "${bname}" = "firefox" ]; then
            LAUNCH_CMD=("${browser_bin}" "--new-window" "${URL}")
            return 0
        else
            LAUNCH_CMD=("${browser_bin}" "${URL}")
            return 0
        fi
    fi

    if command -v xdg-open >/dev/null 2>&1; then
        LAUNCH_CMD=(xdg-open "${URL}")
        return 0
    fi
    return 1
}

if [ "${DRY_RUN}" -eq 1 ]; then
    if build_launch_cmd; then
        printf '%q ' "${LAUNCH_CMD[@]}"
        printf '\n'
        exit 0
    else
        echo "[ERROR] No supported browser or xdg-open found." >&2
        exit 1
    fi
fi

ensure_backend_running

if build_launch_cmd; then
    nohup "${LAUNCH_CMD[@]}" >/dev/null 2>&1 &
    disown 2>/dev/null || true
else
    echo "Sentinel Console is ready at: ${URL}"
fi
