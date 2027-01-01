# FritShield HUD *(formerly Sentinel Console)*

**FritShield HUD** is a standalone, strictly local-only **Ollama-powered Generative UI** live Linux security telemetry HUD, running report monitor, and interactive terminal command deck built by **Fritbjörn Labs** as an API-driven companion for [FritShield AI](https://fritbjornlabs.com/fritshield.html) (`sentinel-stack`).

> **Product Page:** [https://fritbjornlabs.com/fritshield-hud.html](https://fritbjornlabs.com/fritshield-hud.html)  
> **Unified Next-Gen HUD:** [FritShield Unity HUD](https://github.com/FritbjornLabs/FritShield-AI) (`127.0.0.1:8797`, consolidated in `FritShield-AI` with Sniper 3-Class IT Command Chat & zero-argv `POST /auth/bootstrap`) — `FritShield-HUD` (`sentinel-console`, `127.0.0.1:8787`) remains the lightweight zero-pip standalone telemetry deck & legacy fallback HUD, with built-in Unity lifecycle buttons.  
> *Note: CLI commands, `sentinel-console.service`, and repository URLs remain unchanged for 100% seamless backward compatibility.*

It plugs into your local Linux server cleanly from outside **Sentinel Stack**—adding **zero layers of code** to `sentinel-stack`—and runs with **zero external Python pip dependencies** (100% Python 3 standard library + offline-ready HTML5 Canvas UI).

![Sentinel Console Live Local Telemetry HUD](website/sentinel-console-preview.webp)

---

## Third-Party Non-Affiliation & Disclaimer

Fritbjörn Labs and MindHive Systems are independent projects and are **not** affiliated with, endorsed by, sponsored by, or officially associated with **Google** (including **Gemini** and **Gemma**), **Ollama**, any **CLI** tools or vendors, or any other third-party entity, software project, model, or service.

All third-party trademarks, trade names, and logos belong to their respective owners. References to third-party tools, models, or services describe compatibility or user-configured integrations only and do not imply any partnership, sponsorship, or warranty by those third parties.

If you download, clone, build, or run this repository, you do so at your own risk and are responsible for complying with all applicable third-party licenses, terms, and local laws. This software is provided **"AS IS"**, without warranties or conditions of any kind, either express or implied.

For the complete **Master Legal Notice, Apache-2.0 License, Public Source & Privacy Policy, Security Policy, and Product-Specific Risk Disclosures**, see [LEGAL.md](LEGAL.md), [LICENSE](LICENSE), [NOTICE](NOTICE), [SECURITY.md](SECURITY.md), [https://fritbjornlabs.com/license.html](https://fritbjornlabs.com/license.html), and [https://fritbjornlabs.com/privacy.html](https://fritbjornlabs.com/privacy.html).  
**Contact:** `fritbjorn@fritbjornlabs.com` | Website Support Chat ([https://fritbjornlabs.com](https://fritbjornlabs.com)) | Telegram ([@fritbjorn_labs](https://t.me/fritbjorn_labs))

---

## Core Design Principles

1. **Strictly Local-Only (`127.0.0.1`)**: Refuses to bind to non-loopback addresses (`0.0.0.0`, LAN, WAN). Enforces `Host` header validation (DNS-rebinding protection), `Origin` verification, and a per-session random `X-Console-Token` (`0600` in `~/.local/state/sentinel-console/api.token`) on all state-changing `POST` endpoints.
2. **Zero-Touch API Relationship**: Reads live Linux host telemetry (`/proc`, `/sys/class/thermal`, `nvidia-smi`, `systemd`, Ollama `127.0.0.1:11434`) and streams structured reports from `journalctl` (`sentinel-healer.service` and `website-sentinel.service`) without modifying a single file inside `sentinel-stack`.
3. **Local Ollama Generative UI Studio**: Describe the HUD you want in plain English (or click **Auto-Compose**) and your local Ollama model (`gemma4-fast`, `gemma4-smart`, `gemma4:e2b`, etc.) composes or conversationally refines a typed, schema-validated 12-column live-bound layout across 14 real-time widget types (radial SVG gauges, Canvas timelines, filtered activity streams, situational briefs, diagnostic checklists, Ollama VRAM monitor, Knowledge-Gap loop, and Command Deck). Includes 6 instant presets, Undo/Redo, a live Blueprint JSON Inspector, and locally saved views (`~/.local/state/sentinel-console/workspaces.json`).
4. **Capability-Aware Terminal Command Deck, Pull-Only Boundary & Safe Pause/Resume Controls**: Press any button in the GUI to launch a real local desktop terminal window (`gnome-terminal`, `x-terminal-emulator`, `xfce4-terminal`, `konsole`, or `xterm`) executing the corresponding script interactively—automatically filtering buttons to services installed on the local node (never leaking Host-only controls onto workstations), strictly enforcing a pull-only update boundary (`git pull` / `suite_updater`, zero internal push/release tools exposed in end-user UI), greying out uninstalled services in the Pause/Resume modal, and including 1-click **Sniper Local AI & Knowledge-Gap Training** actions (`build-sniper-dataset`, `inspect-knowledge-gaps`, `run-gemma-drills`, `rebuild-gemma-models`, `post-install-check`) while preserving `pkexec` prompts and interactive approvals (`escalate`, `apply-advice`).
5. **Optional Read-Only Deep Bridge**: Works out-of-the-box as a regular user with zero root privileges. When you also want continuous readouts of root-protected `/var/lib/sentinel-healer` state (Golden-Master Vault snapshots, SHA-256 Forensic Ledger verification, Pending AI Advice, and API quota), use either the 1-click **Capture Deep Snapshot** button or install Sentinel Console's optional read-only `sentinel-console-bridge.timer`.
6. **Fritnet AI Hive, One-Click Workstation Pairing & Suite Auto-Updater Status**: Displays live connected Fritnet workstations (hardware tier, active model, attestation scores, CPU/RAM, DNS & service diagnostics, ClamAV status, and Host-proxied Cloud AI escalations) via `/api/v1/hive/status`, live Suite Auto-Updater status via `/api/v1/updater/status`, tails `fritnet-host-hive.service` in the live Activity Stream, and provides one-click **Self-Discover Host** (`/api/v1/hive/discover`), pairing-key enrollment (`/api/v1/hive/pair`), and clickable Hive Command Deck actions.
7. **100% Offline-Capable**: No external CDN scripts, no cloud telemetry, no external fonts required.

---

## Architecture

```text
┌───────────────────────────────────────────────────────────────────────────┐
│                    SENTINEL CONSOLE (127.0.0.1:8787)                      │
├─────────────────────────────────────┬─────────────────────────────────────┤
│  Local Browser HUD (Offline SPA)    │  Local JSON + SSE REST API (/api/v1)│
│  - High-DPI Canvas Timelines        │  - /api/v1/health                   │
│    (CPU/Temp, RAM/GPU, Net/Disk,    │  - /api/v1/telemetry/current        │
│     Sentinel Activity Pulse)        │  - /api/v1/telemetry/history        │
│  - Running-Style Report Feed        │  - /api/v1/events                   │
│  - Daemon, Ollama & Process Panels  │  - /api/v1/stream (Live SSE)        │
│  - Knowledge-Gap Loop Panel (Req/Opt)│  - /api/v1/knowledge-loop          │
│  - Terminal Command Deck Buttons    │  - /api/v1/actions + /:id/launch    │
│  - Deep Bridge Status Card          │  - /api/v1/bridge & /openapi.json   │
├─────────────────────────────────────┴─────────────────────────────────────┤
│  Telemetry & Plugin Layer (Zero modifications to sentinel-stack)          │
│  - Pure /proc + thermal + nvidia-smi + systemd + Ollama collectors        │
│  - Live journalctl followers (sentinel-healer + website-sentinel)         │
│  - Local SQLite ring-buffered history (~/.local/state/sentinel-console)   │
│  - Optional read-only bridge (/run/sentinel-console-bridge/snapshot.json) │
└───────────────────────────────────────────────────────────────────────────┘
```

---

## Quickstart Installation

### 1. Clone the Standalone Repository

```bash
git clone https://fritbjornlabs.com/repos/sentinel-console.git
cd sentinel-console
```

### 2. Install & Start (Regular User — No Root Required)

```bash
./install.sh
```

This installs:
- `~/.local/bin/sentinel-console` (CLI server launcher)
- `~/.local/bin/sentinel-console-ui` & `~/.local/bin/sentinel-console-app` (opens `http://127.0.0.1:8787/` in its own standalone adjustable web-app window)
- `~/.config/systemd/user/sentinel-console.service` (enabled & started immediately)
- Custom Sentinel Console icons (`~/.local/share/icons/hicolor/.../sentinel-console.{svg,png}`)
- `~/.local/share/applications/sentinel-console.desktop` (App Menu launcher)
- `~/.config/sentinel-console/actions.json` (editable custom command buttons)

### 2b. Optional: Install as a Desktop Web App (Icon + Clickable Desktop Link + Adjustable Window)

To install a clickable Desktop shortcut icon & App Menu entry that opens Sentinel Console as its own standalone, resizable desktop web-app window (no browser tabs or address bar, custom dock icon, remembers your resized window dimensions):

```bash
./install-webapp.sh
```

Useful options:
- `./install-webapp.sh --launch` — install and immediately open the web-app window
- `./install-webapp.sh --size 1100x760` — specify a custom window size
- `./install-webapp.sh --no-desktop` — App Menu icon only (skip Desktop shortcut)
- `./install-webapp.sh --uninstall` — remove desktop web-app icon, shortcut link, and isolated app profile

You can still open the exact same local web page anytime in a normal browser tab (`sentinel-console-ui --browser`) or at:

```text
http://127.0.0.1:8787/
```

### 3. Optional: Install the Read-Only Deep Bridge (Root via `pkexec`)

If you want continuous 30-second readouts of root-protected Sentinel Stack vault, SHA-256 forensic ledger, and pending AI advice without clicking "Capture Deep Snapshot":

```bash
pkexec ./install-bridge.sh
```

This installs a hardened, read-only systemd timer (`sentinel-console-bridge.timer`) owned solely by Sentinel Console. It never modifies `sentinel-stack`.

---

## Local REST & SSE API Reference

All endpoints are strictly local (`http://127.0.0.1:8787`). Inspect the live machine-readable OpenAPI schema at `http://127.0.0.1:8787/api/v1/openapi.json`.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/health` | Server health, loopback bind address, uptime, SSE clients, bridge status |
| `GET` | `/api/v1/telemetry/current` | Full live host, CPU/per-core, memory, GPU, disk, network, processes, systemd & Ollama snapshot |
| `GET` | `/api/v1/telemetry/history?window=300` | Downsampled SQLite time-series points (`window` in seconds: `300`, `900`, `3600`, `21600`) |
| `GET` | `/api/v1/events?limit=150&source=all&category=all&severity=all&since_sec=all&q=` | Running-style structured reports from `sentinel-healer`, `website-sentinel`, `ollama`, and operator launches with technician triage filters (`agent-escalations`, `gemini`, `gemma`, `ollama`, `ai-advisor`, `knowledge-gap`, subsystem categories, `warn_alert`/`non_ok` levels, and time windows) |
| `GET` | `/api/v1/stream` | Server-Sent Events (SSE) real-time push stream (`event: telemetry`, `event: event`) |
| `GET` | `/api/v1/knowledge-loop` | Self-Improving AI & Knowledge-Gap Loop state (`required` core user-space metrics + `optional` bridge/config/handoff artifact metrics) |
| `GET` | `/api/v1/bridge` | Read-only Sentinel Stack deep bridge snapshot & freshness metadata (including root knowledge-gap counts & escalation config) |
| `GET` | `/api/v1/ai-advisor/cooldown` | Current detected AI Advisor cooldown state (`enabled`, `seconds`, `source`) |
| `POST` | `/api/v1/ai-advisor/cooldown` | Toggle AI Advisor cooldown ON/OFF and set duration via `pkexec` (requires `X-Console-Token` header) |
| `GET` | `/api/v1/monitoring/state` | Current Sentinel monitoring & local Ollama pause/resume state (`paused`, `status`, per-unit states) |
| `POST` | `/api/v1/monitoring/pause` | Pause Sentinel Healer, Website Sentinel, Ollama & optionally ClamAV (Game Mode) via `pkexec` + user systemd |
| `POST` | `/api/v1/monitoring/resume` | Resume paused Sentinel monitoring & local Ollama services via `pkexec` + user systemd |
| `GET` | `/api/v1/actions` | Registered interactive terminal action catalog |
| `POST` | `/api/v1/actions/{id}/launch` | Launch a registered command in a local desktop terminal (requires `X-Console-Token` header) |
| `GET` | `/api/v1/genui/models` | Local Ollama reachability, installed & active VRAM models for Generative UI |
| `GET` | `/api/v1/genui/presets` | Built-in instant Generative UI HUD presets and supported 14 live widget types |
| `POST` | `/api/v1/genui/generate` | Generate or conversationally refine a live-bound HUD blueprint via local Ollama (`X-Console-Token`) |
| `POST` | `/api/v1/genui/validate` | Validate and normalize a user-edited Blueprint JSON payload (`X-Console-Token`) |
| `GET` / `POST` | `/api/v1/genui/workspaces` | List or save named Generative UI HUD workspaces locally (`~/.local/state/sentinel-console/workspaces.json`) |
| `DELETE` | `/api/v1/genui/workspaces/{id}` | Delete a locally saved Generative UI HUD workspace (`X-Console-Token`) |

Example local script integration:

```bash
TOKEN="$(cat ~/.local/state/sentinel-console/api.token)"
curl -s http://127.0.0.1:8787/api/v1/health | python3 -m json.tool
curl -s -X POST http://127.0.0.1:8787/api/v1/actions/sentinel-status/launch \
  -H "X-Console-Token: ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"dry_run": true}'
```

---

## Customizing Command Buttons

Edit `~/.config/sentinel-console/actions.json` to add your own scripts or override existing action entries. Sentinel Console merges your custom catalog automatically without requiring a code change.

---

## Running Automated Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## License & Legal Notice

Free & Open Source under the **Apache License, Version 2.0** with mandatory attribution in [NOTICE](NOTICE) (crediting [fritbjornlabs.com](https://fritbjornlabs.com)). See [LICENSE](LICENSE), [NOTICE](NOTICE), [LEGAL.md](LEGAL.md), and [SECURITY.md](SECURITY.md) (also published at [https://fritbjornlabs.com/license.html](https://fritbjornlabs.com/license.html) and [https://fritbjornlabs.com/privacy.html](https://fritbjornlabs.com/privacy.html)).
