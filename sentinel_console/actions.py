"""Action catalog and interactive desktop terminal launcher for Sentinel Console."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ConsoleAction:
    id: str
    label: str
    category: str
    description: str
    command: str
    requires_root: bool = False
    confirm: bool = False
    keep_open: bool = True
    cwd: str | None = None
    badge: str = "RUN"

    def to_public_dict(self) -> dict[str, Any]:
        return asdict(self)


def default_actions(sentinel_stack_dir: Path, console_repo_dir: Path, local_cache_path: Path) -> list[ConsoleAction]:
    sdir = str(sentinel_stack_dir)
    cdir = str(console_repo_dir)
    cache = shlex.quote(str(local_cache_path))
    bridge_script = shlex.quote(str(console_repo_dir / "bridge" / "sentinel_console_bridge.py"))

    return [
        # Diagnostics & Status
        ConsoleAction(
            id="sentinel-status",
            label="Sentinel Status",
            category="Diagnostics",
            description="Run sentinel-healer status (vault, EDR, ledger, AI quota) with zero external API cost.",
            command="pkexec /usr/local/bin/sentinel-healer status",
            requires_root=True,
            confirm=False,
            badge="STATUS",
        ),
        ConsoleAction(
            id="sentinel-advice",
            label="Pending AI Advice",
            category="Diagnostics",
            description="Inspect pending AI Advisor recommendations queued for human review.",
            command="pkexec /usr/local/bin/sentinel-healer advice",
            requires_root=True,
            confirm=False,
            badge="ADVICE",
        ),
        ConsoleAction(
            id="verify-ledger",
            label="Verify Forensic Ledger",
            category="Diagnostics",
            description="Cryptographically verify the SHA-256 hash chain of forensic_ledger.jsonl.",
            command="pkexec /usr/local/bin/sentinel-healer verify-ledger",
            requires_root=True,
            confirm=False,
            badge="LEDGER",
        ),
        ConsoleAction(
            id="sync-status",
            label="3-Layer Sync Check",
            category="Diagnostics",
            description="Verify Repo == Live System == fritbjornlabs.com mirror without root password.",
            command=f"{shlex.quote(sdir + '/scripts/sync-status.sh')}",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="SYNC",
        ),
        ConsoleAction(
            id="live-journal",
            label="Tail Healer Journal",
            category="Diagnostics",
            description="Stream live sentinel-healer.service logs in an interactive terminal.",
            command="journalctl -u sentinel-healer.service -f -n 80",
            requires_root=False,
            confirm=False,
            badge="LOGS",
        ),
        ConsoleAction(
            id="website-scan",
            label="Website Sentinel Scan",
            category="Diagnostics",
            description="Run an immediate SFTP integrity verification against fritbjornlabs.com.",
            command=(
                f"set -a && [ -f .env ] && . ./.env; set +a; "
                f"{shlex.quote(sdir + '/website-sentinel-agent/venv/bin/python')} "
                f"{shlex.quote(sdir + '/website-sentinel-agent/sentinel_agent.py')} --scan"
            ),
            requires_root=False,
            confirm=False,
            cwd=sdir + "/website-sentinel-agent",
            badge="SFTP",
        ),
        # Active Security Operations
        ConsoleAction(
            id="deep-snapshot",
            label="Capture Deep Snapshot",
            category="Operations",
            description="Capture root-protected vault, ledger & advice stats into Sentinel Console's local HUD cache.",
            command=f"pkexec /usr/bin/python3 {bridge_script} --output {cache} --chown-uid $(id -u) --chown-gid $(id -g)",
            requires_root=True,
            confirm=False,
            badge="BRIDGE",
        ),
        ConsoleAction(
            id="immediate-scan",
            label="Run Immediate Scan",
            category="Operations",
            description="Trigger an immediate one-shot host, EDR, ClamAV, and network sentinel sweep.",
            command="pkexec /usr/local/bin/sentinel-healer scan",
            requires_root=True,
            confirm=True,
            badge="SCAN",
        ),
        ConsoleAction(
            id="test-alert",
            label="Test Off-Box Alerts",
            category="Operations",
            description="Dispatch a test notification across all configured off-box alert channels.",
            command="pkexec /usr/local/bin/sentinel-healer test-alert",
            requires_root=True,
            confirm=True,
            badge="ALERT",
        ),
        ConsoleAction(
            id="restart-healer",
            label="Restart Healer Daemon",
            category="Operations",
            description="Restart sentinel-healer.service and display active systemd status.",
            command="pkexec /usr/bin/systemctl restart sentinel-healer.service && systemctl status sentinel-healer.service --no-pager",
            requires_root=True,
            confirm=True,
            badge="SYSTEMD",
        ),
        # AI & Autonomous Agents
        ConsoleAction(
            id="launch-brain",
            label="Open Local Brain (OpenCode)",
            category="AI & Agents",
            description="Launch the local Gemma 4 OpenCode operator console in a dedicated terminal.",
            command="if command -v opencode >/dev/null 2>&1; then opencode; elif [ -x \"$HOME/.opencode/bin/opencode\" ]; then \"$HOME/.opencode/bin/opencode\"; else bash -ic 'brain'; fi",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="AI",
        ),
        ConsoleAction(
            id="ollama-status",
            label="Ollama Models & VRAM",
            category="AI & Agents",
            description="Inspect installed local Gemma 4 profiles and currently loaded VRAM allocations.",
            command="ollama list && echo '' && echo '=== Running Models ===' && ollama ps",
            requires_root=False,
            confirm=False,
            badge="OLLAMA",
        ),
        ConsoleAction(
            id="agent-hands-info",
            label="Agent Hands CLI Help",
            category="AI & Agents",
            description="Show agent-hands options, local Ollama defaults, and Telegram admin flags.",
            command="/usr/local/bin/agent-hands --help",
            requires_root=False,
            confirm=False,
            badge="HANDS",
        ),
        ConsoleAction(
            id="inspect-knowledge-gaps",
            label="Inspect Knowledge Gaps",
            category="AI & Agents",
            description="Scoop and deduplicate recorded Gemma knowledge gaps routed by target Knowledgebank skill.",
            command=f"python3 {shlex.quote(sdir + '/scripts/train_gemma_from_gaps.py')}",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="GAPS",
        ),
        ConsoleAction(
            id="escalate-gaps-agent",
            label="Escalate Gaps -> Agent",
            category="AI & Agents",
            description="Generate a $0.00 structured JSON + Markdown self-healing handoff packet for Antigravity / OpenCode.",
            command=f"python3 {shlex.quote(sdir + '/scripts/train_gemma_from_gaps.py')} --escalate agent",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="AGENT",
        ),
        ConsoleAction(
            id="escalate-gaps-cloud",
            label="Escalate Gaps -> Cloud",
            category="AI & Agents",
            description="Synthesize validator-checked Knowledgebank skill patch proposals via Cloud Gemini (proposal only; safe).",
            command=f"python3 {shlex.quote(sdir + '/scripts/train_gemma_from_gaps.py')} --escalate cloud",
            requires_root=False,
            confirm=True,
            cwd=sdir,
            badge="CLOUD",
        ),
        ConsoleAction(
            id="run-gemma-drills",
            label="Run 24 Gemma Drills",
            category="AI & Agents",
            description="Evaluate local gemma4-fast across all 24 Linux/EDR/No-Hallucination triage drills.",
            command=f"python3 {shlex.quote(sdir + '/scripts/train_gemma_from_gaps.py')} --run-drills --drill-model gemma4-fast",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="DRILLS",
        ),
        ConsoleAction(
            id="rebuild-gemma-models",
            label="Rebuild Gemma Profiles",
            category="AI & Agents",
            description="Compile Ollama Modelfiles from Knowledgebank v2.1 and rebuild local gemma4-fast / gemma4-smart.",
            command=f"python3 {shlex.quote(sdir + '/scripts/train_gemma_from_gaps.py')} --rebuild-ollama",
            requires_root=False,
            confirm=True,
            cwd=sdir,
            badge="TRAIN",
        ),
        # Governance & Maintenance
        ConsoleAction(
            id="run-tests",
            label="Run Sentinel Test Suite",
            category="Governance",
            description="Execute Sentinel Stack's automated unit & integration test suite.",
            command=f"{shlex.quote(sdir + '/scripts/release.sh')} --test-only",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="TEST",
        ),
        ConsoleAction(
            id="escalate-advice",
            label="Escalate Advice (Interactive)",
            category="Governance",
            description="Review pending advice and interactively choose an index to escalate to Gemini Flash-Lite.",
            command=(
                "pkexec /usr/local/bin/sentinel-healer advice && echo '' && "
                "read -r -p 'Enter pending advice index to ESCALATE (or leave blank to cancel): ' idx && "
                "[ -n \"$idx\" ] && pkexec /usr/local/bin/sentinel-healer escalate \"$idx\" || echo 'Cancelled.'"
            ),
            requires_root=True,
            confirm=True,
            badge="APPROVAL",
        ),
        ConsoleAction(
            id="apply-advice",
            label="Apply Advice (Interactive)",
            category="Governance",
            description="Review pending advice and interactively choose an index to apply remediation.",
            command=(
                "pkexec /usr/local/bin/sentinel-healer advice && echo '' && "
                "read -r -p 'Enter pending advice index to APPLY (or leave blank to cancel): ' idx && "
                "[ -n \"$idx\" ] && pkexec /usr/local/bin/sentinel-healer apply-advice \"$idx\" || echo 'Cancelled.'"
            ),
            requires_root=True,
            confirm=True,
            badge="APPROVAL",
        ),
        ConsoleAction(
            id="install-bridge",
            label="Install Read-Only Bridge",
            category="Governance",
            description="Install Sentinel Console's optional read-only systemd timer for continuous vault/ledger HUD metrics.",
            command=f"pkexec {shlex.quote(cdir + '/install-bridge.sh')}",
            requires_root=True,
            confirm=True,
            cwd=cdir,
            badge="SETUP",
        ),
        ConsoleAction(
            id="install-webapp",
            label="Install Desktop Web App",
            category="Governance",
            description="Create custom Sentinel Console icons, App Menu entry, and clickable Desktop shortcut opening in an adjustable standalone window.",
            command=f"{shlex.quote(cdir + '/install-webapp.sh')}",
            requires_root=False,
            confirm=False,
            cwd=cdir,
            badge="WEBAPP",
        ),
    ]


class ActionRegistry:
    """Loads built-in + optional user-configured actions and launches them in a real desktop terminal."""

    def __init__(
        self,
        sentinel_stack_dir: Path,
        console_repo_dir: Path,
        local_cache_path: Path,
        custom_actions_path: Path,
    ) -> None:
        self.sentinel_stack_dir = sentinel_stack_dir
        self.console_repo_dir = console_repo_dir
        self.local_cache_path = local_cache_path
        self.custom_actions_path = custom_actions_path

    def list_actions(self) -> list[ConsoleAction]:
        actions: dict[str, ConsoleAction] = {
            a.id: a
            for a in default_actions(self.sentinel_stack_dir, self.console_repo_dir, self.local_cache_path)
        }
        if self.custom_actions_path.is_file():
            try:
                raw = json.loads(self.custom_actions_path.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    for item in raw:
                        if not isinstance(item, dict):
                            continue
                        aid = str(item.get("id", "")).strip()
                        cmd = str(item.get("command", "")).strip()
                        if not aid or not cmd:
                            continue
                        actions[aid] = ConsoleAction(
                            id=aid,
                            label=str(item.get("label", aid)),
                            category=str(item.get("category", "Custom")),
                            description=str(item.get("description", "Custom operator command")),
                            command=cmd,
                            requires_root=bool(item.get("requires_root", False)),
                            confirm=bool(item.get("confirm", True)),
                            keep_open=bool(item.get("keep_open", True)),
                            cwd=str(item["cwd"]) if item.get("cwd") else None,
                            badge=str(item.get("badge", "CUSTOM")),
                        )
            except Exception:
                pass
        return list(actions.values())

    def get_action(self, action_id: str) -> ConsoleAction | None:
        for a in self.list_actions():
            if a.id == action_id:
                return a
        return None

    @staticmethod
    def detect_terminal() -> tuple[str, list[str]] | None:
        candidates = [
            ("gnome-terminal", ["gnome-terminal", "--title={title}", "--", "bash", "-c", "{script}"]),
            ("x-terminal-emulator", ["x-terminal-emulator", "-T", "{title}", "-e", "bash", "-c", "{script}"]),
            ("xfce4-terminal", ["xfce4-terminal", "--title={title}", "-e", "bash -c {quoted_script}"]),
            ("konsole", ["konsole", "-p", "tabtitle={title}", "-e", "bash", "-c", "{script}"]),
            ("xterm", ["xterm", "-T", "{title}", "-e", "bash", "-c", "{script}"]),
        ]
        for name, template in candidates:
            if shutil.which(name):
                return name, template
        return None

    @staticmethod
    def build_terminal_env() -> dict[str, str]:
        env = dict(os.environ)
        # Ensure DISPLAY & XAUTHORITY exist when launched under systemd --user
        if not env.get("DISPLAY"):
            for sock in sorted(Path("/tmp/.X11-unix").glob("X*")) if Path("/tmp/.X11-unix").is_dir() else []:
                env["DISPLAY"] = f":{sock.name[1:]}"
                break
            else:
                env["DISPLAY"] = ":0"
        if not env.get("XAUTHORITY"):
            uid = os.getuid()
            gdm_auth = Path(f"/run/user/{uid}/gdm/Xauthority")
            home_auth = Path.home() / ".Xauthority"
            if gdm_auth.is_file():
                env["XAUTHORITY"] = str(gdm_auth)
            elif home_auth.is_file():
                env["XAUTHORITY"] = str(home_auth)
        return env

    @staticmethod
    def build_wrapper_script(action: ConsoleAction) -> str:
        header = (
            f"printf '\\033[1;36m============================================================\\033[0m\\n'; "
            f"printf '\\033[1;36m  SENTINEL CONSOLE :: %s\\033[0m\\n' {shlex.quote(action.label)}; "
            f"printf '\\033[0;90m  Command: %s\\033[0m\\n' {shlex.quote(action.command)}; "
            f"printf '\\033[0;90m  Started: %s\\033[0m\\n' \"$(date '+%Y-%m-%d %H:%M:%S')\"; "
            f"printf '\\033[1;36m============================================================\\033[0m\\n\\n'; "
        )
        cd_part = f"cd {shlex.quote(action.cwd)} 2>/dev/null || true; " if action.cwd else ""
        footer = (
            "; __rc=$?; "
            "echo ''; "
            "if [ $__rc -eq 0 ]; then "
            "  printf '\\033[1;32m[DONE] Exit code 0\\033[0m\\n'; "
            "else "
            "  printf '\\033[1;31m[EXIT] Exit code %s\\033[0m\\n' \"$__rc\"; "
            "fi; "
            "read -r -p 'Press Enter to close this terminal...' _"
        ) if action.keep_open else ""
        return f"{header}{cd_part}{action.command}{footer}"

    def launch(self, action_id: str, dry_run: bool = False) -> dict[str, Any]:
        action = self.get_action(action_id)
        if not action:
            raise KeyError(f"Unknown action id: {action_id}")

        detected = self.detect_terminal()
        if not detected:
            raise RuntimeError("No supported desktop terminal emulator found (gnome-terminal, x-terminal-emulator, xterm).")

        term_name, template = detected
        title = f"Sentinel Console — {action.label}"
        script = self.build_wrapper_script(action)
        argv = [
            part.format(title=title, script=script, quoted_script=shlex.quote(script))
            for part in template
        ]

        if dry_run:
            return {
                "launched": False,
                "dry_run": True,
                "action_id": action.id,
                "label": action.label,
                "terminal": term_name,
                "command": action.command,
                "argv": argv,
            }

        env = self.build_terminal_env()
        proc = subprocess.Popen(
            argv,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return {
            "launched": True,
            "pid": proc.pid,
            "action_id": action.id,
            "label": action.label,
            "terminal": term_name,
            "command": action.command,
        }
