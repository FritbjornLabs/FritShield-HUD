"""Action catalog and interactive desktop terminal launcher for Sentinel Console."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

CUSTOM_ACTION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
CUSTOM_ACTION_MAX_COMMAND_LEN = 1024
CUSTOM_ACTION_MAX_FILE_BYTES = 262144
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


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
    requires_capability: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return asdict(self)


def detect_installed_capabilities(sentinel_stack_dir: Path) -> set[str]:
    """Detect which optional Sentinel / Fritnet / networking tools are installed locally."""
    caps: set[str] = set()
    home = Path.home()

    if (
        Path("/usr/local/bin/sentinel-healer").exists()
        or Path("/etc/systemd/system/sentinel-healer.service").exists()
    ):
        caps.add("healer")

    if (
        (sentinel_stack_dir / "website-sentinel-agent" / ".env").is_file()
        or Path("/etc/systemd/system/website-sentinel.timer").exists()
        or (home / ".config" / "systemd" / "user" / "website-sentinel.timer").exists()
    ):
        caps.add("website_sentinel")

    if (
        Path("/etc/systemd/system/fritnet-host-hive.service").exists()
        or (home / ".config" / "systemd" / "user" / "fritnet-host-hive.service").exists()
        or Path("/etc/sentinel-healer/hive_tokens").is_dir()
    ):
        caps.add("host_hive")

    if "host_hive" in caps and (
        (sentinel_stack_dir / "mobileman" / "index.html").is_file()
        or Path("/opt/sentinel-healer/mobileman/index.html").is_file()
    ):
        caps.add("mobileman_host")

    if (
        Path("/etc/systemd/system/fritnet-client-ai.service").exists()
        or Path("/usr/lib/systemd/system/fritnet-client-ai.service").exists()
        or Path("/lib/systemd/system/fritnet-client-ai.service").exists()
        or Path("/etc/fritnet/client_tier.json").is_file()
    ):
        caps.add("client_ai")

    if (
        (sentinel_stack_dir / "fritnet_hive.py").is_file()
        or Path("/opt/sentinel-healer/fritnet_hive.py").is_file()
        or "client_ai" in caps
    ):
        caps.add("client_hive")

    if shutil.which("ollama") is not None:
        caps.add("ollama")

    if Path("/usr/local/bin/agent-hands").exists():
        caps.add("agent_hands")

    if "healer" in caps and (sentinel_stack_dir / "scripts" / "train_gemma_from_gaps.py").is_file():
        caps.add("sentinel_stack")

    if shutil.which("tailscale") is not None:
        caps.add("tailscale")

    if shutil.which("wg") is not None:
        caps.add("wireguard")

    if shutil.which("ufw") is not None or Path("/usr/sbin/ufw").exists():
        caps.add("ufw")

    if shutil.which("smbstatus") is not None:
        caps.add("samba")

    if "healer" in caps and (sentinel_stack_dir / "scripts" / "post-install-check.sh").is_file():
        caps.add("post_install_check")

    if shutil.which("usbguard") is not None or Path("/usr/bin/usbguard").exists():
        caps.add("usbguard")

    if (
        Path("/etc/systemd/system/sshd.service").exists()
        or Path("/etc/systemd/system/multi-user.target.wants/ssh.service").exists()
        or Path("/usr/sbin/sshd").exists()
    ):
        caps.add("ssh_server")

    if shutil.which("clamdscan") is not None and (
        "healer" in caps
        or Path("/etc/systemd/system/multi-user.target.wants/clamav-daemon.service").exists()
    ):
        caps.add("clamav")

    unity_user_installed = (
        (home / ".local" / "bin" / "fritshield-unity-hud").exists()
        or (home / ".local" / "bin" / "fritshield-unity-ui").exists()
        or (home / ".config" / "systemd" / "user" / "fritshield-unity-hud.service").exists()
        or Path("/usr/bin/fritshield-unity-hud").exists()
    )
    unity_opted_out = Path("/etc/fritshield-unity/disabled").exists()
    if unity_user_installed or (
        not unity_opted_out
        and (
            Path("/opt/sentinel-healer/fritshield_unity/hud_server.py").exists()
            or (sentinel_stack_dir / "fritshield_unity" / "hud_server.py").is_file()
            or (home / "fritshield-unity" / "fritshield_unity" / "hud_server.py").is_file()
        )
    ):
        caps.add("unity_hud")

    if (
        (sentinel_stack_dir / "scripts" / "install-unity-hud.sh").is_file()
        or (sentinel_stack_dir / "scripts" / "uninstall-unity-hud.sh").is_file()
        or Path("/opt/sentinel-healer/scripts/install-unity-hud.sh").exists()
        or Path("/opt/sentinel-healer/scripts/uninstall-unity-hud.sh").exists()
    ):
        caps.add("unity_lifecycle")

    if "host_hive" in caps and (
        (home / "bashcraft" / "bashcraft" / "remote_admin.py").is_file()
        or shutil.which("bashcraft") is not None
    ):
        caps.add("bashcraft_host")

    if (
        (sentinel_stack_dir / "updater" / "suite_updater.py").is_file()
        or Path("/opt/sentinel-healer/updater/suite_updater.py").is_file()
    ):
        caps.add("suite_updater")

    if "unity_hud" in caps and "host_hive" in caps:
        caps.add("unity_host_hive")

    if "host_hive" in caps and (
        (sentinel_stack_dir / "sentinel_modules" / "cloud_providers.py").is_file()
        or Path("/opt/sentinel-healer/sentinel_modules/cloud_providers.py").is_file()
    ):
        caps.add("sniper_comm_host")

    return caps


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
            requires_capability="healer",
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
            requires_capability="healer",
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
            requires_capability="healer",
        ),
        ConsoleAction(
            id="post-install-check",
            label="Post-Install Doctor (Check)",
            category="Diagnostics",
            description="Run read-only Host post-install checks (HUD pkexec, IPv6/DNS, .git ownership, Hive, UFW, SSH, USBGuard, ClamAV).",
            command=f"{shlex.quote(sdir + '/scripts/post-install-check.sh')} --check",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="DOCTOR",
            requires_capability="post_install_check",
        ),
        ConsoleAction(
            id="usbguard-devices",
            label="USBGuard Devices List",
            category="Diagnostics",
            description="Inspect currently attached USB devices and USBGuard allow/block policy rules via pkexec.",
            command="pkexec /usr/bin/usbguard list-devices",
            requires_root=True,
            confirm=False,
            badge="USB",
            requires_capability="usbguard",
        ),
        ConsoleAction(
            id="suite-git-pull-all",
            label="Git Pull All Suite Repos",
            category="Governance",
            description="Run suite_updater (--check-now) to pull, deploy, and restart services, then pull any remaining clean repos.",
            command=(
                "if [ -f /opt/sentinel-healer/updater/suite_updater.py ]; then "
                "pkexec /usr/bin/python3 /opt/sentinel-healer/updater/suite_updater.py --check-now || true; "
                "fi; "
                f"for r in {shlex.quote(sdir)} {shlex.quote(cdir)} \"$HOME/fritshield-net\"; do "
                "[ -d \"$r/.git\" ] || continue; "
                "echo \"==> Checking $r\"; "
                "if [ -z \"$(git -C \"$r\" status --porcelain)\" ]; then "
                "git -C \"$r\" pull --ff-only origin main || true; "
                "else echo \"  [SKIP] dirty working tree in $r\"; fi; "
                "done"
            ),
            requires_root=True,
            confirm=True,
            cwd=sdir,
            badge="UPDATE",
        ),
        ConsoleAction(
            id="suite-list-staged",
            label="Inspect Staged Suite Updates",
            category="Governance",
            description="Inspect unverified remote suite commits staged for explicit operator signature/approval.",
            command=(
                "if [ -f /opt/sentinel-healer/updater/suite_updater.py ]; then "
                "/usr/bin/python3 /opt/sentinel-healer/updater/suite_updater.py --list-staged; "
                f"else /usr/bin/python3 {shlex.quote(sdir + '/updater/suite_updater.py')} --list-staged; fi"
            ),
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="STAGED",
            requires_capability="suite_updater",
        ),
        ConsoleAction(
            id="suite-approve-staged",
            label="Approve All Staged Suite Updates",
            category="Governance",
            description="Explicitly authorize staged suite commit SHAs via pkexec after reviewing staged diffs.",
            command=(
                "if [ -f /opt/sentinel-healer/updater/suite_updater.py ]; then "
                "pkexec /usr/bin/python3 /opt/sentinel-healer/updater/suite_updater.py --approve-staged all; "
                f"else pkexec /usr/bin/python3 {shlex.quote(sdir + '/updater/suite_updater.py')} --approve-staged all; fi"
            ),
            requires_root=True,
            confirm=True,
            cwd=sdir,
            badge="APPROVE",
            requires_capability="suite_updater",
        ),
        ConsoleAction(
            id="suite-reset-lan-host",
            label="Reset Repo to LAN Host",
            category="Updates",
            description="Reset local sentinel-stack checkout to lan-host/main via pkexec to recover diverged pull-only nodes.",
            command=(
                "pkexec /usr/bin/python3 -c \"import subprocess,pathlib; "
                "p=next((str(d) for d in [pathlib.Path('/opt/sentinel-healer'),*pathlib.Path('/home').glob('*/sentinel-stack')] if (d/'.git').is_dir()), None); "
                "assert p, 'sentinel-stack repo not found'; "
                "subprocess.run(['git','-C',p,'reset','--hard','lan-host/main'], check=True)\""
            ),
            requires_root=True,
            confirm=True,
            cwd=sdir,
            badge="RESET",
            requires_capability="suite_updater",
        ),
        ConsoleAction(
            id="suite-reset-origin",
            label="Reset Repo to Origin Main",
            category="Updates",
            description="Fetch and reset local sentinel-stack checkout to origin/main via pkexec to recover diverged pull-only nodes.",
            command=(
                "pkexec /usr/bin/python3 -c \"import subprocess,pathlib; "
                "p=next((str(d) for d in [pathlib.Path('/opt/sentinel-healer'),*pathlib.Path('/home').glob('*/sentinel-stack')] if (d/'.git').is_dir()), None); "
                "assert p, 'sentinel-stack repo not found'; "
                "subprocess.run(['git','-C',p,'fetch','origin','main'], check=True); "
                "subprocess.run(['git','-C',p,'reset','--hard','origin/main'], check=True)\""
            ),
            requires_root=True,
            confirm=True,
            cwd=sdir,
            badge="RESET",
            requires_capability="suite_updater",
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
            requires_capability="healer",
        ),
        ConsoleAction(
            id="website-scan",
            label="Website Sentinel Scan",
            category="Diagnostics",
            description="Run an immediate SFTP integrity verification against your configured website.",
            command=(
                f"set -a && [ -f .env ] && . ./.env; set +a; "
                f"{shlex.quote(sdir + '/website-sentinel-agent/venv/bin/python')} "
                f"{shlex.quote(sdir + '/website-sentinel-agent/sentinel_agent.py')} --scan"
            ),
            requires_root=False,
            confirm=False,
            cwd=sdir + "/website-sentinel-agent",
            badge="SFTP",
            requires_capability="website_sentinel",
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
            requires_capability="healer",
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
            requires_capability="healer",
        ),
        ConsoleAction(
            id="clamav-quick-scan",
            label="ClamAV Host Quick Scan",
            category="Operations",
            description="Run an immediate ClamAV scan of /tmp, /var/tmp, and /dev/shm via clamdscan.",
            command="pkexec /usr/bin/clamdscan --infected --multiscan /tmp /var/tmp /dev/shm",
            requires_root=True,
            confirm=True,
            badge="CLAMAV",
            requires_capability="clamav",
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
            requires_capability="healer",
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
            requires_capability="healer",
        ),
        ConsoleAction(
            id="monitoring-pause-cli",
            label="Pause Monitoring (Terminal)",
            category="Operations",
            description="Pause installed Sentinel / AI services via pkexec in an interactive terminal.",
            command=(
                f"pkexec /usr/bin/python3 {shlex.quote(cdir + '/bridge/sentinel_pause_ctl.py')} --action pause "
                f"--units sentinel-healer.service,fritnet-host-hive.service,fritnet-client-ai.service,fritshield-updater.service,ollama.service,clamav-daemon.service"
            ),
            requires_root=True,
            confirm=True,
            badge="PAUSE",
        ),
        ConsoleAction(
            id="monitoring-resume-cli",
            label="Resume Monitoring (Terminal)",
            category="Operations",
            description="Resume installed Sentinel / AI services via pkexec in an interactive terminal.",
            command=(
                f"pkexec /usr/bin/python3 {shlex.quote(cdir + '/bridge/sentinel_pause_ctl.py')} --action resume "
                f"--units sentinel-healer.service,fritnet-host-hive.service,fritnet-client-ai.service,fritshield-updater.service,ollama.service,clamav-daemon.service"
            ),
            requires_root=True,
            confirm=False,
            badge="RESUME",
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
            requires_capability="ollama",
        ),
        ConsoleAction(
            id="ollama-enable-health",
            label="Reload & Enable Ollama + Health Check",
            category="AI & Agents",
            description="Run systemctl daemon-reload, enable --now ollama.service, and verify 127.0.0.1:11434/api/tags reachability.",
            command=(
                "pkexec /bin/sh -c '/usr/bin/systemctl daemon-reload && "
                "(/usr/bin/systemctl reset-failed ollama.service >/dev/null 2>&1 || true) && "
                "/usr/bin/systemctl enable --now ollama.service' && "
                "systemctl is-active --quiet ollama.service && "
                "curl -sf --max-time 3 http://127.0.0.1:11434/api/tags >/dev/null && "
                "echo '[OK] ollama.service active & enabled; http://127.0.0.1:11434/api/tags reachable.'"
            ),
            requires_root=True,
            confirm=False,
            badge="REPAIR",
            requires_capability="ollama",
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
            requires_capability="agent_hands",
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
            requires_capability="sentinel_stack",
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
            requires_capability="sentinel_stack",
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
            requires_capability="sentinel_stack",
        ),
        ConsoleAction(
            id="run-gemma-drills",
            label="Run 24 Sniper Drills",
            category="AI & Agents",
            description="Evaluate local fritshield-sniper across all 24 Linux/EDR/No-Hallucination triage drills.",
            command=f"python3 {shlex.quote(sdir + '/scripts/train_gemma_from_gaps.py')} --run-drills --drill-model fritshield-sniper",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="DRILLS",
            requires_capability="sentinel_stack",
        ),
        ConsoleAction(
            id="rebuild-gemma-models",
            label="Rebuild Sniper & Gemma Profiles",
            category="AI & Agents",
            description="Compile Ollama Modelfiles, refresh Sniper SFT dataset from 3-Class IT Atlas & daily HUD chat digest, and rebuild local Sniper & Gemma profiles.",
            command=f"python3 {shlex.quote(sdir + '/scripts/train_gemma_from_gaps.py')} --rebuild-ollama",
            requires_root=False,
            confirm=True,
            cwd=sdir,
            badge="TRAIN",
            requires_capability="sentinel_stack",
        ),
        ConsoleAction(
            id="build-sniper-dataset",
            label="Build Sniper SFT Dataset",
            category="AI & Agents",
            description="Distill 3-Class IT Command Atlas (Specialized, Hybrid, Linux), Triage Drills, and scrubbed daily HUD chat into Sniper SFT JSONL datasets.",
            command=f"python3 {shlex.quote(sdir + '/scripts/train_gemma_from_gaps.py')} --build-sniper-dataset",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="DATASET",
            requires_capability="sentinel_stack",
        ),
        # Governance & Maintenance
        ConsoleAction(
            id="run-tests",
            label="Run Sentinel Test Suite",
            category="Governance",
            description="Execute Sentinel Stack's automated unit & integration test suite.",
            command=f"PY={shlex.quote(sdir + '/website-sentinel-agent/venv/bin/python')}; [ -x \"$PY\" ] || PY=/usr/bin/python3; \"$PY\" -m unittest discover -s {shlex.quote(sdir + '/tests')} -p 'test_*.py'",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="TEST",
            requires_capability="sentinel_stack",
        ),
        ConsoleAction(
            id="post-install-fix",
            label="Post-Install Doctor (Auto-Fix)",
            category="Governance",
            description="Run post-install-check.sh --fix to automatically repair detected Host/HUD/IPv6/USBGuard/SSH issues in a single pkexec prompt.",
            command=f"{shlex.quote(sdir + '/scripts/post-install-check.sh')} --fix",
            requires_root=True,
            confirm=True,
            cwd=sdir,
            badge="AUTOFIX",
            requires_capability="post_install_check",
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
            requires_capability="healer",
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
            requires_capability="healer",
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
            requires_capability="healer",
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
        # Fritnet Two-Tier AI Hive
        ConsoleAction(
            id="hive-host-start",
            label="Generate Host Pairing Key (+ Start)",
            category="Fritnet Hive",
            description="Ensure fritnet-host-hive.service is running on :8790 and enqueue a single-use pairing code via hive_commands.db.",
            command=(
                "HIVE_BIN=/opt/sentinel-healer/fritnet_hive.py; "
                f"[ -f \"$HIVE_BIN\" ] || HIVE_BIN={shlex.quote(sdir + '/fritnet_hive.py')}; "
                "pkexec /usr/bin/python3 \"$HIVE_BIN\" pair --ttl 600 --start-if-inactive"
            ),
            requires_root=True,
            confirm=False,
            cwd=sdir,
            badge="HOST",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-mobile-pair-operator",
            label="Pair MobileMan Phone (Operator)",
            category="Fritnet Hive",
            description="Generate a single-use MobileMan HTTPS (:8791) operator pairing code with scannable QR barcode & SSH prefill.",
            command=(
                "HIVE_BIN=/opt/sentinel-healer/fritnet_hive.py; "
                f"[ -f \"$HIVE_BIN\" ] || HIVE_BIN={shlex.quote(sdir + '/fritnet_hive.py')}; "
                "pkexec /usr/bin/python3 \"$HIVE_BIN\" pair --role mobile_operator --ttl 600 --qr --start-if-inactive"
            ),
            requires_root=True,
            confirm=False,
            cwd=sdir,
            badge="HOST",
            requires_capability="mobileman_host",
        ),
        ConsoleAction(
            id="hive-mobile-pair-viewer",
            label="Pair MobileMan Phone (Viewer)",
            category="Fritnet Hive",
            description="Generate a single-use MobileMan HTTPS (:8791) read-only viewer pairing code with scannable QR barcode.",
            command=(
                "HIVE_BIN=/opt/sentinel-healer/fritnet_hive.py; "
                f"[ -f \"$HIVE_BIN\" ] || HIVE_BIN={shlex.quote(sdir + '/fritnet_hive.py')}; "
                "pkexec /usr/bin/python3 \"$HIVE_BIN\" pair --role mobile_viewer --ttl 600 --qr --start-if-inactive"
            ),
            requires_root=True,
            confirm=False,
            cwd=sdir,
            badge="HOST",
            requires_capability="mobileman_host",
        ),
        ConsoleAction(
            id="hive-configure-net",
            label="Configure Hive Firewall",
            category="Fritnet Hive",
            description="Open port 8790/tcp in UFW strictly for detected local LAN subnets.",
            command=f"python3 {shlex.quote(sdir + '/fritnet_hive.py')} configure-network --apply",
            requires_root=True,
            confirm=True,
            cwd=sdir,
            badge="UFW",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-sniper-comms-inspect",
            label="Inspect Sniper AI Dialogue & Receipts",
            category="Fritnet Hive",
            description="View live Node <-> Host Sniper AI help/permission requests, signed Host receipts, self-approved BashCraft dispatches, and fleet knowledge gaps.",
            command=(
                "python3 -c 'import json, pathlib; p=pathlib.Path(\"/run/sentinel-healer/hive_snapshot.json\"); "
                "d=json.loads(p.read_text()) if p.is_file() else {}; "
                "print(json.dumps({\"sniper_comms\": d.get(\"sniper_comms\", [])[-10:], "
                "\"pending_sniper_approvals\": d.get(\"pending_sniper_approvals\", []), "
                "\"fleet_knowledge_gaps\": d.get(\"fleet_knowledge_gaps\", [])[-10:]}, indent=2))'"
            ),
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="SNIPER",
            requires_capability="sniper_comm_host",
        ),
        ConsoleAction(
            id="hive-push-sniper-probe",
            label="Push Fleet Sniper Probe",
            category="Fritnet Hive",
            description="Enqueue a read-only Sniper deep telemetry & self-awareness probe across all connected workstations.",
            command=(
                "HIVE_BIN=/opt/sentinel-healer/fritnet_hive.py; "
                f"[ -f \"$HIVE_BIN\" ] || HIVE_BIN={shlex.quote(sdir + '/fritnet_hive.py')}; "
                "pkexec /usr/bin/python3 \"$HIVE_BIN\" push-command --node '*' --cmd sniper_probe"
            ),
            requires_root=True,
            confirm=False,
            cwd=sdir,
            badge="PROBE",
            requires_capability="sniper_comm_host",
        ),
        ConsoleAction(
            id="bashcraft-remote-terminal",
            label="BashCraft Pop-Up Remote Tunnel",
            category="Fritnet Hive",
            description="Open a specialized standalone pop-up CMD tunnel (key-only LAN SSH + one-way Host -> Node :send transfer + remote kernel presets + local CLI + AI Co-Pilot) to a paired node.",
            command=(
                "read -r -p 'Target node_id (e.g. alice-workstation-01): ' nid && "
                "if [ -z \"$nid\" ]; then echo 'Cancelled.'; else "
                "read -r -p \"SSH user [auto]: \" suser && "
                "read -r -p 'Lease TTL minutes [15]: ' sttl && "
                "pkexec /usr/bin/true && "
                "python3 -m bashcraft.cli remote \"$nid\" "
                "${suser:+--user \"$suser\"} --ttl \"${sttl:-15}\" --approve; fi"
            ),
            requires_root=True,
            confirm=True,
            cwd=sdir,
            badge="TUNNEL",
            requires_capability="bashcraft_host",
        ),
        ConsoleAction(
            id="bashcraft-send-file",
            label="BashCraft Send File / Backup -> Node (One-Way)",
            category="Fritnet Hive",
            description="Transfer a local Host file, folder, or multi-GB backup archive to a paired node over an active BashCraft SSH tunnel with no wall-clock timeout and optional resumable rsync (--resume). Strictly Host -> Node ONLY; Node -> Host is forbidden.",
            command=(
                "python3 -m bashcraft.cli sessions && echo '' && "
                "read -r -p 'Local Host file/folder/backup path: ' lpath && "
                "if [ -z \"$lpath\" ]; then echo 'Cancelled.'; else "
                "read -r -p 'Remote destination path on node [remote home]: ' rdest && "
                "read -r -p 'Active session_id [auto if sole active]: ' sid && "
                "read -r -p 'Enable resumable multi-GB backup mode (--resume)? [Y/n]: ' ures && "
                "rflag='--resume'; case \"$ures\" in [nN]*) rflag='';; esac && "
                "python3 -m bashcraft.cli send $rflag \"$lpath\" "
                "${rdest:+--to \"$rdest\"} ${sid:+--session \"$sid\"}; fi"
            ),
            requires_root=False,
            confirm=True,
            cwd=sdir,
            badge="SEND",
            requires_capability="bashcraft_host",
        ),
        ConsoleAction(
            id="bashcraft-remote-sessions",
            label="BashCraft Remote Leases & Audit",
            category="Fritnet Hive",
            description="List BashCraft remote admin intervention session leases and verify the SHA-256 audit ledger.",
            command="python3 -m bashcraft.cli sessions --all && python3 -m bashcraft.cli audit-verify",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="AUDIT",
            requires_capability="bashcraft_host",
        ),
        ConsoleAction(
            id="hive-discover",
            label="Discover Host Hive",
            category="Fritnet Hive",
            description="Probe local LAN for an active Fritnet Host Hive.",
            command=f"python3 {shlex.quote(sdir + '/fritnet_hive.py')} discover",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="FIND",
            requires_capability="client_hive",
        ),
        ConsoleAction(
            id="hive-client-start",
            label="Start Client Sync",
            category="Fritnet Hive",
            description="Auto-discover the Fritnet Host and run continuous Tier-1 Edge Sentinel sync.",
            command=f"python3 {shlex.quote(sdir + '/fritnet_hive.py')} client",
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="SYNC",
            requires_capability="client_hive",
        ),
        ConsoleAction(
            id="hive-client-pair",
            label="Pair Workstation (CLI)",
            category="Fritnet Hive",
            description="Prompt for a single-use Host pairing key, save 0600 node token + pinned Host pubkey, and restart client daemon.",
            command=(
                "read -r -p 'Enter Host pairing key (e.g. FRIT-XXXX-XXXX-XXXX): ' pcode && "
                "if [ -z \"$pcode\" ]; then echo 'Cancelled.'; "
                "elif [ -f /etc/systemd/system/fritnet-client-ai.service ]; then "
                "pkexec /bin/sh -c '"
                "/usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py client --once --pair \"$1\" "
                "--token-path /var/lib/fritshield/node.token --host-pubkey /etc/fritshield/host_pubkey.ed25519 && "
                "chown -R fritshield:fritshield /var/lib/fritshield && "
                "(systemctl reset-failed fritnet-client-ai.service >/dev/null 2>&1 || true) && "
                "systemctl restart fritnet-client-ai.service' _ \"$pcode\"; "
                f"else python3 {shlex.quote(sdir + '/fritnet_hive.py')} client --once --pair \"$pcode\"; fi"
            ),
            requires_root=True,
            confirm=False,
            cwd=sdir,
            badge="PAIR",
            requires_capability="client_hive",
        ),
        ConsoleAction(
            id="client-ai-status",
            label="Workstation Agent Status",
            category="Diagnostics",
            description="Show live systemd status for fritnet-client-ai.service and fritshield-updater.service.",
            command="systemctl status fritnet-client-ai.service fritshield-updater.service --no-pager",
            requires_root=False,
            confirm=False,
            badge="CLIENT",
            requires_capability="client_ai",
        ),
        ConsoleAction(
            id="workstation-repair-services",
            label="Unmask & Repair Workstation Services",
            category="Operations",
            description="Unmask, reload, enable, and restart fritnet-client-ai.service and fritshield-updater.service via a single pkexec prompt.",
            command=(
                "pkexec /bin/sh -c '"
                "for u in fritnet-client-ai.service fritshield-updater.service; do "
                "if [ -L \"/etc/systemd/system/$u\" ] && [ \"$(readlink \"/etc/systemd/system/$u\" 2>/dev/null || true)\" = \"/dev/null\" ]; then "
                "rm -f \"/etc/systemd/system/$u\"; fi; "
                "/usr/bin/systemctl unmask \"$u\" >/dev/null 2>&1 || true; "
                "done; "
                "/usr/bin/systemctl daemon-reload && "
                "/usr/bin/systemctl reset-failed fritnet-client-ai.service fritshield-updater.service >/dev/null 2>&1 || true; "
                "/usr/bin/systemctl enable --now fritnet-client-ai.service fritshield-updater.service && "
                "/usr/bin/systemctl restart fritnet-client-ai.service fritshield-updater.service' && "
                "systemctl status fritnet-client-ai.service fritshield-updater.service --no-pager"
            ),
            requires_root=True,
            confirm=False,
            badge="REPAIR",
            requires_capability="client_ai",
        ),
        ConsoleAction(
            id="workstation-choose-ai-model",
            label="Choose Workstation AI Model (or No-AI)",
            category="AI & Agents",
            description="Switch this workstation between lightweight qwen2.5:0.5b (~400MB), qwen2.5:1.5b (~1GB), gemma4-fast, any custom 3rd-party Ollama model (provided AS IS), or 0MB deterministic No-AI mode.",
            command=(
                "echo 'Third-Party AI Notice: Ollama, Qwen, Gemma, and user-selected models are independent 3rd-party software provided strictly AS IS under upstream licenses.' && "
                "echo 'Examples: qwen2.5:0.5b (~400MB), qwen2.5:1.5b (~1GB), gemma4-fast, llama3.2:1b, or none (0MB No-AI)' && "
                "read -r -p 'Enter desired model tag (or \"none\" to disable local AI): ' mchoice && "
                "if [ -z \"$mchoice\" ]; then echo 'Cancelled.'; "
                "elif [ -x /usr/bin/fritshield-workstation-setup ]; then "
                "if [ \"$mchoice\" = \"none\" ]; then pkexec /usr/bin/fritshield-workstation-setup --no-ai; "
                "else pkexec /usr/bin/fritshield-workstation-setup --model \"$mchoice\"; fi; "
                "else "
                "if [ \"$mchoice\" = \"none\" ]; then pkexec /usr/bin/python3 /opt/sentinel-healer/client/hardware_profiler.py --no-ai --write-config --apply-systemd; "
                "else pkexec /usr/bin/python3 /opt/sentinel-healer/client/hardware_profiler.py --model \"$mchoice\" --write-config --apply-systemd && (command -v ollama >/dev/null 2>&1 && ollama pull \"$mchoice\" || true); fi; "
                "pkexec /usr/bin/systemctl restart fritnet-client-ai.service; fi"
            ),
            requires_root=True,
            confirm=False,
            badge="AI-CHOICE",
            requires_capability="client_ai",
        ),
        ConsoleAction(
            id="client-ai-journal",
            label="Tail Workstation Agent Logs",
            category="Diagnostics",
            description="Stream live fritnet-client-ai.service logs in an interactive terminal.",
            command="journalctl -u fritnet-client-ai.service -f -n 80",
            requires_root=False,
            confirm=False,
            badge="LOGS",
            requires_capability="client_ai",
        ),
        ConsoleAction(
            id="hive-push-update",
            label="Push Update to Workstations",
            category="Fritnet Hive",
            description="Push an allowlisted clean-tree git pull (--ff-only) command from the Host to all connected workstations.",
            command="pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py push-command --node '*' --cmd suite_update",
            requires_root=True,
            confirm=True,
            badge="HIVE-UPD",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-push-clam",
            label="Push ClamAV Scan to Workstations",
            category="Fritnet Hive",
            description="Push an allowlisted ClamAV scan command from the Host to all connected workstations.",
            command="pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py push-command --node '*' --cmd clam_scan",
            requires_root=True,
            confirm=True,
            badge="HIVE-AV",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-push-reapply-tier",
            label="Push Reapply Tier to Workstations",
            category="Fritnet Hive",
            description="Push an allowlisted hardware tier re-profiling command from the Host to all connected workstations.",
            command="pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py push-command --node '*' --cmd reapply_tier",
            requires_root=True,
            confirm=True,
            badge="HIVE-TIER",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-init-c2-keys",
            label="Init Host C2 Ed25519 Keys",
            category="Fritnet Hive",
            description="Generate the Host Ed25519 C2 keypair (0600 privkey, 0644 pinned pubkey) for signed workstation directives.",
            command="pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py init-c2-keys",
            requires_root=True,
            confirm=True,
            badge="C2-KEYS",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-c2-attest",
            label="C2: Attest Workstation Integrity",
            category="Fritnet Hive",
            description="Broadcast an Ed25519-signed ATTEST_INTEGRITY directive to collect SHA-256 hashes from all workstations.",
            command="pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py push-c2 --node BROADCAST --action ATTEST_INTEGRITY",
            requires_root=True,
            confirm=True,
            badge="C2-ATTEST",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-c2-posture-elevated",
            label="C2: Enforce ELEVATED Posture",
            category="Fritnet Hive",
            description="Broadcast an Ed25519-signed ENFORCE_POSTURE (ELEVATED) directive across all connected workstations.",
            command="pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py push-c2 --node BROADCAST --action ENFORCE_POSTURE --params '{\"posture\":\"ELEVATED\",\"reason\":\"operator_hud\"}'",
            requires_root=True,
            confirm=True,
            badge="C2-ELEV",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-c2-posture-containment",
            label="C2: Enforce CONTAINMENT Posture",
            category="Fritnet Hive",
            description="Broadcast an Ed25519-signed ENFORCE_POSTURE (CONTAINMENT) directive to isolate workstations and lock local AI/agents.",
            command="pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py push-c2 --node BROADCAST --action ENFORCE_POSTURE --params '{\"posture\":\"CONTAINMENT\",\"reason\":\"operator_hud\"}'",
            requires_root=True,
            confirm=True,
            badge="C2-LOCK",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-c2-posture-normal",
            label="C2: Restore NORMAL Posture",
            category="Fritnet Hive",
            description="Broadcast an Ed25519-signed ENFORCE_POSTURE (NORMAL) directive to clear containment across connected workstations.",
            command="pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py push-c2 --node BROADCAST --action ENFORCE_POSTURE --params '{\"posture\":\"NORMAL\",\"reason\":\"operator_hud\"}'",
            requires_root=True,
            confirm=True,
            badge="C2-NORM",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-c2-quarantine",
            label="C2: Quarantine Node (Interactive)",
            category="Fritnet Hive",
            description="Prompt for a target workstation node_id and send an Ed25519-signed QUARANTINE_NODE directive.",
            command=(
                "read -r -p 'Enter target node_id to quarantine (or leave blank to cancel): ' nid && "
                "[ -n \"$nid\" ] && pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py push-c2 --node \"$nid\" --action QUARANTINE_NODE --params '{\"reason\":\"operator_hud\"}' || echo 'Cancelled.'"
            ),
            requires_root=True,
            confirm=True,
            badge="C2-QUAR",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-c2-rotate-keys",
            label="C2: Rotate Node Keys",
            category="Fritnet Hive",
            description="Broadcast an Ed25519-signed ROTATE_NODE_KEYS directive to stage key rotation across connected workstations.",
            command="pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py push-c2 --node BROADCAST --action ROTATE_NODE_KEYS",
            requires_root=True,
            confirm=True,
            badge="C2-ROT",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-c2-purge-context",
            label="C2: Purge Local AI Context",
            category="Fritnet Hive",
            description="Broadcast an Ed25519-signed PURGE_LOCAL_CONTEXT directive to clear transient model/agent caches while preserving forensic logs.",
            command="pkexec /usr/bin/python3 /opt/sentinel-healer/fritnet_hive.py push-c2 --node BROADCAST --action PURGE_LOCAL_CONTEXT",
            requires_root=True,
            confirm=True,
            badge="C2-PURGE",
            requires_capability="host_hive",
        ),
        # Local & Remote Networking / VPN / Tunnels
        ConsoleAction(
            id="net-tailscale-status",
            label="Tailscale Mesh Status",
            category="Networking",
            description="Inspect live Tailscale overlay mesh peers, IPs, and connection health.",
            command="tailscale status",
            requires_root=False,
            confirm=False,
            badge="VPN",
            requires_capability="tailscale",
        ),
        ConsoleAction(
            id="net-wg-status",
            label="WireGuard Tunnel Status",
            category="Networking",
            description="Inspect active WireGuard interfaces, handshakes, and peer transfer stats via pkexec.",
            command="pkexec /usr/bin/wg show",
            requires_root=True,
            confirm=False,
            badge="WG",
            requires_capability="wireguard",
        ),
        ConsoleAction(
            id="net-ufw-status",
            label="UFW Firewall Rules",
            category="Networking",
            description="Inspect active UFW firewall rules scoped to LAN & VPN subnets via pkexec.",
            command="pkexec /usr/sbin/ufw status verbose",
            requires_root=True,
            confirm=False,
            badge="UFW",
            requires_capability="ufw",
        ),
        ConsoleAction(
            id="net-smb-status",
            label="Samba SMBv3 Sessions",
            category="Networking",
            description="Inspect active encrypted SMBv3 file-sharing sessions from Windows 10 / Linux peers via pkexec.",
            command="pkexec /usr/bin/smbstatus -b",
            requires_root=True,
            confirm=False,
            badge="SMB3",
            requires_capability="samba",
        ),
        ConsoleAction(
            id="net-ssh-status",
            label="SSH Bastion Status",
            category="Networking",
            description="Inspect ssh.service status and active LAN SSH listeners on port 22.",
            command="systemctl status ssh.service --no-pager && echo '' && ss -tlnp 'sport = :22'",
            requires_root=False,
            confirm=False,
            badge="SSH",
            requires_capability="ssh_server",
        ),
        ConsoleAction(
            id="unity-hud-open",
            label="Launch FritShield Unity HUD",
            category="Unity HUD",
            description="Open the co-installed FritShield Unity Program-Aware CLI & Composable GenUI HUD (http://127.0.0.1:8797/).",
            command="if [ -x \"$HOME/.local/bin/fritshield-unity-ui\" ]; then \"$HOME/.local/bin/fritshield-unity-ui\"; else xdg-open http://127.0.0.1:8797/; fi",
            requires_root=False,
            confirm=False,
            keep_open=False,
            badge="UNITY",
            requires_capability="unity_hud",
        ),
        ConsoleAction(
            id="unity-hud-status",
            label="FritShield Unity HUD Status",
            category="Unity HUD",
            description="Check fritshield-unity-hud.service status, opt-out flag, and local loopback health endpoint.",
            command="systemctl --user status fritshield-unity-hud.service --no-pager || true; echo ''; [ -f /etc/fritshield-unity/disabled ] && echo 'Opt-out flag: /etc/fritshield-unity/disabled (ACTIVE)' || true; curl -fsS http://127.0.0.1:8797/api/v1/health || echo 'Unity HUD not running'",
            requires_root=False,
            confirm=False,
            badge="UNITY",
            requires_capability="unity_hud",
        ),
        ConsoleAction(
            id="unity-hud-uninstall-preview",
            label="Preview Unity HUD Uninstall (Dry-Run)",
            category="Unity HUD",
            description="Preview every service, launcher, icon, carrier hook, and directory that uninstall-unity-hud.sh would remove without making changes.",
            command=(
                "UNINST=/opt/sentinel-healer/scripts/uninstall-unity-hud.sh; "
                f"[ -x \"$UNINST\" ] || UNINST={shlex.quote(sdir + '/scripts/uninstall-unity-hud.sh')}; "
                "bash \"$UNINST\" --dry-run"
            ),
            requires_root=False,
            confirm=False,
            cwd=sdir,
            badge="DRYRUN",
            requires_capability="unity_hud",
        ),
        ConsoleAction(
            id="unity-hud-uninstall",
            label="Uninstall FritShield Unity HUD",
            category="Unity HUD",
            description="Cleanly stop and remove FritShield Unity HUD runtime artifacts and set /etc/fritshield-unity/disabled so fritshield-updater does not reinstall it (leaves source checkouts untouched).",
            command=(
                "UNINST=/opt/sentinel-healer/scripts/uninstall-unity-hud.sh; "
                f"[ -x \"$UNINST\" ] || UNINST={shlex.quote(sdir + '/scripts/uninstall-unity-hud.sh')}; "
                "bash \"$UNINST\" --use-pkexec"
            ),
            requires_root=True,
            confirm=True,
            cwd=sdir,
            badge="REMOVE",
            requires_capability="unity_lifecycle",
        ),
        ConsoleAction(
            id="unity-hud-install",
            label="Install / Re-Enable FritShield Unity HUD",
            category="Unity HUD",
            description="Install or re-enable FritShield Unity HUD (127.0.0.1:8797) and clear any /etc/fritshield-unity/disabled opt-out flag.",
            command=(
                "INST=/opt/sentinel-healer/scripts/install-unity-hud.sh; "
                f"[ -x \"$INST\" ] || INST={shlex.quote(sdir + '/scripts/install-unity-hud.sh')}; "
                "bash \"$INST\""
            ),
            requires_root=False,
            confirm=True,
            cwd=sdir,
            badge="INSTALL",
            requires_capability="unity_lifecycle",
        ),
        ConsoleAction(
            id="unity-bashcraft-transfer",
            label="Open Unity Drag & Drop Node Transfer",
            category="Unity HUD",
            description="Open FritShield Unity HUD (http://127.0.0.1:8797/) for one-way Host -> Node drag-and-drop file transfer over BashCraft SSH.",
            command="if [ -x \"$HOME/.local/bin/fritshield-unity-ui\" ]; then \"$HOME/.local/bin/fritshield-unity-ui\"; else xdg-open http://127.0.0.1:8797/; fi",
            requires_root=False,
            confirm=False,
            keep_open=False,
            badge="TRANSFER",
            requires_capability="bashcraft_host",
        ),
        ConsoleAction(
            id="suite-rollback-status",
            label="Check Rollback Snapshot & Health Gate",
            category="Updates",
            description="Inspect cached Last-Known-Good .deb/git rollback snapshot readiness and run the post-update health gate check.",
            command=f"UPD={shlex.quote(sdir + '/updater/suite_updater.py')}; [ -f /opt/sentinel-healer/updater/suite_updater.py ] && UPD=/opt/sentinel-healer/updater/suite_updater.py; /usr/bin/python3 \"$UPD\" --rollback-status && /usr/bin/python3 \"$UPD\" --health-gate",
            requires_root=False,
            confirm=False,
            badge="LKG",
            requires_capability="suite_updater",
        ),
        ConsoleAction(
            id="suite-rollback-lkg",
            label="Rollback Local Suite to Last-Known-Good",
            category="Updates",
            description="Restore the cached Last-Known-Good .deb/git snapshot and verify the post-rollback service health gate.",
            command=f"UPD={shlex.quote(sdir + '/updater/suite_updater.py')}; [ -f /opt/sentinel-healer/updater/suite_updater.py ] && UPD=/opt/sentinel-healer/updater/suite_updater.py; pkexec /usr/bin/python3 \"$UPD\" --rollback",
            requires_root=True,
            confirm=True,
            badge="ROLLBACK",
            requires_capability="suite_updater",
        ),
        ConsoleAction(
            id="hive-sniper-probe-nodes",
            label="Sniper Probe All Paired Nodes",
            category="Fleet C2",
            description="Dispatch a read-only Sniper telemetry, service continuity, and rollback readiness probe to all connected workstations.",
            command=f"HV={shlex.quote(sdir + '/fritnet_hive.py')}; [ -f /opt/sentinel-healer/fritnet_hive.py ] && HV=/opt/sentinel-healer/fritnet_hive.py; pkexec /usr/bin/python3 \"$HV\" push-command --node '*' --cmd sniper_probe",
            requires_root=True,
            confirm=False,
            badge="SNIPER",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="hive-rollback-all-nodes",
            label="Remote Rollback All Paired Nodes (LKG)",
            category="Fleet C2",
            description="Dispatch an Ed25519-signed remote rollback directive to restore cached Last-Known-Good snapshots on paired workstations.",
            command=f"HV={shlex.quote(sdir + '/fritnet_hive.py')}; [ -f /opt/sentinel-healer/fritnet_hive.py ] && HV=/opt/sentinel-healer/fritnet_hive.py; pkexec /usr/bin/python3 \"$HV\" push-command --node '*' --cmd suite_rollback",
            requires_root=True,
            confirm=True,
            badge="ROLLBACK",
            requires_capability="host_hive",
        ),
        ConsoleAction(
            id="unity-sniper-cockpit",
            label="Open Unity Sniper AI & Node Rollback HUD",
            category="Unity HUD",
            description="Open FritShield Unity HUD (http://127.0.0.1:8797/) to access Remote Sniper AI Ops, Diff Preview, Execution Timeline, and Fleet Rollback Matrix.",
            command="if [ -x \"$HOME/.local/bin/fritshield-unity-ui\" ]; then \"$HOME/.local/bin/fritshield-unity-ui\"; else xdg-open http://127.0.0.1:8797/; fi",
            requires_root=False,
            confirm=False,
            keep_open=False,
            badge="SNIPER",
            requires_capability="unity_host_hive",
        ),
    ]


def _validate_optional_str(item: dict[str, Any], key: str, default: str, max_len: int) -> str | None:
    if key not in item or item[key] is None:
        return default
    val = item[key]
    if not isinstance(val, str):
        return None
    cleaned = val.strip()
    if _CONTROL_CHAR_RE.search(cleaned):
        return None
    if not cleaned:
        return default
    return cleaned[:max_len]


def _validate_optional_bool(item: dict[str, Any], key: str, default: bool) -> bool | None:
    if key not in item or item[key] is None:
        return default
    val = item[key]
    if not isinstance(val, bool):
        return None
    return val


def validate_custom_action_entry(item: Any) -> ConsoleAction | None:
    """Strictly validate a single custom action entry from actions.json."""
    if not isinstance(item, dict):
        return None

    raw_id = item.get("id")
    if not isinstance(raw_id, str):
        return None
    aid = raw_id.strip()
    if not CUSTOM_ACTION_ID_RE.fullmatch(aid):
        return None

    raw_cmd = item.get("command")
    if not isinstance(raw_cmd, str):
        return None
    cmd = raw_cmd.strip()
    if not cmd or len(cmd) > CUSTOM_ACTION_MAX_COMMAND_LEN or _CONTROL_CHAR_RE.search(cmd) or "\r" in cmd or "\n" in cmd:
        return None

    requires_root = _validate_optional_bool(item, "requires_root", False)
    confirm = _validate_optional_bool(item, "confirm", True)
    keep_open = _validate_optional_bool(item, "keep_open", True)
    if requires_root is None or confirm is None or keep_open is None:
        return None

    label = _validate_optional_str(item, "label", aid, 80)
    category = _validate_optional_str(item, "category", "Custom", 40)
    description = _validate_optional_str(item, "description", "Custom operator command", 280)
    badge = _validate_optional_str(item, "badge", "CUSTOM", 16)
    if label is None or category is None or description is None or badge is None:
        return None

    cwd_val: str | None = None
    if "cwd" in item and item["cwd"] is not None:
        raw_cwd = item["cwd"]
        if not isinstance(raw_cwd, str):
            return None
        cwd_stripped = raw_cwd.strip()
        if cwd_stripped:
            if _CONTROL_CHAR_RE.search(cwd_stripped):
                return None
            if ".." in Path(cwd_stripped).parts:
                return None
            expanded = os.path.expanduser(cwd_stripped)
            cwd_path = Path(expanded)
            if not cwd_path.is_absolute() or not cwd_path.is_dir():
                return None
            cwd_val = str(cwd_path.resolve())

    return ConsoleAction(
        id=aid,
        label=label,
        category=category,
        description=description,
        command=cmd,
        requires_root=requires_root,
        confirm=confirm,
        keep_open=keep_open,
        cwd=cwd_val,
        badge=badge,
    )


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

    def list_actions(self, include_unavailable: bool = False) -> list[ConsoleAction]:
        actions: dict[str, ConsoleAction] = {
            a.id: a
            for a in default_actions(self.sentinel_stack_dir, self.console_repo_dir, self.local_cache_path)
        }
        if self.custom_actions_path.is_file() and not self.custom_actions_path.is_symlink():
            try:
                if self.custom_actions_path.stat().st_size <= CUSTOM_ACTION_MAX_FILE_BYTES:
                    raw = json.loads(self.custom_actions_path.read_text(encoding="utf-8"))
                    if isinstance(raw, list):
                        for item in raw[:100]:
                            validated = validate_custom_action_entry(item)
                            if validated is not None:
                                actions[validated.id] = validated
            except Exception:
                pass
        result = list(actions.values())
        if include_unavailable:
            return result
        caps = detect_installed_capabilities(self.sentinel_stack_dir)
        return [
            a
            for a in result
            if a.requires_capability is None or a.requires_capability in caps
        ]

    def get_action(self, action_id: str) -> ConsoleAction | None:
        for a in self.list_actions(include_unavailable=True):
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
