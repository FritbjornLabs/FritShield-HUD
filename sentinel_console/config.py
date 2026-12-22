"""Configuration, loopback safety enforcement, and runtime paths for Sentinel Console."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

DEFAULT_SERVICES = [
    "sentinel-healer.service",
    "fritnet-host-hive.service",
    "fritnet-client-ai.service",
    "fritshield-updater.service",
    "auditd.service",
    "clamav-daemon.service",
    "clamav-freshclam.service",
    "ufw.service",
    "ollama.service",
    "ssh.service",
]

DEFAULT_USER_TIMERS = [
    "website-sentinel.timer",
]


def default_state_dir() -> Path:
    base = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
    return base / "sentinel-console"


def default_config_dir() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "sentinel-console"


def validate_loopback_host(host: str) -> str:
    cleaned = (host or "").strip().lower()
    if cleaned not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback bind host '{host}'. "
            f"Sentinel Console is strictly local-only and only allows: {sorted(ALLOWED_LOOPBACK_HOSTS)}"
        )
    return cleaned


def validate_loopback_url(url: str) -> str:
    """Validate that an HTTP(S) URL targets strictly loopback (127.0.0.1, localhost, or ::1)."""
    raw = (url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Refusing non-HTTP(S) loopback URL scheme: '{url}'")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Refusing URL with embedded credentials: '{url}'")
    hostname = (parsed.hostname or "").strip().lower()
    if hostname not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback URL '{url}'. "
            f"Sentinel Console only allows loopback targets: {sorted(ALLOWED_LOOPBACK_HOSTS)}"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in URL '{url}'") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid port {port} in URL '{url}'")
    return raw.rstrip("/")


def default_token_socket_path() -> Path:
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    return Path(runtime_dir) / "sentinel-console.sock"


def is_unity_hud_installed(home: Path | None = None, sentinel_stack_dir: Path | None = None) -> bool:
    """Detect whether FritShield Unity HUD (:8797) runtime is actively installed (and not opted out)."""
    if Path("/etc/fritshield-unity/disabled").is_file():
        return False
    h = home or Path.home()
    _ = sentinel_stack_dir
    return (
        (h / ".local" / "bin" / "fritshield-unity-ui").exists()
        or (h / ".local" / "bin" / "fritshield-unity-hud").exists()
        or (h / ".config" / "systemd" / "user" / "fritshield-unity-hud.service").exists()
        or Path("/opt/sentinel-healer/fritshield_unity/hud_server.py").is_file()
        or Path("/usr/bin/fritshield-unity-hud").exists()
    )


@dataclass
class ConsoleConfig:
    host: str = "127.0.0.1"
    port: int = 8787
    sample_interval_sec: float = 1.0
    history_retention_hours: int = 24
    state_dir: Path = field(default_factory=default_state_dir)
    config_dir: Path = field(default_factory=default_config_dir)
    bridge_snapshot_path: Path = field(
        default_factory=lambda: Path("/run/sentinel-console-bridge/snapshot.json")
    )
    hive_snapshot_path: Path = field(
        default_factory=lambda: Path("/run/sentinel-healer/hive_snapshot.json")
    )
    updater_status_path: Path = field(
        default_factory=lambda: Path("/run/sentinel-healer/updater_status.json")
    )
    token_socket_path: Path | None = field(default_factory=default_token_socket_path)
    token_rotation_interval_sec: float = 1800.0
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_default_model: str = "gemma4-fast:latest"
    ollama_timeout_sec: float = 120.0
    sentinel_stack_dir: Path = field(
        default_factory=lambda: Path.home() / "sentinel-stack"
    )
    console_repo_dir: Path = field(
        default_factory=lambda: Path(__file__).resolve().parent.parent
    )
    unity_hud_url: str = "http://127.0.0.1:8797"
    redirect_to_unity: bool = False
    services: list[str] = field(default_factory=lambda: list(DEFAULT_SERVICES))
    user_timers: list[str] = field(default_factory=lambda: list(DEFAULT_USER_TIMERS))

    def __post_init__(self) -> None:
        self.host = validate_loopback_host(self.host)
        if not (1024 <= int(self.port) <= 65535):
            raise ValueError(f"Port must be an unprivileged local port (1024-65535), got {self.port}")
        self.port = int(self.port)
        self.ollama_url = validate_loopback_url(self.ollama_url)
        self.unity_hud_url = validate_loopback_url(self.unity_hud_url)
        self.redirect_to_unity = bool(self.redirect_to_unity)
        self.sample_interval_sec = max(0.5, min(10.0, float(self.sample_interval_sec)))
        self.history_retention_hours = max(1, min(168, int(self.history_retention_hours)))
        self.ollama_timeout_sec = max(10.0, min(240.0, float(self.ollama_timeout_sec)))
        self.state_dir = Path(self.state_dir)
        self.config_dir = Path(self.config_dir)
        self.bridge_snapshot_path = Path(self.bridge_snapshot_path)
        self.hive_snapshot_path = Path(self.hive_snapshot_path)
        self.updater_status_path = Path(self.updater_status_path)
        self.token_socket_path = Path(self.token_socket_path) if self.token_socket_path else None
        self.token_rotation_interval_sec = max(60.0, min(86400.0, float(self.token_rotation_interval_sec)))
        self.sentinel_stack_dir = Path(self.sentinel_stack_dir)
        self.console_repo_dir = Path(self.console_repo_dir)

    @property
    def db_path(self) -> Path:
        return self.state_dir / "telemetry.db"

    @property
    def token_path(self) -> Path:
        return self.state_dir / "api.token"

    @property
    def local_snapshot_cache_path(self) -> Path:
        return self.state_dir / "bridge_snapshot.json"

    @property
    def user_hive_snapshot_path(self) -> Path:
        return self.state_dir.parent / "fritnet-hive" / "hive_snapshot.json"

    @property
    def user_updater_status_path(self) -> Path:
        return self.state_dir.parent / "fritnet-updater" / "status.json"

    @property
    def pause_state_path(self) -> Path:
        return self.state_dir / "pause_state.json"

    @property
    def workspaces_path(self) -> Path:
        return self.state_dir / "workspaces.json"

    @property
    def custom_actions_path(self) -> Path:
        return self.config_dir / "actions.json"

    @classmethod
    def load(
        cls,
        host: str | None = None,
        port: int | None = None,
        config_file: Path | None = None,
    ) -> "ConsoleConfig":
        data: dict[str, Any] = {}
        cfg_path = config_file or (default_config_dir() / "config.json")
        if cfg_path.is_file() and not cfg_path.is_symlink():
            try:
                if cfg_path.stat().st_size <= 262144:
                    raw = json.loads(cfg_path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        data = raw
            except Exception:
                data = {}

        resolved_host = host or os.environ.get("SENTINEL_CONSOLE_HOST") or data.get("host", "127.0.0.1")
        resolved_port = (
            port
            if port is not None
            else int(os.environ.get("SENTINEL_CONSOLE_PORT", data.get("port", 8787)))
        )

        kwargs: dict[str, Any] = {
            "host": resolved_host,
            "port": resolved_port,
        }
        if "sample_interval_sec" in data:
            kwargs["sample_interval_sec"] = data["sample_interval_sec"]
        if "history_retention_hours" in data:
            kwargs["history_retention_hours"] = data["history_retention_hours"]
        if "bridge_snapshot_path" in data:
            kwargs["bridge_snapshot_path"] = Path(data["bridge_snapshot_path"])
        if "hive_snapshot_path" in data:
            kwargs["hive_snapshot_path"] = Path(data["hive_snapshot_path"])
        if "ollama_url" in data:
            kwargs["ollama_url"] = str(data["ollama_url"])
        if "ollama_default_model" in data:
            kwargs["ollama_default_model"] = str(data["ollama_default_model"])
        if os.environ.get("SENTINEL_CONSOLE_OLLAMA_MODEL"):
            kwargs["ollama_default_model"] = os.environ["SENTINEL_CONSOLE_OLLAMA_MODEL"]
        if "ollama_timeout_sec" in data:
            kwargs["ollama_timeout_sec"] = float(data["ollama_timeout_sec"])
        if "sentinel_stack_dir" in data:
            kwargs["sentinel_stack_dir"] = Path(data["sentinel_stack_dir"])
        if "services" in data and isinstance(data["services"], list):
            kwargs["services"] = [str(s) for s in data["services"]]
        if "user_timers" in data and isinstance(data["user_timers"], list):
            kwargs["user_timers"] = [str(s) for s in data["user_timers"]]
        if os.environ.get("SENTINEL_CONSOLE_STATE_DIR"):
            kwargs["state_dir"] = Path(os.environ["SENTINEL_CONSOLE_STATE_DIR"])
        if os.environ.get("SENTINEL_CONSOLE_CONFIG_DIR"):
            kwargs["config_dir"] = Path(os.environ["SENTINEL_CONSOLE_CONFIG_DIR"])
        if "SENTINEL_CONSOLE_TOKEN_SOCK" in os.environ:
            raw_sock = os.environ["SENTINEL_CONSOLE_TOKEN_SOCK"].strip()
            kwargs["token_socket_path"] = Path(raw_sock) if raw_sock else None
        if "token_rotation_interval_sec" in data:
            kwargs["token_rotation_interval_sec"] = float(data["token_rotation_interval_sec"])
        if "unity_hud_url" in data:
            kwargs["unity_hud_url"] = str(data["unity_hud_url"])
        if os.environ.get("SENTINEL_CONSOLE_UNITY_URL"):
            kwargs["unity_hud_url"] = os.environ["SENTINEL_CONSOLE_UNITY_URL"]

        raw_redir_env = os.environ.get("SENTINEL_CONSOLE_REDIRECT_UNITY", "").strip().lower()
        if raw_redir_env in ("1", "true", "yes", "on"):
            kwargs["redirect_to_unity"] = True
        elif raw_redir_env in ("0", "false", "no", "off"):
            kwargs["redirect_to_unity"] = False
        elif "redirect_to_unity" in data:
            kwargs["redirect_to_unity"] = bool(data["redirect_to_unity"])
        else:
            sdir = Path(kwargs.get("sentinel_stack_dir", Path.home() / "sentinel-stack"))
            kwargs["redirect_to_unity"] = is_unity_hud_installed(sentinel_stack_dir=sdir)

        return cls(**kwargs)
