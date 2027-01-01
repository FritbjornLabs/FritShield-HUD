"""Pure-Python Linux host, GPU, systemd, and Ollama telemetry collectors (zero external deps)."""

from __future__ import annotations

import glob
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import time
import urllib.request
from .safe_http import safe_urlopen
from pathlib import Path
from typing import Any

from .config import validate_loopback_url


def _run_quick(cmd: list[str], timeout: float = 2.5) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip()
    except Exception:
        return -1, ""


def _read_proc_stat() -> dict[str, tuple[int, int]]:
    """Return {cpu_name: (total_jiffies, idle_jiffies)} from /proc/stat."""
    result: dict[str, tuple[int, int]] = {}
    try:
        with open("/proc/stat", "r", encoding="utf-8") as fh:
            for line in fh:
                if not line.startswith("cpu"):
                    break
                parts = line.split()
                name = parts[0]
                nums = [int(x) for x in parts[1:]]
                idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
                total = sum(nums)
                result[name] = (total, idle)
    except Exception:
        pass
    return result


def _read_meminfo() -> dict[str, float]:
    info: dict[str, int] = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                parts = v.strip().split()
                if parts and parts[0].isdigit():
                    info[k.strip()] = int(parts[0])  # KiB
    except Exception:
        pass

    total_kb = info.get("MemTotal", 0)
    avail_kb = info.get("MemAvailable", info.get("MemFree", 0))
    used_kb = max(0, total_kb - avail_kb)
    swap_total_kb = info.get("SwapTotal", 0)
    swap_free_kb = info.get("SwapFree", 0)
    swap_used_kb = max(0, swap_total_kb - swap_free_kb)

    return {
        "total_mb": round(total_kb / 1024.0, 1),
        "used_mb": round(used_kb / 1024.0, 1),
        "available_mb": round(avail_kb / 1024.0, 1),
        "percent": round((used_kb / total_kb * 100.0), 1) if total_kb else 0.0,
        "swap_total_mb": round(swap_total_kb / 1024.0, 1),
        "swap_used_mb": round(swap_used_kb / 1024.0, 1),
        "swap_percent": round((swap_used_kb / swap_total_kb * 100.0), 1) if swap_total_kb else 0.0,
    }


def _read_disk_io_sectors() -> tuple[int, int]:
    """Sum read/write 512-byte sectors across physical block devices from /proc/diskstats."""
    read_sec = 0
    write_sec = 0
    try:
        with open("/proc/diskstats", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 14:
                    continue
                dev = parts[2]
                # Count whole disks only (sda, nvme0n1, vda, xvda, mmcblk0) to avoid double-counting partitions
                if dev.startswith(("loop", "ram", "dm-", "sr")):
                    continue
                if dev.startswith(("sd", "vd", "xvd")) and any(ch.isdigit() for ch in dev):
                    continue
                if dev.startswith("nvme") and "p" in dev.split("n", 1)[-1]:
                    continue
                read_sec += int(parts[5])
                write_sec += int(parts[9])
    except Exception:
        pass
    return read_sec, write_sec


def _read_net_bytes() -> tuple[int, int, list[dict[str, Any]]]:
    rx_total = 0
    tx_total = 0
    interfaces: list[dict[str, Any]] = []
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as fh:
            lines = fh.readlines()[2:]
        for line in lines:
            if ":" not in line:
                continue
            iface, rest = line.split(":", 1)
            iface = iface.strip()
            parts = rest.split()
            if len(parts) < 16:
                continue
            rx = int(parts[0])
            tx = int(parts[8])
            if iface == "lo":
                continue
            rx_total += rx
            tx_total += tx
            interfaces.append({"name": iface, "rx_bytes": rx, "tx_bytes": tx})
    except Exception:
        pass
    return rx_total, tx_total, interfaces


def _read_cpu_temp_c() -> float | None:
    best: float | None = None
    for path in sorted(glob.glob("/sys/class/thermal/thermal_zone*/temp")):
        try:
            raw = Path(path).read_text(encoding="utf-8").strip()
            val = int(raw) / 1000.0
            if 5.0 < val < 125.0:
                zone_type_path = Path(path).parent / "type"
                ztype = zone_type_path.read_text(encoding="utf-8").strip().lower() if zone_type_path.is_file() else ""
                if any(k in ztype for k in ("x86_pkg", "cpu", "core", "tctl", "k10temp")):
                    return round(val, 1)
                if best is None:
                    best = round(val, 1)
        except Exception:
            continue
    return best


def _read_gpu_stats() -> dict[str, Any] | None:
    if not shutil.which("nvidia-smi"):
        return None
    rc, out = _run_quick(
        [
            "nvidia-smi",
            "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
            "--format=csv,noheader,nounits",
        ],
        timeout=2.0,
    )
    if rc != 0 or not out:
        return None
    first_line = out.splitlines()[0]
    parts = [p.strip() for p in first_line.split(",")]
    if len(parts) < 5:
        return None
    try:
        name = parts[0]
        util = float(parts[1])
        mem_used = float(parts[2])
        mem_total = float(parts[3])
        temp = float(parts[4])
        mem_pct = round((mem_used / mem_total) * 100.0, 1) if mem_total > 0 else 0.0
        return {
            "name": name,
            "utilization_pct": round(util, 1),
            "memory_used_mb": round(mem_used, 1),
            "memory_total_mb": round(mem_total, 1),
            "memory_pct": mem_pct,
            "temp_c": round(temp, 1),
        }
    except ValueError:
        return None


def _read_uptime_sec() -> float:
    try:
        raw = Path("/proc/uptime").read_text(encoding="utf-8").split()[0]
        return float(raw)
    except Exception:
        return 0.0


def _read_top_processes(limit: int = 8) -> list[dict[str, Any]]:
    rc, out = _run_quick(
        ["ps", "-eo", "pid,user,%cpu,%mem,stat,comm", "--sort=-%cpu", "--no-headers"],
        timeout=2.0,
    )
    if rc != 0 or not out:
        return []
    procs: list[dict[str, Any]] = []
    for line in out.splitlines()[:limit]:
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        try:
            procs.append(
                {
                    "pid": int(parts[0]),
                    "user": parts[1],
                    "cpu_pct": float(parts[2]),
                    "mem_pct": float(parts[3]),
                    "state": parts[4],
                    "command": parts[5].strip(),
                }
            )
        except ValueError:
            continue
    return procs


def _read_systemd_services(services: list[str], user_timers: list[str]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if services:
        rc, out = _run_quick(
            [
                "systemctl",
                "show",
                *services,
                "--property=Id,LoadState,ActiveState,SubState,MainPID,ActiveEnterTimestamp",
                "--no-pager",
            ],
            timeout=3.0,
        )
        if rc == 0 and out:
            blocks = [b.strip() for b in out.split("\n\n") if b.strip()]
            for blk in blocks:
                kv: dict[str, str] = {}
                for ln in blk.splitlines():
                    if "=" in ln:
                        k, v = ln.split("=", 1)
                        kv[k] = v
                if kv.get("Id"):
                    results.append(
                        {
                            "name": kv["Id"],
                            "scope": "system",
                            "load_state": kv.get("LoadState", "unknown"),
                            "active_state": kv.get("ActiveState", "unknown"),
                            "sub_state": kv.get("SubState", "unknown"),
                            "pid": int(kv["MainPID"]) if kv.get("MainPID", "0").isdigit() else 0,
                            "since": kv.get("ActiveEnterTimestamp", ""),
                        }
                    )

    for unit in user_timers:
        rc, out = _run_quick(
            [
                "systemctl",
                "--user",
                "show",
                unit,
                "--property=Id,LoadState,ActiveState,SubState,NextElapseUSecRealtime,LastTriggerUSec",
                "--no-pager",
            ],
            timeout=2.5,
        )
        if rc == 0 and out:
            kv = {}
            for ln in out.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    kv[k] = v
            results.append(
                {
                    "name": kv.get("Id", unit),
                    "scope": "user",
                    "load_state": kv.get("LoadState", "unknown"),
                    "active_state": kv.get("ActiveState", "unknown"),
                    "sub_state": kv.get("SubState", "unknown"),
                    "pid": 0,
                    "since": kv.get("LastTriggerUSec", ""),
                    "next_run": kv.get("NextElapseUSecRealtime", ""),
                }
            )
    return results


def _read_ollama_status(ollama_url: str) -> dict[str, Any]:
    res: dict[str, Any] = {
        "reachable": False,
        "installed_models": [],
        "running_models": [],
    }
    try:
        base = validate_loopback_url(ollama_url)
    except ValueError:
        return res
    try:
        with safe_urlopen(f"{base}/api/tags", timeout=1.5) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read().decode("utf-8"))
                res["reachable"] = True
                res["installed_models"] = [
                    {
                        "name": m.get("name", ""),
                        "size_gb": round(float(m.get("size", 0)) / (1024**3), 2),
                        "family": (m.get("details") or {}).get("family", ""),
                        "params": (m.get("details") or {}).get("parameter_size", ""),
                    }
                    for m in payload.get("models", [])
                ]
    except Exception:
        return res

    try:
        with safe_urlopen(f"{base}/api/ps", timeout=1.5) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read().decode("utf-8"))
                res["running_models"] = [
                    {
                        "name": m.get("name", ""),
                        "size_vram_mb": round(float(m.get("size_vram", 0)) / (1024**2), 1),
                        "size_mb": round(float(m.get("size", 0)) / (1024**2), 1),
                    }
                    for m in payload.get("models", [])
                ]
    except Exception:
        pass
    return res


_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_TELEGRAM_TOKEN_RE = re.compile(r"\b\d{7,12}:[A-Za-z0-9_-]{30,}\b")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")
_AUTH_BEARER_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*bearer\s+|bearer\s+)[A-Za-z0-9._~+/=-]{8,}"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(HOST_PASSWORD|SSH_PASSWORD|GEMINI_API_KEY|TELEGRAM_BOT_TOKEN|"
    r"ALERT_WEBHOOK_SECRET|NTFY_TOKEN|webhook_hmac_secret|ntfy_token|"
    r"bot_token|api_key|password|passwd|secret|token)\b"
    r"(\s*[:=]\s*)"
    r"(\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;}\]]+)"
)


def _redact_secrets(text: str) -> str:
    if not text:
        return text
    masked = _PEM_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    masked = _TELEGRAM_TOKEN_RE.sub("[REDACTED_TELEGRAM_TOKEN]", masked)
    masked = _GOOGLE_API_KEY_RE.sub("[REDACTED_API_KEY]", masked)
    masked = _AUTH_BEARER_RE.sub(r"\1[REDACTED]", masked)
    masked = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", masked)
    return masked


def _extract_fleet_fields(obj: dict[str, Any]) -> dict[str, Any]:
    fleet: dict[str, Any] = {}
    src_node = obj.get("source_node")
    if isinstance(src_node, str) and src_node.strip():
        fleet["source_node"] = _redact_secrets(src_node.strip())[:64]
    active_model = obj.get("active_model")
    if isinstance(active_model, str):
        stripped_model = active_model.strip()
        if stripped_model:
            fleet["active_model"] = _redact_secrets(stripped_model)[:80]
        elif active_model == "":
            fleet["active_model"] = ""
    raw_skills = obj.get("skill_refs")
    if isinstance(raw_skills, list):
        fleet["skill_refs"] = [
            _redact_secrets(s)[:64]
            for s in raw_skills
            if isinstance(s, str) and s.strip()
        ][:16]
    hw_tier = obj.get("hardware_tier")
    if isinstance(hw_tier, int) and not isinstance(hw_tier, bool):
        fleet["hardware_tier"] = hw_tier
    return fleet


def _count_jsonl_entries(path: Path, max_lines: int = 50000) -> tuple[int, list[dict[str, Any]]]:
    if not path.is_file() or path.is_symlink():
        return 0, []
    count = 0
    recent: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, raw_line in enumerate(fh):
                if idx >= max_lines:
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        count += 1
                        item: dict[str, Any] = {
                            "topic": _redact_secrets(str(obj.get("topic") or "unknown"))[:120],
                            "anomaly_code": _redact_secrets(str(obj.get("anomaly_code") or ""))[:80],
                            "source": _redact_secrets(str(obj.get("source") or "unknown"))[:60],
                            "timestamp_utc": str(obj.get("timestamp_utc") or "")[:40],
                        }
                        fleet_fields = _extract_fleet_fields(obj)
                        if fleet_fields:
                            item.update(fleet_fields)
                        recent.append(item)
                except Exception:
                    continue
    except OSError:
        return 0, []
    return count, recent[-6:]


def read_knowledge_loop_metrics(
    sentinel_stack_dir: Path | None = None,
    user_state_dir: Path | None = None,
) -> dict[str, Any]:
    """Reads non-root Knowledgebank metadata, user/drill gap ledgers, drill report, and handoff artifacts."""
    candidates: list[Path] = []
    if sentinel_stack_dir is not None:
        candidates.append(Path(sentinel_stack_dir) / "knowledgebank")
    candidates.append(Path("/opt/sentinel-healer/knowledgebank"))

    kb_dir: Path | None = None
    for cand in candidates:
        if (cand / "manifest.json").is_file():
            kb_dir = cand
            break

    kb_version: str | None = None
    skill_count = 0
    drill_count = 0
    if kb_dir is not None:
        try:
            manifest = json.loads((kb_dir / "manifest.json").read_text(encoding="utf-8"))
            kb_version = str(manifest.get("schema_version") or "unknown")
            skill_count = len(manifest.get("skills") or [])
            drills_file = kb_dir / "drills" / "linux_triage_drills.json"
            if drills_file.is_file():
                d_obj = json.loads(drills_file.read_text(encoding="utf-8"))
                drill_count = len(d_obj.get("drills") or [])
        except Exception:
            pass

    state_root = user_state_dir or (Path.home() / ".local" / "state" / "sentinel-healer")
    user_gaps_file = state_root / "knowledge_gaps.jsonl"
    user_resolved_file = state_root / "knowledge_gaps.resolved.jsonl"
    user_unresolved, recent_user_gaps = _count_jsonl_entries(user_gaps_file)
    user_resolved, _ = _count_jsonl_entries(user_resolved_file)

    last_drill: dict[str, Any] | None = None
    drill_report_file = state_root / "latest_drill_report.json"
    if drill_report_file.is_file():
        try:
            rep = json.loads(drill_report_file.read_text(encoding="utf-8"))
            if isinstance(rep, dict) and "total" in rep:
                last_drill = {
                    "model": str(rep.get("model") or "gemma4-fast"),
                    "mode": str(rep.get("mode") or "packaged"),
                    "passed": int(rep.get("passed", 0)),
                    "failed": int(rep.get("failed", 0)),
                    "total": int(rep.get("total", 0)),
                    "score_percent": float(rep.get("score_percent", 0.0)),
                    "ts": round(drill_report_file.stat().st_mtime, 1),
                }
        except Exception:
            pass

    handoff_file = state_root / "knowledge_gap_handoff.json"
    handoff_ready = handoff_file.is_file()
    handoff_ts = round(handoff_file.stat().st_mtime, 1) if handoff_ready else None

    cloud_prop_file = state_root / "cloud_skill_patch_proposal.json"
    cloud_prop_ready = False
    cloud_prop_valid = 0
    cloud_prop_rejected = 0
    cloud_prop_ts = None
    cloud_prop_error = ""
    if cloud_prop_file.is_file():
        try:
            cp = json.loads(cloud_prop_file.read_text(encoding="utf-8"))
            if isinstance(cp, dict):
                cp_ok = bool(cp.get("ok", True))
                cloud_prop_ready = cp_ok
                cloud_prop_valid = len(cp.get("valid_patches") or [])
                cloud_prop_rejected = len(cp.get("rejected_patches") or [])
                cloud_prop_ts = round(cloud_prop_file.stat().st_mtime, 1)
                if not cp_ok:
                    cloud_prop_error = str(cp.get("error") or "Cloud synthesis failed")[:200]
        except Exception:
            pass

    return {
        "kb_available": kb_dir is not None,
        "kb_path": str(kb_dir) if kb_dir else None,
        "kb_version": kb_version,
        "skill_count": skill_count,
        "drill_count": drill_count,
        "user_unresolved_gaps": user_unresolved,
        "user_resolved_gaps": user_resolved,
        "recent_user_gaps": recent_user_gaps,
        "last_drill": last_drill,
        "optional_artifacts": {
            "agent_handoff_ready": handoff_ready,
            "agent_handoff_ts": handoff_ts,
            "cloud_proposal_ready": cloud_prop_ready,
            "cloud_proposal_valid_count": cloud_prop_valid,
            "cloud_proposal_rejected_count": cloud_prop_rejected,
            "cloud_proposal_ts": cloud_prop_ts,
            "cloud_proposal_error": cloud_prop_error,
        },
    }


def collect_network_tunnels() -> dict[str, Any]:
    """Collect local LAN interfaces, Tailscale mesh, WireGuard, SSH tunnels, and Samba status."""
    interfaces: list[dict[str, Any]] = []
    if shutil.which("ip"):
        rc, out = _run_quick(["ip", "-j", "addr"], timeout=2.0)
        if rc == 0 and out:
            try:
                raw_ifaces = json.loads(out)
                if isinstance(raw_ifaces, list):
                    for iface in raw_ifaces[:16]:
                        ifname = str(iface.get("ifname", ""))
                        if ifname == "lo":
                            continue
                        v4: list[str] = []
                        for addr in iface.get("addr_info") or []:
                            if addr.get("family") == "inet" and addr.get("local"):
                                v4.append(f"{addr['local']}/{addr.get('prefixlen', '')}")
                        interfaces.append(
                            {
                                "name": ifname,
                                "state": str(iface.get("operstate", "UNKNOWN")),
                                "ipv4": v4[:4],
                            }
                        )
            except json.JSONDecodeError:
                pass

    # Tailscale mesh status
    ts_info: dict[str, Any] = {
        "installed": bool(shutil.which("tailscale")),
        "backend_state": "not_installed",
        "self_ip": None,
        "self_hostname": None,
        "online_peers": 0,
        "total_peers": 0,
        "peers": [],
    }
    if ts_info["installed"]:
        rc, out = _run_quick(["tailscale", "status", "--json"], timeout=2.0)
        if rc == 0 and out:
            try:
                ts_raw = json.loads(out)
                self_node = ts_raw.get("Self") or {}
                self_ips = self_node.get("TailscaleIPs") or []
                ts_info["backend_state"] = str(ts_raw.get("BackendState", "Unknown"))
                ts_info["self_ip"] = self_ips[0] if self_ips else None
                ts_info["self_hostname"] = str(self_node.get("HostName") or "")
                peers_map = ts_raw.get("Peer") or {}
                peers_list: list[dict[str, Any]] = []
                online_cnt = 0
                for pdata in peers_map.values():
                    if not isinstance(pdata, dict):
                        continue
                    is_online = bool(pdata.get("Online", False))
                    if is_online:
                        online_cnt += 1
                    p_ips = pdata.get("TailscaleIPs") or []
                    peers_list.append(
                        {
                            "hostname": str(pdata.get("HostName", "")),
                            "ip": p_ips[0] if p_ips else "",
                            "os": str(pdata.get("OS", "")),
                            "online": is_online,
                        }
                    )
                ts_info["online_peers"] = online_cnt
                ts_info["total_peers"] = len(peers_list)
                ts_info["peers"] = peers_list[:20]
            except json.JSONDecodeError:
                ts_info["backend_state"] = "parse_error"

    # WireGuard status (sysfs + optional wg dump)
    wg_ifaces: list[str] = []
    try:
        with os.scandir("/sys/class/net") as entries:
            for entry in entries:
                if entry.name.startswith("wg"):
                    wg_ifaces.append(entry.name)
    except OSError:
        pass
    wg_info: dict[str, Any] = {
        "installed": bool(shutil.which("wg")),
        "interfaces": sorted(wg_ifaces),
        "active": len(wg_ifaces) > 0,
    }

    # Active SSH tunnels (-L / -R / -D)
    ssh_tunnels: list[dict[str, Any]] = []
    try:
        with os.scandir("/proc") as proc_entries:
            for entry in proc_entries:
                if not entry.name.isdigit():
                    continue
                try:
                    raw_cmd = Path(f"/proc/{entry.name}/cmdline").read_bytes()
                    parts = [p.decode("utf-8", "replace") for p in raw_cmd.split(b"\x00") if p]
                    if not parts or os.path.basename(parts[0]) != "ssh":
                        continue
                    modes: list[str] = []
                    for i, tok in enumerate(parts[1:]):
                        if tok in ("-L", "-R", "-D") or tok.startswith(("-L", "-R", "-D")):
                            spec = tok[2:] if len(tok) > 2 else (parts[i + 2] if i + 2 < len(parts) else "")
                            modes.append(f"{tok[:2]} {spec}".strip())
                    if modes:
                        ssh_tunnels.append({"pid": int(entry.name), "forwards": modes[:4]})
                except OSError:
                    continue
                if len(ssh_tunnels) >= 20:
                    break
    except OSError:
        pass

    # Samba SMBv3 service & active TCP/445 connections
    smbd_active = False
    rc_smb, out_smb = _run_quick(["systemctl", "is-active", "smbd"], timeout=1.5)
    if rc_smb == 0 and out_smb.strip() == "active":
        smbd_active = True
    smb_conns = 0
    if shutil.which("ss"):
        rc_ss, out_ss = _run_quick(["ss", "-tnH", "sport", "=", ":445"], timeout=1.5)
        if rc_ss == 0 and out_ss:
            smb_conns = len([ln for ln in out_ss.splitlines() if ln.strip()])

    return {
        "ts": time.time(),
        "interfaces": interfaces,
        "tailscale": ts_info,
        "wireguard": wg_info,
        "ssh_tunnels": ssh_tunnels,
        "samba": {"smbd_active": smbd_active, "active_connections": smb_conns},
    }


class HostTelemetryCollector:
    """Stateful collector that computes smooth delta rates (CPU, disk I/O, net RX/TX) and caches slower probes."""

    def __init__(
        self,
        services: list[str],
        user_timers: list[str],
        ollama_url: str = "http://127.0.0.1:11434",
        sentinel_stack_dir: Path | None = None,
        user_state_dir: Path | None = None,
    ) -> None:
        self.services = services
        self.user_timers = user_timers
        self.ollama_url = ollama_url
        self.sentinel_stack_dir = sentinel_stack_dir or (Path.home() / "sentinel-stack")
        self.user_state_dir = user_state_dir

        self._prev_ts: float = time.monotonic()
        self._prev_cpu = _read_proc_stat()
        self._prev_disk = _read_disk_io_sectors()
        self._prev_net = _read_net_bytes()[:2]

        # Slower probes cached every few seconds so 1s sampling stays ultra-light (<0.5% CPU)
        self._last_slow_ts: float = 0.0
        self._cached_gpu: dict[str, Any] | None = None
        self._cached_procs: list[dict[str, Any]] = []
        self._cached_services: list[dict[str, Any]] = []
        self._cached_ollama: dict[str, Any] = {
            "reachable": False,
            "installed_models": [],
            "running_models": [],
        }
        self._cached_knowledge_loop: dict[str, Any] = read_knowledge_loop_metrics(
            sentinel_stack_dir=self.sentinel_stack_dir,
            user_state_dir=self.user_state_dir,
        )

        self._host_meta = {
            "hostname": socket.gethostname(),
            "kernel": platform.release(),
            "arch": platform.machine(),
            "cpu_count": os.cpu_count() or 1,
        }

    def sample(self) -> dict[str, Any]:
        wall_ts = time.time()
        mono_ts = time.monotonic()
        dt = max(0.2, mono_ts - self._prev_ts)

        # CPU total & per-core
        curr_cpu = _read_proc_stat()
        cpu_total_pct = 0.0
        per_core: list[float] = []
        for name, (tot, idle) in curr_cpu.items():
            prev_tot, prev_idle = self._prev_cpu.get(name, (tot, idle))
            d_tot = max(0, tot - prev_tot)
            d_idle = max(0, idle - prev_idle)
            pct = round(((d_tot - d_idle) / d_tot) * 100.0, 1) if d_tot > 0 else 0.0
            if name == "cpu":
                cpu_total_pct = pct
            elif name.startswith("cpu") and name[3:].isdigit():
                per_core.append(pct)
        self._prev_cpu = curr_cpu

        # Load averages
        try:
            load_1m, load_5m, load_15m = os.getloadavg()
        except OSError:
            load_1m = load_5m = load_15m = 0.0

        # Memory & root disk usage
        mem = _read_meminfo()
        du = shutil.disk_usage("/")
        disk_pct = round((du.used / du.total) * 100.0, 1) if du.total else 0.0
        disk_info = {
            "mount": "/",
            "total_gb": round(du.total / (1024**3), 1),
            "used_gb": round(du.used / (1024**3), 1),
            "free_gb": round(du.free / (1024**3), 1),
            "percent": disk_pct,
        }

        # Disk I/O rates (KB/s)
        r_sec, w_sec = _read_disk_io_sectors()
        pr_sec, pw_sec = self._prev_disk
        disk_read_kbs = round(max(0, r_sec - pr_sec) * 0.5 / dt, 1)
        disk_write_kbs = round(max(0, w_sec - pw_sec) * 0.5 / dt, 1)
        self._prev_disk = (r_sec, w_sec)

        # Network I/O rates (KB/s)
        rx_b, tx_b, interfaces = _read_net_bytes()
        prx_b, ptx_b = self._prev_net
        net_rx_kbs = round(max(0, rx_b - prx_b) / 1024.0 / dt, 1)
        net_tx_kbs = round(max(0, tx_b - ptx_b) / 1024.0 / dt, 1)
        self._prev_net = (rx_b, tx_b)

        self._prev_ts = mono_ts
        cpu_temp_c = _read_cpu_temp_c()

        # Refresh slower probes every 4 seconds
        if mono_ts - self._last_slow_ts >= 4.0 or self._last_slow_ts == 0.0:
            self._cached_gpu = _read_gpu_stats()
            self._cached_procs = _read_top_processes(limit=8)
            self._cached_services = _read_systemd_services(self.services, self.user_timers)
            self._cached_ollama = _read_ollama_status(self.ollama_url)
            self._cached_knowledge_loop = read_knowledge_loop_metrics(
                sentinel_stack_dir=self.sentinel_stack_dir,
                user_state_dir=self.user_state_dir,
            )
            self._last_slow_ts = mono_ts

        return {
            "ts": wall_ts,
            "host": {
                **self._host_meta,
                "uptime_sec": round(_read_uptime_sec(), 0),
            },
            "cpu": {
                "percent": cpu_total_pct,
                "per_core": per_core,
                "load_1m": round(load_1m, 2),
                "load_5m": round(load_5m, 2),
                "load_15m": round(load_15m, 2),
                "temp_c": cpu_temp_c,
            },
            "memory": mem,
            "disk": {
                **disk_info,
                "read_kbs": disk_read_kbs,
                "write_kbs": disk_write_kbs,
            },
            "network": {
                "rx_kbs": net_rx_kbs,
                "tx_kbs": net_tx_kbs,
                "rx_total_mb": round(rx_b / (1024**2), 1),
                "tx_total_mb": round(tx_b / (1024**2), 1),
                "interfaces": interfaces,
            },
            "gpu": self._cached_gpu,
            "processes": self._cached_procs,
            "services": self._cached_services,
            "ollama": self._cached_ollama,
            "knowledge_loop_raw": self._cached_knowledge_loop,
        }
