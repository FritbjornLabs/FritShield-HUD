#!/usr/bin/env python3
"""
mirror_sftp.py — Idempotent SFTP bare-repo mirror publisher for Sentinel Console.

Builds a clean bare mirror of this repository (`git repack -a -d`
+ `git update-server-info` for dumb-HTTP git clone compatibility), uploads pack
objects BEFORE refs/info so interrupted uploads never corrupt the remote mirror,
and verifies the published commit over public HTTPS.

Credentials and remote target path are read from environment variables or an
explicit --env-file (defaults to ~/.config/sentinel-console/mirror.env, falling
back to the local Sentinel Stack website-sentinel-agent/.env if present).
Secrets and internal hosting paths are never printed or committed.
"""

from __future__ import annotations

import argparse
import os
import posixpath
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

import paramiko

REPO_DIR = Path(__file__).resolve().parent.parent
DEFAULT_HTTPS_URL = "https://fritbjornlabs.com/repos/sentinel-console.git"
DEFAULT_KNOWN_HOSTS = Path.home() / ".ssh" / "known_hosts"
CONNECT_TIMEOUT_SECONDS = 20


def load_env(env_path: Path | None) -> dict[str, str]:
    candidates: list[Path] = []
    if env_path:
        candidates.append(env_path)
    else:
        candidates.extend(
            [
                Path.home() / ".config" / "sentinel-console" / "mirror.env",
                Path.home() / "sentinel-stack" / "website-sentinel-agent" / ".env",
            ]
        )

    values: dict[str, str] = {}
    for cand in candidates:
        if cand.is_file():
            for raw_line in cand.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                if "=" not in line:
                    continue
                key, val = line.split("=", 1)
                values[key.strip()] = val.strip().strip("\"'")
            break

    for key in (
        "HOST_ADDR",
        "HOST_USER",
        "HOST_PASSWORD",
        "SSH_PORT",
        "SSH_KEY_PATH",
        "SSH_KNOWN_HOSTS",
        "REMOTE_CONSOLE_GIT_REPO_PATH",
        "REMOTE_CONSOLE_GIT_HTTPS_URL",
    ):
        if os.environ.get(key):
            values[key] = os.environ[key]
    return values


def run_git(args: list[str], cwd: Path | None = None) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        check=True,
    )
    return proc.stdout.strip()


def ensure_remote_dir(sftp: paramiko.SFTPClient, remote_dir: str, cache: set[str]) -> None:
    if remote_dir in cache or remote_dir in ("", "."):
        return
    current = ""
    for part in remote_dir.split("/"):
        if not part:
            continue
        current = f"{current}/{part}" if current else part
        if current in cache:
            continue
        try:
            sftp.stat(current)
        except FileNotFoundError:
            sftp.mkdir(current)
        cache.add(current)


def upload_atomic(
    sftp: paramiko.SFTPClient,
    local_path: Path,
    remote_path: str,
    cache: set[str],
    skip_same_size: bool = False,
    dry_run: bool = False,
) -> bool:
    local_size = local_path.stat().st_size
    if skip_same_size:
        try:
            st = sftp.stat(remote_path)
            if stat.S_ISREG(st.st_mode) and st.st_size == local_size:
                return False
        except FileNotFoundError:
            pass

    if dry_run:
        print(f"  [dry-run] {local_path.name} -> {remote_path} ({local_size} bytes)")
        return True

    ensure_remote_dir(sftp, posixpath.dirname(remote_path), cache)
    tmp_path = f"{remote_path}.tmp.{os.getpid()}"
    try:
        sftp.put(str(local_path), tmp_path)
        try:
            sftp.posix_rename(tmp_path, remote_path)
        except Exception:
            try:
                sftp.remove(remote_path)
            except FileNotFoundError:
                pass
            sftp.rename(tmp_path, remote_path)
    except Exception:
        try:
            sftp.remove(tmp_path)
        except Exception:
            pass
        raise
    return True


def verify_https_mirror(https_url: str, expected_commit: str) -> None:
    if not https_url.startswith("https://"):
        raise RuntimeError(f"Refusing non-HTTPS verification URL: {https_url}")
    refs_url = https_url.rstrip("/") + "/info/refs"
    try:
        with urllib.request.urlopen(refs_url, timeout=15) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise RuntimeError(f"HTTPS mirror verification returned HTTP {status} from {refs_url}")
            text = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Failed to verify HTTPS mirror {refs_url}: {exc}") from exc

    matched = any(
        line.strip().split()[0] == expected_commit
        for line in text.splitlines()
        if line.strip()
    )
    if not matched:
        raise RuntimeError(f"Expected commit {expected_commit} not found in {refs_url}")
    print(f"[OK] Verified public HTTPS mirror: {https_url} -> {expected_commit[:12]}")


def connect_sftp(env: dict[str, str]) -> tuple[paramiko.SSHClient, paramiko.SFTPClient]:
    host = (env.get("HOST_ADDR") or "").strip()
    user = (env.get("HOST_USER") or "").strip()
    password = env.get("HOST_PASSWORD") or ""
    raw_port = str(env.get("SSH_PORT", "22")).strip()
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise RuntimeError(f"Invalid SSH_PORT: {raw_port!r}") from exc
    if not (1 <= port <= 65535):
        raise RuntimeError(f"SSH_PORT out of range (1..65535): {port}")

    if not host or not user:
        raise RuntimeError("Missing HOST_ADDR / HOST_USER in environment or mirror.env")

    key_raw = env.get("SSH_KEY_PATH", "")
    key_path = Path(key_raw).expanduser() if key_raw else None
    known_hosts = Path(env.get("SSH_KNOWN_HOSTS", str(DEFAULT_KNOWN_HOSTS))).expanduser()

    if not known_hosts.is_file():
        raise RuntimeError(f"known_hosts file not found: {known_hosts}")

    connect_kwargs: dict[str, object] = {
        "hostname": host,
        "port": port,
        "username": user,
        "timeout": CONNECT_TIMEOUT_SECONDS,
        "banner_timeout": CONNECT_TIMEOUT_SECONDS,
        "auth_timeout": CONNECT_TIMEOUT_SECONDS,
    }
    if key_path and key_path.is_file():
        connect_kwargs["key_filename"] = str(key_path)
    elif password:
        connect_kwargs["password"] = password
    else:
        raise RuntimeError("Neither SSH_KEY_PATH nor HOST_PASSWORD is configured.")

    client = paramiko.SSHClient()
    client.load_host_keys(str(known_hosts))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())

    try:
        client.connect(**connect_kwargs)
        sftp = client.open_sftp()
        if sftp is None:
            raise RuntimeError("SSH server did not return an SFTP subsystem channel.")
        return client, sftp
    except Exception:
        try:
            client.close()
        except Exception:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mirror sentinel-console bare repository via SFTP.")
    parser.add_argument("--env-file", type=Path, default=None)
    parser.add_argument("--remote-path", default="", help="Remote SFTP bare repo path (or set REMOTE_CONSOLE_GIT_REPO_PATH in .env)")
    parser.add_argument("--https-url", default="", help="Public HTTPS git URL for verification")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--verify-only", action="store_true", help="Only verify HTTPS mirror matches local HEAD")
    args = parser.parse_args(argv)

    env = load_env(args.env_file)

    https_url = args.https_url or env.get("REMOTE_CONSOLE_GIT_HTTPS_URL", "")
    if not https_url:
        try:
            origin_url = run_git(["remote", "get-url", "origin"], cwd=REPO_DIR)
            if origin_url.startswith("https://"):
                https_url = origin_url
        except Exception:
            pass
    args.https_url = https_url or DEFAULT_HTTPS_URL

    try:
        head_sha = run_git(["rev-parse", "HEAD"], cwd=REPO_DIR)
    except subprocess.CalledProcessError as exc:
        print(f"[ERROR] Failed to resolve local git HEAD: {exc}", file=sys.stderr)
        return 1

    if args.verify_only:
        try:
            verify_https_mirror(args.https_url, head_sha)
            return 0
        except Exception as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 1

    remote_path = args.remote_path or env.get("REMOTE_CONSOLE_GIT_REPO_PATH", "")
    if not remote_path:
        print(
            "[ERROR] Missing REMOTE_CONSOLE_GIT_REPO_PATH in environment/.env (or pass --remote-path)",
            file=sys.stderr,
        )
        return 1
    args.remote_path = remote_path

    print(f"[mirror] Preparing bare mirror for sentinel-console @ {head_sha[:12]}")

    tmp_root = Path(tempfile.mkdtemp(prefix="sentinel-console-mirror-"))
    bare_dir = tmp_root / "sentinel-console.git"
    try:
        run_git(["clone", "--bare", "--no-hardlinks", str(REPO_DIR), str(bare_dir)])
        run_git(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=bare_dir)
        run_git(["pack-refs", "--all"], cwd=bare_dir)
        loose_main = bare_dir / "refs" / "heads" / "main"
        loose_main.parent.mkdir(parents=True, exist_ok=True)
        loose_main.write_text(f"{head_sha}\n", encoding="utf-8")
        run_git(["repack", "-a", "-d", "-q"], cwd=bare_dir)
        run_git(["update-server-info"], cwd=bare_dir)

        # Clean sample hooks that aren't needed over dumb HTTP
        hooks_dir = bare_dir / "hooks"
        if hooks_dir.is_dir():
            shutil.rmtree(hooks_dir)

        all_files = sorted(p for p in bare_dir.rglob("*") if p.is_file())
        object_files = [
            p
            for p in all_files
            if "objects/" in p.relative_to(bare_dir).as_posix()
            and not p.relative_to(bare_dir).as_posix().startswith("objects/info/")
        ]
        meta_files = [p for p in all_files if p not in object_files]

        client, sftp = connect_sftp(env)
        cache: set[str] = set()
        uploaded = 0
        try:
            if not args.dry_run:
                ensure_remote_dir(sftp, args.remote_path, cache)
            # Upload objects first, then refs/info/HEAD
            for fpath in object_files:
                rel = fpath.relative_to(bare_dir).as_posix()
                rpath = posixpath.join(args.remote_path, rel)
                if upload_atomic(sftp, fpath, rpath, cache, skip_same_size=True, dry_run=args.dry_run):
                    uploaded += 1
            for fpath in meta_files:
                rel = fpath.relative_to(bare_dir).as_posix()
                rpath = posixpath.join(args.remote_path, rel)
                if upload_atomic(sftp, fpath, rpath, cache, skip_same_size=False, dry_run=args.dry_run):
                    uploaded += 1
        finally:
            try:
                sftp.close()
            finally:
                client.close()

        print(f"[mirror] Uploaded {uploaded} file(s) to {args.remote_path}")
        if not args.dry_run:
            verify_https_mirror(args.https_url, head_sha)
    except Exception as exc:
        print(f"[ERROR] Mirror publish failed: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
