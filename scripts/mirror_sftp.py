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
import urllib.request
from pathlib import Path

import paramiko

REPO_DIR = Path(__file__).resolve().parent.parent
DEFAULT_HTTPS_URL = "https://fritbjornlabs.com/repos/sentinel-console.git"
DEFAULT_KNOWN_HOSTS = Path.home() / ".ssh" / "known_hosts"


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
                if not line or line.startswith("#") or "=" not in line:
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
    sftp.put(str(local_path), tmp_path)
    try:
        sftp.posix_rename(tmp_path, remote_path)
    except Exception:
        try:
            sftp.remove(remote_path)
        except FileNotFoundError:
            pass
        sftp.rename(tmp_path, remote_path)
    return True


def verify_https_mirror(https_url: str, expected_commit: str) -> None:
    refs_url = https_url.rstrip("/") + "/info/refs"
    with urllib.request.urlopen(refs_url, timeout=15) as resp:
        text = resp.read().decode("utf-8", errors="replace")
    if expected_commit not in text:
        raise RuntimeError(f"Expected commit {expected_commit} not found in {refs_url}")
    print(f"[OK] Verified public HTTPS mirror: {https_url} -> {expected_commit[:12]}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mirror sentinel-console bare repository via SFTP.")
    parser.add_argument("--env-file", type=Path, default=None)
    parser.add_argument("--remote-path", default="", help="Remote SFTP bare repo path (or set REMOTE_CONSOLE_GIT_REPO_PATH in .env)")
    parser.add_argument("--https-url", default="", help="Public HTTPS git URL for verification")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    env = load_env(args.env_file)
    host = env.get("HOST_ADDR")
    user = env.get("HOST_USER")
    password = env.get("HOST_PASSWORD")
    port = int(env.get("SSH_PORT", "22"))
    known_hosts = Path(env.get("SSH_KNOWN_HOSTS", str(DEFAULT_KNOWN_HOSTS)))

    remote_path = args.remote_path or env.get("REMOTE_CONSOLE_GIT_REPO_PATH", "")
    if not remote_path:
        print(
            "[ERROR] Missing REMOTE_CONSOLE_GIT_REPO_PATH in environment/.env (or pass --remote-path)",
            file=sys.stderr,
        )
        return 1
    args.remote_path = remote_path

    https_url = args.https_url or env.get("REMOTE_CONSOLE_GIT_HTTPS_URL", "")
    if not https_url:
        try:
            origin_url = run_git(["remote", "get-url", "origin"], cwd=REPO_DIR)
            if origin_url.startswith("https://"):
                https_url = origin_url
        except Exception:
            pass
    args.https_url = https_url or DEFAULT_HTTPS_URL

    if not host or not user:
        print("[ERROR] Missing HOST_ADDR / HOST_USER in environment or mirror.env", file=sys.stderr)
        return 1

    head_sha = run_git(["rev-parse", "HEAD"], cwd=REPO_DIR)
    print(f"[mirror] Preparing bare mirror for sentinel-console @ {head_sha[:12]}")

    tmp_root = Path(tempfile.mkdtemp(prefix="sentinel-console-mirror-"))
    bare_dir = tmp_root / "sentinel-console.git"
    try:
        run_git(["clone", "--bare", str(REPO_DIR), str(bare_dir)])
        run_git(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=bare_dir)
        run_git(["repack", "-a", "-d", "-q"], cwd=bare_dir)
        run_git(["update-server-info"], cwd=bare_dir)

        # Clean sample hooks that aren't needed over dumb HTTP
        hooks_dir = bare_dir / "hooks"
        if hooks_dir.is_dir():
            shutil.rmtree(hooks_dir)

        all_files = sorted(p for p in bare_dir.rglob("*") if p.is_file())
        object_files = [p for p in all_files if "objects/" in p.relative_to(bare_dir).as_posix() and not p.relative_to(bare_dir).as_posix().startswith("objects/info/")]
        meta_files = [p for p in all_files if p not in object_files]

        client = paramiko.SSHClient()
        if known_hosts.is_file():
            client.load_host_keys(str(known_hosts))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            print(f"[ERROR] known_hosts file not found: {known_hosts}", file=sys.stderr)
            return 1

        connect_kwargs = {
            "hostname": host,
            "port": port,
            "username": user,
            "timeout": 20,
        }
        if env.get("SSH_KEY_PATH") and Path(env["SSH_KEY_PATH"]).is_file():
            connect_kwargs["key_filename"] = env["SSH_KEY_PATH"]
        elif password:
            connect_kwargs["password"] = password

        client.connect(**connect_kwargs)
        sftp = client.open_sftp()
        cache: set[str] = set()
        uploaded = 0
        try:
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
            sftp.close()
            client.close()

        print(f"[mirror] Uploaded {uploaded} file(s) to {args.remote_path}")
        if not args.dry_run:
            verify_https_mirror(args.https_url, head_sha)
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
