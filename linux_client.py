#!/usr/bin/env python3
"""Linux test client for the Thojyyware loader auth flow.

Same server protocol and hand-off layout as the WinForms client
(client/MainForm.cs), minus the GUI: authenticate against the auth server,
stage the patched DLL + session token, then launch Unturned (local binary
or Steam). Injection itself still belongs to your injector -- on Linux
Unturned runs under its own bundled Mono, so a Windows injector/.exe does
not apply here; this client exists so the whole key flow is testable on
Linux today.

Examples:
  python3 linux_client.py --key THJY-XXXX-XXXX-XXXX-XXXX
  python3 linux_client.py --server http://127.0.0.1:8765 --no-launch
  python3 linux_client.py --dll /path/to/SandboxMenu.Core.dll --exe /path/to/Unturned.x86_64
"""

import argparse
import getpass
import hashlib
import json
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STAGE_DIR = Path.home() / ".local" / "share" / "Thojyyware" / "staged"
STEAM_APP_ID = "304930"


def get_hwid():
    """SHA-256 of /etc/machine-id (or hostname+user fallback)."""
    material = ""
    machine_id = Path("/etc/machine-id")
    try:
        material = machine_id.read_text(encoding="utf-8").strip()
    except OSError:
        pass
    if not material:
        import socket

        material = f"{socket.gethostname()}|{getpass.getuser()}"
    return hashlib.sha256(material.encode()).hexdigest()


def authenticate(server_url, key, hwid):
    url = server_url.rstrip("/") + "/api/auth"
    body = json.dumps({"key": key, "hwid": hwid}).encode()
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode())
        except Exception:
            return {"ok": False, "error": "http", "message": f"Server replied HTTP {e.code}."}
    except Exception as e:
        return {
            "ok": False,
            "error": "unreachable",
            "message": f"Could not reach auth server at {server_url} ({e}). Is `server.py serve` running?",
        }


def find_dll(explicit):
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    candidates += [
        REPO_ROOT / "patched" / "SandboxMenu.Core.dll",
        Path(__file__).resolve().parent / "dist" / "SandboxMenu.Core.dll",
        Path.cwd() / "SandboxMenu.Core.dll",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def find_unturned_exe(explicit):
    if explicit:
        return Path(explicit)
    steam_roots = [
        Path.home() / ".steam" / "steam",
        Path.home() / ".local" / "share" / "Steam",
    ]
    for root in steam_roots:
        exe = root / "steamapps" / "common" / "Unturned" / "Unturned.x86_64"
        if exe.exists():
            return exe
    return None


def stage_and_launch(args, auth, hwid):
    dll = find_dll(args.dll)
    if not dll.exists():
        raise SystemExit(f"Patched DLL not found: {dll} (pass --dll)")

    data = dll.read_bytes()
    if len(data) < 4096 and data.startswith(b"version https://git-lfs"):
        raise SystemExit(
            f"{dll} is a Git LFS pointer file, not the real binary. "
            "Run `git lfs pull` in the repo (or pass --dll to a built DLL)."
        )

    stage = Path(args.stage_dir).expanduser()
    stage.mkdir(parents=True, exist_ok=True)
    staged_dll = stage / dll.name
    shutil.copyfile(dll, staged_dll)

    (stage / "session.txt").write_text(auth.get("token", ""), encoding="utf-8")
    manifest = {
        "product": "thojyyware",
        "version": "13.5",
        "token": auth.get("token"),
        "expires_at": auth.get("expires_at"),
        "expires_at_iso": auth.get("expires_at_iso"),
        "key_id": auth.get("key_id"),
        "hwid": hwid,
        "issued_at_iso": datetime.now(timezone.utc).isoformat(),
        "staged_dll": str(staged_dll),
        "source_dll": str(dll),
    }
    (stage / "handoff.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    print(f"[+] Key accepted (key_id={auth.get('key_id')}, token expires {auth.get('expires_at_iso')})")
    print(f"[+] Staged DLL: {staged_dll}")
    print(f"[+] Session token + manifest: {stage}/session.txt, {stage}/handoff.json")

    if args.no_launch:
        print("[*] --no-launch: skipping game launch.")
        return

    exe = find_unturned_exe(args.exe)
    if exe and exe.exists():
        print(f"[*] Launching Unturned: {exe}")
        subprocess.Popen([str(exe)], start_new_session=True)
    else:
        url = f"steam://rungameid/{STEAM_APP_ID}"
        print(f"[*] Local binary not found, launching via Steam: {url}")
        opener = shutil.which("xdg-open") or shutil.which("steam")
        if opener:
            subprocess.Popen([opener, url], start_new_session=True)
        else:
            print(f"[!] No xdg-open/steam found. Launch Unturned yourself, then inject from: {stage}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Thojyyware loader (Linux test client)")
    parser.add_argument("--server", default="http://127.0.0.1:8765", help="auth server URL")
    parser.add_argument("--key", default="", help="license key (prompts if omitted)")
    parser.add_argument("--hwid", default="", help="override HWID (default: /etc/machine-id hash)")
    parser.add_argument("--dll", default="", help="path to SandboxMenu.Core.dll")
    parser.add_argument("--stage-dir", default=str(DEFAULT_STAGE_DIR))
    parser.add_argument("--exe", default="", help="path to Unturned.x86_64")
    parser.add_argument("--no-launch", action="store_true", help="authenticate + stage only")
    args = parser.parse_args(argv)

    key = args.key.strip() or getpass.getpass("License key: ").strip()
    if not key:
        print("[-] No key given.", file=sys.stderr)
        return 2

    hwid = args.hwid or get_hwid()
    print(f"[*] HWID: {hwid[:8]}...{hwid[-8:]}")
    auth = authenticate(args.server, key, hwid)
    if not auth.get("ok"):
        print(f"[-] Login failed: {auth.get('message', auth)}", file=sys.stderr)
        return 1

    stage_and_launch(args, auth, hwid)
    print("[+] Now inject the staged DLL with your injector (OfflineBootstrap.Install()).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
