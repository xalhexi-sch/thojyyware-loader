#!/usr/bin/env python3
"""Thojyyware loader auth server + key admin CLI.

Stdlib only. Run modes:
  python3 server.py serve [--host 127.0.0.1] [--port 8765] [--db server_db.json]
  python3 server.py gen   [--days 30] [--max-hwids 1] [--note x] [--db ...]
  python3 server.py list  [--db ...]
  python3 server.py revoke <key-or-id> [--db ...]
  python3 server.py unbind <key-or-id> [--db ...]

Security notes:
- Keys are stored only as SHA-256 hashes in the DB. The plaintext is printed
  once by `gen` and never persisted server-side.
- Session tokens use the original wire format THJY2|<exp>|<nonce>|<hmac>,
  HMAC-SHA256 keyed with a per-install secret kept in the DB file. Back up
  the DB file; losing/rotating the secret invalidates outstanding tokens.
- This is plain HTTP. For anything beyond localhost put it behind a TLS
  reverse proxy (Caddy/nginx) and point the loader at the https:// URL.
"""

import argparse
import hashlib
import hmac
import json
import secrets
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I
TOKEN_TTL_SECONDS = 15 * 60
MAX_BODY = 64 * 1024
RATE_LIMIT_PER_MINUTE = 20


def now_utc():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).isoformat()


def normalize_key(key):
    return "".join(ch for ch in (key or "").upper() if ch.isalnum())


def hash_key(key):
    return hashlib.sha256(normalize_key(key).encode()).hexdigest()


def generate_key():
    groups = ["".join(secrets.choice(KEY_ALPHABET) for _ in range(4)) for _ in range(4)]
    return "THJY-" + "-".join(groups)


def parse_time(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class AuthStore:
    """JSON-file key store. Keys held in memory; saved atomically on change."""

    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()
        self.db = self._load()
        if not self.db.get("secret"):
            self.db["secret"] = secrets.token_hex(32)
            self._save()

    def _load(self):
        if self.path.exists():
            with open(self.path, "r", encoding="utf-8") as f:
                db = json.load(f)
            db.setdefault("keys", [])
            return db
        return {"secret": "", "keys": []}

    def _save(self):
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.db, f, indent=2)
        tmp.replace(self.path)

    # --- admin operations -------------------------------------------------
    def create_key(self, days, max_hwids, note):
        plaintext = generate_key()
        with self.lock:
            entry = {
                "id": uuid.uuid4().hex[:8],
                "key_hash": hash_key(plaintext),
                "created_at": iso(now_utc()),
                "expires_at": iso(now_utc() + timedelta(days=days)) if days and days > 0 else None,
                "disabled": False,
                "max_hwids": max_hwids,
                "hwids": [],
                "last_seen": None,
                "note": note or "",
            }
            self.db["keys"].append(entry)
            self._save()
        return plaintext, entry

    def list_keys(self):
        with self.lock:
            return [dict(k) for k in self.db["keys"]]

    def _find(self, key_or_id):
        norm_hash = hash_key(key_or_id)
        for entry in self.db["keys"]:
            if entry["id"] == key_or_id or hmac.compare_digest(entry["key_hash"], norm_hash):
                return entry
        return None

    def revoke(self, key_or_id):
        with self.lock:
            entry = self._find(key_or_id)
            if entry is None:
                return False
            entry["disabled"] = True
            self._save()
            return True

    def unbind(self, key_or_id):
        with self.lock:
            entry = self._find(key_or_id)
            if entry is None:
                return False
            entry["hwids"] = []
            self._save()
            return True

    # --- auth -------------------------------------------------------------
    def _issue_token(self, entry_id):
        exp = int(time.time()) + TOKEN_TTL_SECONDS
        payload = f"THJY2|{exp}|{secrets.token_hex(8)}"
        sig = hmac.new(self.db["secret"].encode(), payload.encode(), hashlib.sha256).hexdigest()
        return f"{payload}|{sig}", exp

    def authenticate(self, key, hwid):
        """Returns (http_status, response_dict)."""
        if not key or not isinstance(key, str):
            return 400, {"ok": False, "error": "bad_request", "message": "Missing key."}
        if not hwid or not isinstance(hwid, str) or len(hwid) > 256:
            return 400, {"ok": False, "error": "bad_request", "message": "Missing/invalid HWID."}

        key_hash = hash_key(key)
        with self.lock:
            entry = None
            for candidate in self.db["keys"]:
                if hmac.compare_digest(candidate["key_hash"], key_hash):
                    entry = candidate
                    break

            if entry is None:
                return 401, {"ok": False, "error": "invalid_key", "message": "Key not recognised."}
            if entry.get("disabled"):
                return 403, {"ok": False, "error": "disabled", "message": "Key has been revoked."}

            expires = parse_time(entry.get("expires_at"))
            if expires is not None and expires <= now_utc():
                return 403, {"ok": False, "error": "expired", "message": "Key has expired."}

            bound = entry.setdefault("hwids", [])
            if hwid not in bound:
                if len(bound) >= int(entry.get("max_hwids", 1)):
                    return 409, {
                        "ok": False,
                        "error": "hwid_mismatch",
                        "message": "Key is already bound to another machine. Ask an admin to unbind it.",
                    }
                bound.append(hwid)

            entry["last_seen"] = iso(now_utc())
            self._save()
            token, exp = self._issue_token(entry["id"])

        return 200, {
            "ok": True,
            "token": token,
            "expires_at": exp,
            "expires_at_iso": iso(datetime.fromtimestamp(exp, timezone.utc)),
            "key_id": entry["id"],
            "message": "Key accepted.",
        }


class RateLimiter:
    def __init__(self, limit_per_minute=RATE_LIMIT_PER_MINUTE):
        self.limit = limit_per_minute
        self.hits = {}
        self.lock = threading.Lock()

    def allow(self, ip):
        cutoff = time.time() - 60
        with self.lock:
            stamps = [t for t in self.hits.get(ip, []) if t > cutoff]
            if len(stamps) >= self.limit:
                self.hits[ip] = stamps
                return False
            stamps.append(time.time())
            self.hits[ip] = stamps
            return True


def make_handler(store, limiter):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ThojyyAuth/13.5"

        def log_message(self, fmt, *args):  # keep console quiet-ish
            sys.stderr.write("[auth] %s - %s\n" % (self.address_string(), fmt % args))

        def _send_json(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                self._send_json(200, {"ok": True, "product": "thojyyware", "version": "13.5"})
            else:
                self._send_json(404, {"ok": False, "error": "not_found", "message": "Not found."})

        def do_POST(self):
            if self.path != "/api/auth":
                self._send_json(404, {"ok": False, "error": "not_found", "message": "Not found."})
                return
            if not limiter.allow(self.client_address[0]):
                self._send_json(429, {"ok": False, "error": "rate_limited", "message": "Too many attempts. Wait a minute."})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY:
                self._send_json(400, {"ok": False, "error": "bad_request", "message": "Bad body."})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._send_json(400, {"ok": False, "error": "bad_request", "message": "Invalid JSON."})
                return
            status, response = store.authenticate(payload.get("key"), payload.get("hwid"))
            self._send_json(status, response)

    return Handler


def serve(store, host, port):
    httpd = ThreadingHTTPServer((host, port), make_handler(store, RateLimiter()))
    print(f"[*] Thojyyware auth server on http://{host}:{httpd.server_address[1]}")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("[!] Non-local bind over PLAIN HTTP - put this behind a TLS reverse proxy.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Thojyyware loader auth server / key admin")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="run the auth server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--db", default=str(Path(__file__).with_name("server_db.json")))

    p_gen = sub.add_parser("gen", help="generate a new key (printed once, stored hashed)")
    p_gen.add_argument("--days", type=int, default=30, help="validity in days; 0 = never expires")
    p_gen.add_argument("--max-hwids", type=int, default=1)
    p_gen.add_argument("--note", default="")
    p_gen.add_argument("--db", default=str(Path(__file__).with_name("server_db.json")))

    p_list = sub.add_parser("list", help="list keys (hashes only, never plaintext)")
    p_list.add_argument("--db", default=str(Path(__file__).with_name("server_db.json")))

    p_revoke = sub.add_parser("revoke", help="disable a key by plaintext key or id")
    p_revoke.add_argument("key_or_id")
    p_revoke.add_argument("--db", default=str(Path(__file__).with_name("server_db.json")))

    p_unbind = sub.add_parser("unbind", help="clear HWID bindings for a key by plaintext key or id")
    p_unbind.add_argument("key_or_id")
    p_unbind.add_argument("--db", default=str(Path(__file__).with_name("server_db.json")))

    args = parser.parse_args(argv)
    store = AuthStore(args.db)

    if args.cmd == "serve":
        serve(store, args.host, args.port)
    elif args.cmd == "gen":
        plaintext, entry = store.create_key(args.days, args.max_hwids, args.note)
        print(f"KEY (save it now, it will not be shown again): {plaintext}")
        print(f"id={entry['id']} expires={entry['expires_at'] or 'never'} max_hwids={entry['max_hwids']}")
    elif args.cmd == "list":
        keys = store.list_keys()
        if not keys:
            print("No keys yet. Generate one with: server.py gen")
        for k in keys:
            print(
                f"id={k['id']} note={k.get('note','')!r} disabled={k.get('disabled')} "
                f"expires={k.get('expires_at') or 'never'} hwids={len(k.get('hwids', []))}/{k.get('max_hwids', 1)} "
                f"last_seen={k.get('last_seen')}"
            )
    elif args.cmd == "revoke":
        print("Revoked." if store.revoke(args.key_or_id) else "Key/id not found.")
    elif args.cmd == "unbind":
        print("HWIDs cleared." if store.unbind(args.key_or_id) else "Key/id not found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
