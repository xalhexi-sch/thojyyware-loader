#!/usr/bin/env python3
"""End-to-end tests for server.py: python3 -m unittest test_server -v"""

import hashlib
import hmac
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path

import server as auth_server


def http_json(base, path, payload=None):
    url = base + path
    if payload is None:
        req = urllib.request.Request(url, method="GET")
    else:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


class AuthServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "server_db.json"
        self.store = auth_server.AuthStore(self.db_path)
        self.httpd = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            auth_server.make_handler(self.store, auth_server.RateLimiter(limit_per_minute=10000)),
        )
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def test_health(self):
        status, body = http_json(self.base, "/health")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_valid_key_binds_hwid_and_issues_thjy2_token(self):
        key, _ = self.store.create_key(days=30, max_hwids=1, note="test")
        status, body = http_json(self.base, "/api/auth", {"key": key, "hwid": "machine-a"})
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

        parts = body["token"].split("|")
        self.assertEqual(len(parts), 4)
        self.assertEqual(parts[0], "THJY2")
        expected_sig = hmac.new(
            self.store.db["secret"].encode(),
            "|".join(parts[:3]).encode(),
            hashlib.sha256,
        ).hexdigest()
        self.assertTrue(hmac.compare_digest(parts[3], expected_sig))

        # Same machine again is fine; a different HWID is rejected.
        status, _ = http_json(self.base, "/api/auth", {"key": key, "hwid": "machine-a"})
        self.assertEqual(status, 200)
        status, body = http_json(self.base, "/api/auth", {"key": key, "hwid": "machine-b"})
        self.assertEqual(status, 409)
        self.assertEqual(body["error"], "hwid_mismatch")

    def test_key_normalization(self):
        key, _ = self.store.create_key(days=30, max_hwids=1, note="norm")
        messy = "  " + key.lower().replace("-", " ") + " "
        status, body = http_json(self.base, "/api/auth", {"key": messy, "hwid": "machine-a"})
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_invalid_key(self):
        status, body = http_json(
            self.base, "/api/auth", {"key": "THJY-AAAA-BBBB-CCCC-DDDD", "hwid": "machine-a"}
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "invalid_key")

    def test_expired_and_revoked_keys(self):
        expired_key, entry = self.store.create_key(days=30, max_hwids=1, note="")
        with self.store.lock:
            for candidate in self.store.db["keys"]:
                if candidate["id"] == entry["id"]:
                    candidate["expires_at"] = auth_server.iso(
                        auth_server.now_utc() - timedelta(days=1)
                    )
            self.store._save()
        status, body = http_json(self.base, "/api/auth", {"key": expired_key, "hwid": "m"})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "expired")

        revoked_key, _ = self.store.create_key(days=30, max_hwids=1, note="")
        self.assertTrue(self.store.revoke(revoked_key))
        status, body = http_json(self.base, "/api/auth", {"key": revoked_key, "hwid": "m"})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "disabled")

    def test_unbind_allows_new_machine(self):
        key, _ = self.store.create_key(days=30, max_hwids=1, note="")
        http_json(self.base, "/api/auth", {"key": key, "hwid": "machine-a"})
        self.assertTrue(self.store.unbind(key))
        status, body = http_json(self.base, "/api/auth", {"key": key, "hwid": "machine-b"})
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])

    def test_missing_fields(self):
        status, body = http_json(self.base, "/api/auth", {"key": "", "hwid": ""})
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "bad_request")


if __name__ == "__main__":
    unittest.main()
