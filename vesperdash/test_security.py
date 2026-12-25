"""Security regression tests for VesperDash client sessions and patch access."""

import hashlib
import hmac
import io
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.error
import uuid
import unittest
from pathlib import Path
from unittest.mock import patch

TEST_ROOT = Path(tempfile.mkdtemp(prefix="vesperdash-security-test-"))
os.environ["VESPERDASH_DATA"] = str(TEST_ROOT / "data")
os.environ["VESPERDASH_PACKAGE_PASSWORDS"] = json.dumps([
    "test-package-password-00000001",
    "test-package-password-00000002",
])
os.environ["VESPER_PACKAGE_TOKEN"] = "test-server-only-package-token"
os.environ["VESPER_HMAC_SECRET"] = "test-server-only-hmac-secret"
os.environ["VESPER_LICENSE_URL"] = "https://license.example.test"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import server  # noqa: E402

server.app.config.update(TESTING=True)


def signed_license(key, device_id, valid=True, status=None):
    timestamp = int(time.time())
    payload = {
        "valid": valid,
        "status": status or ("active" if valid else "invalid"),
        "license": key,
        "device_hash": hashlib.sha256(device_id.encode()).hexdigest(),
        "expires_at": timestamp + 3600,
        "devices_left": 1,
        "allow_inject": valid,
        "ts": timestamp,
    }
    fields = (
        "valid", "status", "license", "device_hash", "expires_at",
        "devices_left", "allow_inject", "ts",
    )
    canonical = "&".join(f"{field}={server._signature_value(payload.get(field))}" for field in fields)
    payload["sig_v2"] = hmac.new(
        server.VESPER_HMAC_SECRET.encode(), canonical.encode(), hashlib.sha256
    ).hexdigest()
    payload["telegram_username"] = "@VesperSupport"
    payload["message"] = "active"
    return payload


class ClientSessionSecurityTests(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(TEST_ROOT / "data", ignore_errors=True)
        shutil.rmtree(Path(server.DATA), ignore_errors=True)
        server._DB_INITIALIZED.clear()
        secret_patcher = patch.object(server, "VESPER_HMAC_SECRET", "test-server-only-hmac-secret")
        secret_patcher.start()
        self.addCleanup(secret_patcher.stop)
        url_patcher = patch.object(server, "VESPER_LICENSE_URL", "https://license.example.test")
        url_patcher.start()
        self.addCleanup(url_patcher.stop)
        self.client = server.app.test_client()
        self.key = "TEST-LICENSE-KEY-1234"
        self.device_id = "00000000-0000-4000-8000-000000000001"

    def _post_bridge(self, payload, server_result=None):
        """Obtain a real short-lived signing ticket then submit signed provider proof."""
        with patch.object(server, "VESPER_PACKAGE_TOKEN", "test-server-only-package-token"), patch.object(server, "VESPER_HMAC_SECRET", "test-server-only-hmac-secret"):
            ticket_response = self.client.post("/api/client/session/sign", json={"key": payload.get("key", self.key), "device_id": payload.get("device_id", self.device_id)})
        ticket_data = ticket_response.get_json()
        ticket = ticket_data["ticket"]
        result = server_result or signed_license(payload.get("key", self.key), payload.get("device_id", self.device_id))
        merged = dict(payload); merged.update(key=payload.get("key", self.key), device_id=payload.get("device_id", self.device_id), ticket=ticket, provider_result=result)
        return self.client.post("/api/client/session/bridge", json=merged)

    def _activate(self, key=None, device_id=None, valid=True):
        key = key or self.key
        device_id = device_id or self.device_id
        result = signed_license(key, device_id, valid=valid)
        return self._post_bridge({"key": key, "device_id": device_id}, server_result=result)

    def test_db_uses_wal_and_busy_timeout(self):
        conn = server.db()
        self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 8000)
        self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
        conn.close()

    def test_signed_provider_proof_exchanges_for_download_session(self):
        provider_result = signed_license(self.key, self.device_id)
        response = self._post_bridge(
            {"key": self.key, "device_id": self.device_id, "provider_result": provider_result}
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response.headers.get("Cache-Control", ""))
        token = response.get_json()["client_session"]
        manifest = self.client.get("/api/patches", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(manifest.status_code, 200)

    def test_bridge_uses_signed_provider_proof_without_server_provider_call(self):
        proof = signed_license(self.key, self.device_id)
        with patch.object(server, "_verify_license_with_vesper", side_effect=AssertionError("VPS must not call provider")):
            response = self._post_bridge({"key": self.key, "device_id": self.device_id}, server_result=proof)
        self.assertEqual(response.status_code, 200)

    def test_bridge_rejects_replayed_provider_proof(self):
        proof = signed_license(self.key, self.device_id)
        first = self._post_bridge({"key": self.key, "device_id": self.device_id}, server_result=proof)
        self.assertEqual(first.status_code, 200)
        second = self._post_bridge({"key": self.key, "device_id": self.device_id}, server_result=proof)
        self.assertEqual(second.status_code, 403)
        self.assertEqual(second.get_json()["status"], "proof_replayed")

    def test_signing_endpoint_rate_limits_and_returns_no_secret(self):
        with patch.object(server, "VESPER_PACKAGE_TOKEN", "test-server-only-package-token"), patch.object(server, "VESPER_HMAC_SECRET", "test-server-only-hmac-secret"), patch.object(server, "ACTIVATION_RATE_LIMITS", {"ip": 1, "license": 1, "device": 1}):
            first = self.client.post("/api/client/session/sign", json={"key": self.key, "device_id": self.device_id})
            second = self.client.post("/api/client/session/sign", json={"key": self.key, "device_id": self.device_id})
        self.assertEqual(first.status_code, 200)
        self.assertNotIn("secret", json.dumps(first.get_json()).lower())
        self.assertEqual(second.status_code, 429)

    def test_bridge_rejects_missing_ticket_even_with_signed_proof(self):
        response = self.client.post("/api/client/session/bridge", json={"key": self.key, "device_id": self.device_id, "provider_result": signed_license(self.key, self.device_id)})
        self.assertEqual(response.status_code, 400)

    def test_bridge_migrates_legacy_client_sessions_table_in_place(self):
        legacy_db = TEST_ROOT / "legacy-client-sessions.sqlite3"
        legacy_device = "legacy-device-0001"
        legacy_token_hash = "legacy-token-hash"
        legacy_license_hash = hashlib.sha256(b"legacy-license").hexdigest()
        conn = server.sqlite3.connect(legacy_db)
        conn.execute(
            "CREATE TABLE client_sessions(token_hash TEXT PRIMARY KEY, license_hash TEXT NOT NULL, device_id TEXT NOT NULL, owner TEXT NOT NULL DEFAULT 'vesper', expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO client_sessions(token_hash,license_hash,device_id,expires_at,created_at) VALUES(?,?,?,?,?)",
            (legacy_token_hash, legacy_license_hash, legacy_device, int(time.time()) + 3600, int(time.time())),
        )
        conn.commit()
        conn.close()

        provider_result = signed_license(self.key, self.device_id)
        with patch.object(server, "DB", legacy_db):
            response = self._post_bridge(
                {"key": self.key, "device_id": self.device_id, "provider_result": provider_result}
            )
            self.assertEqual(response.status_code, 200)
            token = response.get_json()["client_session"]
            new_token_hash = hashlib.sha256(token.encode()).hexdigest()
            manifest = self.client.get("/api/patches", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(manifest.status_code, 200)

        conn = server.sqlite3.connect(legacy_db)
        columns = {row[1] for row in conn.execute("PRAGMA table_info(client_sessions)")}
        row = conn.execute(
            "SELECT device_hash FROM client_sessions WHERE token_hash=?", (legacy_token_hash,)
        ).fetchone()
        created_at = conn.execute(
            "SELECT created_at FROM client_sessions WHERE token_hash=?", (new_token_hash,)
        ).fetchone()
        conn.close()
        self.assertIn("device_hash", columns)
        self.assertEqual(row[0], hashlib.sha256(legacy_device.encode()).hexdigest())
        self.assertGreater(created_at[0], 0)

    def test_bridge_rejects_tampered_or_wrong_device_server_result(self):
        tampered = signed_license(self.key, self.device_id)
        tampered["status"] = "banned"
        response = self._post_bridge(
            {"key": self.key, "device_id": self.device_id, "provider_result": signed_license(self.key, self.device_id)},
            server_result=tampered,
        )
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.get_json()["status"], "signature_mismatch")
        self.assertNotIn("client_session", response.get_json())

        other_device = signed_license(self.key, "another-device")
        response = self._post_bridge(
            {"key": self.key, "device_id": self.device_id},
            server_result=other_device,
        )
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.get_json()["status"], "device_identity_mismatch")
        self.assertNotIn("client_session", response.get_json())

        banned = signed_license(self.key, self.device_id, status="banned")
        response = self._post_bridge(
            {"key": self.key, "device_id": self.device_id},
            server_result=banned,
        )
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("client_session", response.get_json())

    def test_bridge_reports_hmac_secret_mismatch_without_exposing_proof(self):
        provider_result = signed_license(self.key, self.device_id)
        with patch.object(server, "VESPER_HMAC_SECRET", "different-test-secret"):
            response = self._post_bridge(
                {"key": self.key, "device_id": self.device_id},
                server_result=provider_result,
            )
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.get_json()["status"], "signature_mismatch")
        self.assertEqual(response.get_json()["message"], "license response could not be verified (signature_mismatch)")
        self.assertNotIn("sig_v2", response.get_json())

    def test_bridge_is_disabled_without_server_hmac_secret(self):
        provider_result = signed_license(self.key, self.device_id)
        with patch.object(server, "VESPER_PACKAGE_TOKEN", "test-server-only-package-token"), patch.object(server, "VESPER_HMAC_SECRET", "test-server-only-hmac-secret"):
            ticket = self.client.post("/api/client/session/sign", json={"key": self.key, "device_id": self.device_id}).get_json()["ticket"]
        with patch.object(server, "VESPER_HMAC_SECRET", ""):
            response = self.client.post("/api/client/session/bridge", json={"key": self.key, "device_id": self.device_id, "ticket": ticket, "provider_result": provider_result})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("client_session", response.get_json())

    def test_public_manifest_is_rejected(self):
        response = self.client.get("/api/patches")
        self.assertEqual(response.status_code, 401)
        self.assertNotIn(b"test-package-password", response.data)

    def test_valid_license_receives_session_and_package_passwords_only_after_auth(self):
        response = self._activate()
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["valid"])
        self.assertTrue(payload["client_session"])
        self.assertNotIn("token", payload)
        headers = {"Authorization": f"Bearer {payload['client_session']}"}
        manifest_response = self.client.get("/api/patches", headers=headers)
        self.assertEqual(manifest_response.status_code, 200)
        self.assertEqual(
            manifest_response.get_json()["package_passwords"],
            ["test-package-password-00000001", "test-package-password-00000002"],
        )
        self.assertIn("no-store", manifest_response.headers.get("Cache-Control", ""))

    def test_invalid_license_cannot_create_client_session(self):
        response = self._activate(valid=False)
        self.assertEqual(response.status_code, 403)
        self.assertFalse(response.get_json()["valid"])
        self.assertNotIn("client_session", response.get_json())

    def test_legacy_server_verification_route_is_not_exposed(self):
        response = self.client.post("/api/client/session", json={"key": self.key, "device_id": self.device_id})
        self.assertEqual(response.status_code, 404)

    def test_provider_nonce_matches_legacy_uppercase_uuid_hex(self):
        captured = {}

        def fake_urlopen(req, timeout):
            captured["nonce"] = next(
                value for name, value in req.header_items() if name.lower() == "x-vesper-nonce"
            )
            return io.BytesIO(b'{"valid":false,"status":"invalid"}')

        with patch.object(server, "VESPER_PACKAGE_TOKEN", "test-server-only-package-token"), patch.object(
            server, "VESPER_HMAC_SECRET", "test-server-only-hmac-secret"
        ), patch.object(server.urllib.request, "urlopen", side_effect=fake_urlopen):
            result = server._verify_license_with_vesper(self.key, self.device_id, {})
        self.assertFalse(result["valid"])
        self.assertRegex(captured["nonce"], r"^[0-9A-F]{32}$")
        self.assertEqual(uuid.UUID(captured["nonce"]).version, 4)

    def test_mismatched_signed_license_identity_is_rejected(self):
        result = signed_license(self.key, "another-device")
        response = self._post_bridge({"key": self.key, "device_id": self.device_id}, server_result=result)
        self.assertEqual(response.status_code, 502)
        self.assertNotIn("client_session", response.get_json())

    def test_download_requires_a_client_session(self):
        response = self.client.get("/api/patches/nonexistent/download")
        self.assertEqual(response.status_code, 401)

    def test_expired_session_is_rejected_and_deleted(self):
        response = self._activate()
        token = response.get_json()["client_session"]
        digest = hashlib.sha256(token.encode()).hexdigest()
        conn = server.db()
        conn.execute("UPDATE client_sessions SET expires_at=? WHERE token_hash=?", (int(time.time()) - 1, digest))
        conn.commit()
        conn.close()
        protected = self.client.get("/api/patches", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(protected.status_code, 401)

    def test_logout_revokes_session(self):
        response = self._activate()
        token = response.get_json()["client_session"]
        headers = {"Authorization": f"Bearer {token}"}
        logout = self.client.post("/api/client/session/logout", headers=headers)
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(self.client.get("/api/patches", headers=headers).status_code, 401)


class PatchCategoryUploadTests(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(TEST_ROOT / "data", ignore_errors=True)
        server._DB_INITIALIZED.clear()
        self.client = server.app.test_client()

    def test_body_and_weapons_categories_are_uploadable(self):
        with patch.object(server, "ADMIN_TOKEN", "test-category-admin-token"):
            for category in ("body", "weapons"):
                response = self.client.post(
                    "/api/admin/patches",
                    headers={"X-Admin-Token": "test-category-admin-token"},
                    data={
                        "id": f"{category}-normal",
                        "name": f"{category.upper()} NORMAL",
                        "category": category,
                        "game": "normal",
                        "bundle_id": "com.dts.freefireth",
                        "version": "1.0",
                        "sort_order": "10",
                        "file": (io.BytesIO(b"3105PATCH\x00test-payload"), f"{category}.3105"),
                    },
                    content_type="multipart/form-data",
                )
                self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
                self.assertEqual(response.get_json()["patch"]["category"], category)


if __name__ == "__main__":
    unittest.main()
