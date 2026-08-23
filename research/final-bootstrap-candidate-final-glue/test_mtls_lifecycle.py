"""Focused, offline Candidate-Final mTLS lifecycle regressions."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock


HERE = Path(__file__).resolve().parent
MODULE_PATH = HERE / "mtls_lifecycle.py"


def _load_module() -> object:
    name = "candidate_final_mtls_lifecycle_test_module"
    prior = sys.modules.pop(name, None)
    try:
        spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
        if spec is None or spec.loader is None:
            raise RuntimeError("mTLS lifecycle module is unavailable")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        if prior is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = prior


class MTLSLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = _load_module()

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "candidate-final-mtls"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _staged(
        self,
        *,
        when: datetime | None = None,
        ca_validity_seconds: int | None = None,
        server_validity_seconds: int | None = None,
        client_validity_seconds: int | None = None,
        server_hostname: str | None = None,
        server_purpose: object | None = None,
        client_purpose: object | None = None,
        server_purposes: tuple[object, ...] | None = None,
        client_purposes: tuple[object, ...] | None = None,
    ) -> Path:
        now = when or datetime.now(timezone.utc)
        staging = self.root / ".staging"
        staging.mkdir(parents=True, mode=0o700, exist_ok=True)
        generation = self.module._generation_name(now)
        destination = staging / generation
        kwargs: dict[str, object] = {"generation": generation, "now": now}
        if ca_validity_seconds is not None:
            kwargs["ca_validity_seconds"] = ca_validity_seconds
        if server_validity_seconds is not None:
            kwargs["server_validity_seconds"] = server_validity_seconds
        if client_validity_seconds is not None:
            kwargs["client_validity_seconds"] = client_validity_seconds
        if server_hostname is not None:
            kwargs["server_hostname"] = server_hostname
        if server_purpose is not None:
            kwargs["server_purpose"] = server_purpose
        if client_purpose is not None:
            kwargs["client_purpose"] = client_purpose
        if server_purposes is not None:
            kwargs["server_purposes"] = server_purposes
        if client_purposes is not None:
            kwargs["client_purposes"] = client_purposes
        self.module._generate_bundle(destination, **kwargs)
        return destination

    def test_valid_generation_is_private_active_and_health_safe(self) -> None:
        bundle = self.module.rotate_bundle(self.root)
        active = self.module.active_bundle(self.root)

        self.assertEqual(bundle.generation, active.generation)
        self.assertEqual("valid", active.health()["introspection_mtls_state"])
        self.assertGreater(active.health()["introspection_mtls_expires_in_seconds"], 0)
        self.assertEqual(
            {
                "INTROSPECTION_CA_CERT",
                "INTROSPECTION_CLIENT_CERT",
                "INTROSPECTION_CLIENT_KEY",
                "INTROSPECTION_SERVER_CERT",
                "INTROSPECTION_SERVER_KEY",
            },
            set(active.certificate_environment()),
        )
        pointer = json.loads((self.root / "current.json").read_text(encoding="utf-8"))
        self.assertEqual({"generation": active.generation}, pointer)
        if sys.platform != "win32":
            self.assertEqual(0o700, (active.directory.stat().st_mode & 0o777))
            for name in ("ca.key", "server.key", "client.key"):
                self.assertEqual(0o600, ((active.directory / name).stat().st_mode & 0o777))

    def test_expired_ca_server_and_client_are_each_rejected(self) -> None:
        now = datetime.now(timezone.utc) - timedelta(days=2)
        cases = (
            {"ca_validity_seconds": 3600},
            {"server_validity_seconds": 3600},
            {"client_validity_seconds": 3600},
        )
        for index, kwargs in enumerate(cases):
            with self.subTest(index=index):
                destination = self._staged(when=now + timedelta(minutes=index), **kwargs)
                with self.assertRaises(self.module.MTLSLifecycleError):
                    self.module.validate_bundle(destination)

    def test_expiry_soon_is_visible_without_certificate_or_path_material(self) -> None:
        destination = self._staged(client_validity_seconds=3600)
        bundle = self.module.validate_bundle(destination)
        health = bundle.health()

        self.assertEqual(
            {
                "introspection_mtls_state": "expiring_soon",
                "introspection_mtls_expires_in_seconds": health[
                    "introspection_mtls_expires_in_seconds"
                ],
            },
            health,
        )
        self.assertIsInstance(health["introspection_mtls_expires_in_seconds"], int)
        self.assertNotIn("key", " ".join(health).lower())
        self.assertNotIn(str(destination), json.dumps(health))

    def test_mixed_generation_and_key_mismatch_are_rejected(self) -> None:
        first = self.module.rotate_bundle(self.root)
        second = self.module.rotate_bundle(self.root)
        (first.directory / "server.pem").write_bytes(
            (second.directory / "server.pem").read_bytes()
        )
        with self.assertRaises(self.module.MTLSLifecycleError):
            self.module.validate_bundle(first.directory)

        valid = self._staged()
        (valid / "client.key").write_bytes((valid / "server.key").read_bytes())
        with self.assertRaises(self.module.MTLSLifecycleError):
            self.module.validate_bundle(valid)

    def test_hostname_and_exact_leaf_eku_are_required(self) -> None:
        invalid = (
            {"server_hostname": "wrong.example.test"},
            {"server_purpose": self.module.ExtendedKeyUsageOID.CLIENT_AUTH},
            {"client_purpose": self.module.ExtendedKeyUsageOID.SERVER_AUTH},
            {
                "server_purposes": (
                    self.module.ExtendedKeyUsageOID.SERVER_AUTH,
                    self.module.ExtendedKeyUsageOID.CLIENT_AUTH,
                )
            },
            {
                "client_purposes": (
                    self.module.ExtendedKeyUsageOID.CLIENT_AUTH,
                    self.module.ExtendedKeyUsageOID.SERVER_AUTH,
                )
            },
        )
        for index, kwargs in enumerate(invalid):
            with self.subTest(index=index):
                destination = self._staged(**kwargs)
                with self.assertRaises(self.module.MTLSLifecycleError):
                    self.module.validate_bundle(destination)

    def test_failed_rotation_leaves_active_pointer_and_external_contract_bytes_unchanged(self) -> None:
        before = self.module.rotate_bundle(self.root)
        authority = Path(self.temporary.name) / "authority.sqlite3"
        oauth_contract = Path(self.temporary.name) / "oauth-scopes.json"
        authority.write_bytes(b"authority-state-unchanged")
        oauth_contract.write_bytes(b'["coding.read","harness.read"]')
        external_before = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (authority, oauth_contract)
        }
        with mock.patch.object(
            self.module,
            "_generate_bundle",
            side_effect=self.module.MTLSLifecycleError("fixture failure"),
        ):
            with self.assertRaises(self.module.MTLSLifecycleError):
                self.module.rotate_bundle(self.root)

        after = self.module.active_bundle(self.root)
        external_after = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (authority, oauth_contract)
        }
        self.assertEqual(before.generation, after.generation)
        self.assertEqual(external_before, external_after)

    def _serve_once(self, bundle: object) -> tuple[int, threading.Thread, list[str]]:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = int(listener.getsockname()[1])
        result: list[str] = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(
            certfile=str(bundle.server_cert), keyfile=str(bundle.server_key)
        )
        context.load_verify_locations(cafile=str(bundle.ca_cert))
        context.verify_mode = ssl.CERT_REQUIRED

        def serve() -> None:
            try:
                connection, _address = listener.accept()
                with connection:
                    with context.wrap_socket(connection, server_side=True) as secured:
                        secured.recv(1024)
                        secured.sendall(b'{"active":false}')
                        result.append("accepted")
            except ssl.SSLError:
                result.append("rejected")
            finally:
                listener.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return port, thread, result

    def _request_once(
        self, bundle: object, port: int, *, include_client: bool, wrong: object | None = None
    ) -> bytes:
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(bundle.ca_cert))
        context.check_hostname = True
        if include_client:
            identity = bundle if wrong is None else wrong
            context.load_cert_chain(
                certfile=str(identity.client_cert), keyfile=str(identity.client_key)
            )
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=self.module.INTROSPECTION_HOST) as secured:
                secured.sendall(b"POST /introspect HTTP/1.0\r\nContent-Length: 20\r\n\r\ntoken=random-invalid")
                return secured.recv(1024)

    def test_real_mtls_accepts_valid_client_and_rejects_missing_or_wrong_client(self) -> None:
        bundle = self.module.rotate_bundle(self.root)
        port, thread, result = self._serve_once(bundle)
        self.assertIn(b'{"active":false}', self._request_once(bundle, port, include_client=True))
        thread.join(timeout=5)
        self.assertEqual(["accepted"], result)

        port, thread, result = self._serve_once(bundle)
        try:
            missing_result = self._request_once(bundle, port, include_client=False)
        except (ssl.SSLError, OSError):
            missing_result = b""
        self.assertEqual(b"", missing_result)
        thread.join(timeout=5)
        self.assertEqual(["rejected"], result)

        other = self.module.rotate_bundle(Path(self.temporary.name) / "other-mtls")
        port, thread, result = self._serve_once(bundle)
        try:
            wrong_result = self._request_once(bundle, port, include_client=True, wrong=other)
        except (ssl.SSLError, OSError):
            wrong_result = b""
        self.assertEqual(b"", wrong_result)
        thread.join(timeout=5)
        self.assertEqual(["rejected"], result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
