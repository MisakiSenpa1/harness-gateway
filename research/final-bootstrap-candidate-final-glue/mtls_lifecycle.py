"""Candidate-Final introspection mTLS credential lifecycle.

This deployment-only module creates and validates one complete private mTLS
generation before publishing it through one atomically replaced ``current.json``
pointer.  It never
reads, logs, returns, or serializes private-key material outside the active
bundle's private files.  A caller receives only bounded, non-secret validity
metadata suitable for the Gateway health projection.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


INTROSPECTION_HOST = "74-222-12-220.sslip.io"
CA_VALIDITY_SECONDS = 366 * 24 * 60 * 60
LEAF_VALIDITY_SECONDS = 90 * 24 * 60 * 60
MAX_CA_VALIDITY_SECONDS = 367 * 24 * 60 * 60
MAX_LEAF_VALIDITY_SECONDS = 91 * 24 * 60 * 60
MIN_START_VALIDITY_SECONDS = 300
EXPIRING_SOON_SECONDS = 7 * 24 * 60 * 60
CLOCK_SKEW_SECONDS = 300
MANIFEST_SCHEMA_VERSION = 1
_GENERATION_RE = re.compile(r"mtls-[0-9]{8}t[0-9]{6}z-[0-9a-f]{8}\Z")


class MTLSLifecycleError(RuntimeError):
    """A deliberately non-sensitive lifecycle validation failure."""


@dataclass(frozen=True, slots=True, repr=False)
class MTLSBundle:
    """One validated generation and its safe health projection."""

    generation: str
    directory: Path
    ca_cert: Path
    server_cert: Path
    server_key: Path
    client_cert: Path
    client_key: Path
    expires_at_epoch: int

    def certificate_environment(self) -> dict[str, str]:
        """Return only the five serving paths after full validation."""

        return {
            "INTROSPECTION_CA_CERT": str(self.ca_cert),
            "INTROSPECTION_CLIENT_CERT": str(self.client_cert),
            "INTROSPECTION_CLIENT_KEY": str(self.client_key),
            "INTROSPECTION_SERVER_CERT": str(self.server_cert),
            "INTROSPECTION_SERVER_KEY": str(self.server_key),
        }

    def health(self, *, now_epoch: int | None = None) -> dict[str, int | str]:
        """Return a bounded non-secret expiry state for ``/healthz``."""

        now = _now_epoch(now_epoch)
        remaining = max(0, min(MAX_CA_VALIDITY_SECONDS, self.expires_at_epoch - now))
        if remaining == 0:
            state = "expired"
        elif remaining <= EXPIRING_SOON_SECONDS:
            state = "expiring_soon"
        else:
            state = "valid"
        return {
            "introspection_mtls_state": state,
            "introspection_mtls_expires_in_seconds": remaining,
        }


def _now_epoch(value: int | None) -> int:
    if value is None:
        return int(time.time())
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise MTLSLifecycleError("mTLS clock is invalid")
    return value


def _private_directory(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        metadata = path.stat()
    except OSError as exc:
        raise MTLSLifecycleError("mTLS storage is unavailable") from exc
    if not stat.S_ISDIR(metadata.st_mode) or (
        os.name != "nt" and metadata.st_mode & 0o077
    ):
        raise MTLSLifecycleError("mTLS storage permissions are invalid")
    return path


def _regular_file(path: Path, *, private: bool) -> None:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise MTLSLifecycleError("mTLS bundle is incomplete") from exc
    if not stat.S_ISREG(metadata.st_mode) or (
        private and os.name != "nt" and metadata.st_mode & 0o077
    ):
        raise MTLSLifecycleError("mTLS bundle file permissions are invalid")


def _read_limited(path: Path, limit: int = 65_536) -> bytes:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise MTLSLifecycleError("mTLS bundle is unavailable") from exc
    if not data or len(data) > limit:
        raise MTLSLifecycleError("mTLS bundle data is invalid")
    return data


def _certificate(path: Path) -> x509.Certificate:
    _regular_file(path, private=False)
    try:
        return x509.load_pem_x509_certificate(_read_limited(path))
    except ValueError as exc:
        raise MTLSLifecycleError("mTLS certificate is malformed") from exc


def _private_key(path: Path) -> rsa.RSAPrivateKey:
    _regular_file(path, private=True)
    try:
        key = serialization.load_pem_private_key(_read_limited(path), password=None)
    except (TypeError, ValueError) as exc:
        raise MTLSLifecycleError("mTLS private key is malformed") from exc
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise MTLSLifecycleError("mTLS private key type is invalid")
    return key


def _extension(certificate: x509.Certificate, extension_type: type[Any]) -> Any:
    try:
        return certificate.extensions.get_extension_for_class(extension_type).value
    except x509.ExtensionNotFound as exc:
        raise MTLSLifecycleError("mTLS certificate extension is missing") from exc


def _certificate_time(
    certificate: x509.Certificate,
    *,
    now: datetime,
    maximum_lifetime_seconds: int,
) -> int:
    not_before = certificate.not_valid_before_utc
    not_after = certificate.not_valid_after_utc
    if (
        not_before > now + timedelta(seconds=CLOCK_SKEW_SECONDS)
        or not_after <= now + timedelta(seconds=MIN_START_VALIDITY_SECONDS)
        or not_after <= not_before
        or (not_after - not_before).total_seconds() > maximum_lifetime_seconds
    ):
        raise MTLSLifecycleError("mTLS certificate lifetime is invalid")
    return int(not_after.timestamp())


def _same_public_key(certificate: x509.Certificate, key: rsa.RSAPrivateKey) -> bool:
    certificate_public = certificate.public_key()
    if not isinstance(certificate_public, rsa.RSAPublicKey) or certificate_public.key_size < 2048:
        return False
    return certificate_public.public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    ) == key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _verify_signature(certificate: x509.Certificate, issuer: x509.Certificate) -> None:
    issuer_key = issuer.public_key()
    if not isinstance(issuer_key, rsa.RSAPublicKey) or issuer_key.key_size < 2048:
        raise MTLSLifecycleError("mTLS issuer key is invalid")
    try:
        issuer_key.verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            padding.PKCS1v15(),
            certificate.signature_hash_algorithm,
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise MTLSLifecycleError("mTLS certificate chain is invalid") from exc


def _assert_ca(certificate: x509.Certificate, key: rsa.RSAPrivateKey) -> None:
    constraints = _extension(certificate, x509.BasicConstraints)
    usage = _extension(certificate, x509.KeyUsage)
    if (
        not constraints.ca
        or constraints.path_length != 0
        or not usage.key_cert_sign
        or not usage.crl_sign
        or certificate.issuer != certificate.subject
        or not _same_public_key(certificate, key)
    ):
        raise MTLSLifecycleError("mTLS CA certificate is invalid")
    _verify_signature(certificate, certificate)


def _assert_leaf(
    certificate: x509.Certificate,
    key: rsa.RSAPrivateKey,
    ca_certificate: x509.Certificate,
    *,
    purpose: x509.ObjectIdentifier,
    hostname: str | None,
) -> None:
    constraints = _extension(certificate, x509.BasicConstraints)
    usage = _extension(certificate, x509.KeyUsage)
    extended_usage = _extension(certificate, x509.ExtendedKeyUsage)
    if (
        constraints.ca
        or not usage.digital_signature
        or not usage.key_encipherment
        or tuple(extended_usage) != (purpose,)
        or certificate.issuer != ca_certificate.subject
        or not _same_public_key(certificate, key)
    ):
        raise MTLSLifecycleError("mTLS leaf certificate is invalid")
    if hostname is not None:
        names = _extension(certificate, x509.SubjectAlternativeName).get_values_for_type(
            x509.DNSName
        )
        if names != [hostname]:
            raise MTLSLifecycleError("mTLS server hostname is invalid")
    try:
        authority_key = _extension(certificate, x509.AuthorityKeyIdentifier).key_identifier
        subject_key = _extension(ca_certificate, x509.SubjectKeyIdentifier).digest
    except MTLSLifecycleError:
        raise
    if authority_key != subject_key:
        raise MTLSLifecycleError("mTLS certificate authority binding is invalid")
    _verify_signature(certificate, ca_certificate)


def _manifest(path: Path) -> dict[str, object]:
    _regular_file(path, private=False)
    try:
        raw = _read_limited(path, 4096)
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise MTLSLifecycleError("mTLS generation manifest is invalid") from exc
    if not isinstance(value, dict) or set(value) != {
        "certificate_sha256",
        "generation",
        "not_after_epoch",
        "schema_version",
    }:
        raise MTLSLifecycleError("mTLS generation manifest is invalid")
    return value


def _certificate_sha256(path: Path) -> str:
    return hashlib.sha256(_read_limited(path)).hexdigest()


def validate_bundle(
    directory: Path,
    *,
    expected_host: str = INTROSPECTION_HOST,
    now_epoch: int | None = None,
) -> MTLSBundle:
    """Validate one complete generation without exposing its credential data."""

    now = datetime.fromtimestamp(_now_epoch(now_epoch), timezone.utc)
    try:
        resolved = directory.resolve(strict=True)
        metadata = resolved.stat()
    except OSError as exc:
        raise MTLSLifecycleError("mTLS generation is unavailable") from exc
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or (os.name != "nt" and metadata.st_mode & 0o077)
        or _GENERATION_RE.fullmatch(resolved.name) is None
    ):
        raise MTLSLifecycleError("mTLS generation is invalid")
    ca_certificate = _certificate(resolved / "ca.pem")
    server_certificate = _certificate(resolved / "server.pem")
    client_certificate = _certificate(resolved / "client.pem")
    ca_key = _private_key(resolved / "ca.key")
    server_key = _private_key(resolved / "server.key")
    client_key = _private_key(resolved / "client.key")
    expiries = (
        _certificate_time(
            ca_certificate, now=now, maximum_lifetime_seconds=MAX_CA_VALIDITY_SECONDS
        ),
        _certificate_time(
            server_certificate, now=now, maximum_lifetime_seconds=MAX_LEAF_VALIDITY_SECONDS
        ),
        _certificate_time(
            client_certificate, now=now, maximum_lifetime_seconds=MAX_LEAF_VALIDITY_SECONDS
        ),
    )
    _assert_ca(ca_certificate, ca_key)
    _assert_leaf(
        server_certificate,
        server_key,
        ca_certificate,
        purpose=ExtendedKeyUsageOID.SERVER_AUTH,
        hostname=expected_host,
    )
    _assert_leaf(
        client_certificate,
        client_key,
        ca_certificate,
        purpose=ExtendedKeyUsageOID.CLIENT_AUTH,
        hostname=None,
    )
    manifest = _manifest(resolved / "manifest.json")
    expected_hashes = {
        "ca.pem": _certificate_sha256(resolved / "ca.pem"),
        "server.pem": _certificate_sha256(resolved / "server.pem"),
        "client.pem": _certificate_sha256(resolved / "client.pem"),
    }
    if (
        manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION
        or manifest.get("generation") != resolved.name
        or manifest.get("certificate_sha256") != expected_hashes
        or manifest.get("not_after_epoch") != min(expiries)
    ):
        raise MTLSLifecycleError("mTLS generation binding is invalid")
    return MTLSBundle(
        generation=resolved.name,
        directory=resolved,
        ca_cert=resolved / "ca.pem",
        server_cert=resolved / "server.pem",
        server_key=resolved / "server.key",
        client_cert=resolved / "client.pem",
        client_key=resolved / "client.key",
        expires_at_epoch=min(expiries),
    )


def active_bundle(
    root: Path,
    *,
    expected_host: str = INTROSPECTION_HOST,
    now_epoch: int | None = None,
) -> MTLSBundle:
    """Resolve and validate only the atomically selected active generation."""

    try:
        resolved_root = root.resolve(strict=True)
        generations = (resolved_root / "generations").resolve(strict=True)
        pointer = _manifest_pointer(resolved_root / "current.json")
        generation = pointer.get("generation")
        if not isinstance(generation, str) or _GENERATION_RE.fullmatch(generation) is None:
            raise MTLSLifecycleError("mTLS active generation is unavailable")
        selected = (generations / generation).resolve(strict=True)
    except MTLSLifecycleError:
        raise
    except OSError as exc:
        raise MTLSLifecycleError("mTLS active generation is unavailable") from exc
    if selected.parent != generations:
        raise MTLSLifecycleError("mTLS active generation is invalid")
    return validate_bundle(selected, expected_host=expected_host, now_epoch=now_epoch)


def _write_bytes(path: Path, data: bytes, mode: int) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        total = 0
        while total < len(data):
            total += os.write(descriptor, data[total:])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(path, mode)


def _pem_private_key(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _pem_certificate(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(Encoding.PEM)


def _ca_usage() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=False,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )


def _leaf_usage() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=True,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


def _certificate_builder(
    *,
    subject: x509.Name,
    issuer: x509.Name,
    public_key: rsa.RSAPublicKey,
    not_before: datetime,
    not_after: datetime,
) -> x509.CertificateBuilder:
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )


def _generate_bundle(
    directory: Path,
    *,
    generation: str,
    now: datetime,
    ca_validity_seconds: int = CA_VALIDITY_SECONDS,
    server_validity_seconds: int = LEAF_VALIDITY_SECONDS,
    client_validity_seconds: int = LEAF_VALIDITY_SECONDS,
    server_hostname: str = INTROSPECTION_HOST,
    server_purpose: x509.ObjectIdentifier = ExtendedKeyUsageOID.SERVER_AUTH,
    client_purpose: x509.ObjectIdentifier = ExtendedKeyUsageOID.CLIENT_AUTH,
    server_purposes: tuple[x509.ObjectIdentifier, ...] | None = None,
    client_purposes: tuple[x509.ObjectIdentifier, ...] | None = None,
) -> None:
    """Write one complete private staging generation; callers validate it."""

    if _GENERATION_RE.fullmatch(generation) is None or directory.exists():
        raise MTLSLifecycleError("mTLS generation request is invalid")
    directory.mkdir(mode=0o700, parents=False)
    not_before = now.replace(microsecond=0) - timedelta(seconds=60)
    ca_not_after = not_before + timedelta(seconds=ca_validity_seconds)
    server_not_after = not_before + timedelta(seconds=server_validity_seconds)
    client_not_after = not_before + timedelta(seconds=client_validity_seconds)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    selected_server_purposes = (server_purpose,) if server_purposes is None else server_purposes
    selected_client_purposes = (client_purpose,) if client_purposes is None else client_purposes
    if not selected_server_purposes or not selected_client_purposes:
        raise MTLSLifecycleError("mTLS generation request is invalid")
    ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Harness Gateway Final Introspection CA")])
    ca_certificate = (
        _certificate_builder(
            subject=ca_subject,
            issuer=ca_subject,
            public_key=ca_key.public_key(),
            not_before=not_before,
            not_after=ca_not_after,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_ca_usage(), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    authority_key = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
    server_certificate = (
        _certificate_builder(
            subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, server_hostname)]),
            issuer=ca_subject,
            public_key=server_key.public_key(),
            not_before=not_before,
            not_after=server_not_after,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_leaf_usage(), critical=True)
        .add_extension(x509.ExtendedKeyUsage(selected_server_purposes), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(server_hostname)]), critical=False)
        .add_extension(authority_key, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    client_certificate = (
        _certificate_builder(
            subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "harness-gateway-final-client")]),
            issuer=ca_subject,
            public_key=client_key.public_key(),
            not_before=not_before,
            not_after=client_not_after,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_leaf_usage(), critical=True)
        .add_extension(x509.ExtendedKeyUsage(selected_client_purposes), critical=False)
        .add_extension(authority_key, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write_bytes(directory / "ca.key", _pem_private_key(ca_key), 0o600)
    _write_bytes(directory / "server.key", _pem_private_key(server_key), 0o600)
    _write_bytes(directory / "client.key", _pem_private_key(client_key), 0o600)
    _write_bytes(directory / "ca.pem", _pem_certificate(ca_certificate), 0o644)
    _write_bytes(directory / "server.pem", _pem_certificate(server_certificate), 0o644)
    _write_bytes(directory / "client.pem", _pem_certificate(client_certificate), 0o644)
    manifest = {
        "certificate_sha256": {
            "ca.pem": _certificate_sha256(directory / "ca.pem"),
            "server.pem": _certificate_sha256(directory / "server.pem"),
            "client.pem": _certificate_sha256(directory / "client.pem"),
        },
        "generation": generation,
        "not_after_epoch": min(
            int(ca_not_after.timestamp()),
            int(server_not_after.timestamp()),
            int(client_not_after.timestamp()),
        ),
        "schema_version": MANIFEST_SCHEMA_VERSION,
    }
    _write_bytes(
        directory / "manifest.json",
        (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"),
        0o644,
    )


def _generation_name(now: datetime) -> str:
    return "mtls-" + now.strftime("%Y%m%dt%H%M%Sz").lower() + "-" + secrets.token_hex(4)


def _manifest_pointer(path: Path) -> dict[str, object]:
    _regular_file(path, private=False)
    try:
        value = json.loads(_read_limited(path, 512).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise MTLSLifecycleError("mTLS active generation is invalid") from exc
    if not isinstance(value, dict) or set(value) != {"generation"}:
        raise MTLSLifecycleError("mTLS active generation is invalid")
    return value


def _activate(root: Path, generation_directory: Path) -> None:
    try:
        temporary = root / (".current-" + secrets.token_hex(8))
        _write_bytes(
            temporary,
            (
                json.dumps(
                    {"generation": generation_directory.name},
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("utf-8"),
            0o644,
        )
        os.replace(temporary, root / "current.json")
    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise MTLSLifecycleError("mTLS generation activation failed") from exc


def rotate_bundle(
    root: Path, *, expected_host: str = INTROSPECTION_HOST, now_epoch: int | None = None
) -> MTLSBundle:
    """Stage, validate, and atomically publish a fresh full mTLS generation."""

    now = datetime.fromtimestamp(_now_epoch(now_epoch), timezone.utc)
    root = _private_directory(root)
    generations = _private_directory(root / "generations")
    staging = _private_directory(root / ".staging")
    generation = _generation_name(now)
    staged = staging / generation
    final = generations / generation
    try:
        _generate_bundle(staged, generation=generation, now=now)
        validate_bundle(staged, expected_host=expected_host, now_epoch=_now_epoch(now_epoch))
        os.replace(staged, final)
        _activate(root, final)
        return active_bundle(root, expected_host=expected_host, now_epoch=_now_epoch(now_epoch))
    except MTLSLifecycleError:
        if staged.exists():
            shutil.rmtree(staged, ignore_errors=True)
        raise
    except (OSError, ValueError) as exc:
        if staged.exists():
            shutil.rmtree(staged, ignore_errors=True)
        raise MTLSLifecycleError("mTLS rotation failed") from exc


def restore_generation(
    root: Path,
    generation: str,
    *,
    expected_host: str = INTROSPECTION_HOST,
    now_epoch: int | None = None,
) -> MTLSBundle:
    """Atomically restore one still-valid prior generation after a failed restart."""

    if _GENERATION_RE.fullmatch(generation) is None:
        raise MTLSLifecycleError("mTLS rollback generation is invalid")
    resolved_root = root.resolve(strict=True)
    selected = resolved_root / "generations" / generation
    bundle = validate_bundle(selected, expected_host=expected_host, now_epoch=now_epoch)
    _activate(resolved_root, bundle.directory)
    return active_bundle(resolved_root, expected_host=expected_host, now_epoch=now_epoch)


__all__ = [
    "CA_VALIDITY_SECONDS",
    "EXPIRING_SOON_SECONDS",
    "INTROSPECTION_HOST",
    "LEAF_VALIDITY_SECONDS",
    "MIN_START_VALIDITY_SECONDS",
    "MTLSBundle",
    "MTLSLifecycleError",
    "active_bundle",
    "restore_generation",
    "rotate_bundle",
    "validate_bundle",
]
