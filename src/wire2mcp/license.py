"""Offline-verifiable Ed25519 license system for wire2mcp Pro.

Zero telemetry: tokens verify locally against an embedded Ed25519 public key.
Only the public key lives in this repository. Generate a production keypair on
the license server with ``node store/scripts/keygen.mjs`` and replace
``DEFAULT_PUBLIC_KEY_B64`` (or set ``WIRE2MCP_LICENSE_PUBLIC_KEY``) before
cutting a release.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import os
import stat
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import httpx

STORE_URL = "https://br.acity.me/store/wire2mcp"
DEFAULT_LICENSE_API = "https://br.acity.me/store/wire2mcp"
TOKEN_PREFIX = "w2m_pro_"
PRODUCT_ID = "wire2mcp-pro"
FREE_BUNDLE_MAX_ENDPOINTS = 2
FREE_SPEC_PREVIEW_ENDPOINTS = 1

# Production operator: replace with WIRE2MCP_ED25519_PUBLIC_KEY output from
# `node store/scripts/keygen.mjs`. Never commit any private key.
DEFAULT_PUBLIC_KEY_B64 = "8yW5Np6njo8j0eZZTn4uFtqS-wYV4XTqDtfIChJEw3w"

VALID_TIERS = frozenset({"indie", "team"})

PRO_FEATURES: tuple[tuple[str, str], ...] = (
    (
        "export-spec",
        "Full multi-endpoint OpenAPI 3.1, Postman v2.1, and pytest contract test generator",
    ),
    (
        "bundle",
        "Unlimited-endpoint MCP server builder with Dockerfile, mcp-config.json, and OpenAPI bundle",
    ),
)

LicenseSource = Literal["env", "file", "inline"]


class LicenseError(ValueError):
    """Raised when a license token or code is invalid, tampered, expired, or unusable."""


@dataclass(frozen=True)
class LicenseInfo:
    """Verified wire2mcp Pro license metadata."""

    token: str
    product: str
    tier: Literal["indie", "team"]
    seats: int
    license_id: str
    issued_at: int
    expires_at: int | None
    source: LicenseSource = "inline"

    @property
    def edition_label(self) -> str:
        return "Pro Team" if self.tier == "team" else "Pro Indie"


def encode_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_b64url(text: str) -> bytes:
    if not text or any(ch.isspace() for ch in text):
        raise LicenseError("Invalid base64url segment in license token")
    padding = "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode((text + padding).encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise LicenseError("Malformed base64url data in license token") from exc


def signing_message(payload_b64: str) -> bytes:
    """Canonical bytes signed by Ed25519 in both Node and Python."""
    return f"{TOKEN_PREFIX}{payload_b64}".encode("ascii")


def _import_ed25519() -> tuple[Any, Any, Any]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover - cryptography is a main dependency
        raise LicenseError(
            "Ed25519 verification requires the 'cryptography' package. "
            "Install it with: uv add cryptography"
        ) from exc
    return Ed25519PublicKey, serialization, InvalidSignature


def load_public_key(raw: str | bytes | None = None) -> Any:
    """Load an Ed25519 public key from PEM, SPKI DER, or raw 32-byte base64url/base64."""
    ed25519_pub_cls, serialization, _ = _import_ed25519()

    key_input: str | bytes
    if raw is not None:
        key_input = raw
    else:
        env_key = os.environ.get("WIRE2MCP_LICENSE_PUBLIC_KEY", "").strip()
        key_input = env_key if env_key else DEFAULT_PUBLIC_KEY_B64

    if isinstance(key_input, bytes):
        if key_input.startswith(b"-----BEGIN"):
            loaded = serialization.load_pem_public_key(key_input)
        elif len(key_input) == 32:
            return ed25519_pub_cls.from_public_bytes(key_input)
        else:
            loaded = serialization.load_der_public_key(key_input)
        if not isinstance(loaded, ed25519_pub_cls):
            raise LicenseError("Configured public key is not an Ed25519 key")
        return loaded

    text = key_input.strip().replace("\\n", "\n")
    if not text:
        raise LicenseError("License public key is empty")
    if text.startswith("-----BEGIN"):
        try:
            loaded = serialization.load_pem_public_key(text.encode("utf-8"))
        except Exception as exc:
            raise LicenseError("Failed to parse Ed25519 PEM public key") from exc
        if not isinstance(loaded, ed25519_pub_cls):
            raise LicenseError("Configured public key is not an Ed25519 key")
        return loaded

    raw_bytes = decode_b64url(text)
    if len(raw_bytes) == 32:
        return ed25519_pub_cls.from_public_bytes(raw_bytes)
    try:
        loaded = serialization.load_der_public_key(raw_bytes)
    except Exception as exc:
        raise LicenseError(
            "License public key must be PEM, SPKI DER, or raw 32-byte base64url"
        ) from exc
    if not isinstance(loaded, ed25519_pub_cls):
        raise LicenseError("Configured public key is not an Ed25519 key")
    return loaded


def sign_license_token(payload: dict[str, Any], private_key: Any) -> str:
    """Sign a license payload dict with an Ed25519PrivateKey (helper for tests/tooling)."""
    _validate_payload(payload)
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = encode_b64url(payload_bytes)
    sig = private_key.sign(signing_message(payload_b64))
    return f"{TOKEN_PREFIX}{payload_b64}.{encode_b64url(sig)}"


def _validate_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise LicenseError("License payload must be a JSON object")
    if payload.get("product") != PRODUCT_ID:
        raise LicenseError(f"License is not valid for product '{PRODUCT_ID}'")
    tier = payload.get("tier")
    if not isinstance(tier, str) or tier not in VALID_TIERS:
        raise LicenseError("License payload has invalid tier (expected 'indie' or 'team')")
    seats = payload.get("seats")
    if isinstance(seats, bool) or not isinstance(seats, int) or seats < 1:
        raise LicenseError("License payload has invalid seat count")
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise LicenseError("License payload is missing subject / license ID ('sub')")
    iat = payload.get("iat")
    if isinstance(iat, bool) or not isinstance(iat, int) or iat < 0:
        raise LicenseError("License payload has invalid issued-at timestamp ('iat')")
    exp = payload.get("exp")
    if exp is not None:
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            raise LicenseError("License payload has invalid expiration timestamp ('exp')")
        if time.time() >= float(exp):
            raise LicenseError("License token has expired")
    return payload


def verify_license_token(
    token: str,
    public_key: str | bytes | None = None,
    *,
    source: LicenseSource = "inline",
) -> LicenseInfo:
    """Verify an offline ``w2m_pro_<payload>.<sig>`` Ed25519 license token."""
    cleaned = token.strip()
    if not cleaned.startswith(TOKEN_PREFIX):
        raise LicenseError(f"License token must start with '{TOKEN_PREFIX}'")

    body = cleaned[len(TOKEN_PREFIX) :]
    parts = body.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise LicenseError(
            "Malformed license token (expected w2m_pro_<payload>.<signature>)"
        )
    payload_b64, sig_b64 = parts

    _, _, invalid_sig_cls = _import_ed25519()
    key = load_public_key(public_key)
    sig_bytes = decode_b64url(sig_b64)
    if len(sig_bytes) != 64:
        raise LicenseError("Invalid Ed25519 signature length")

    try:
        key.verify(sig_bytes, signing_message(payload_b64))
    except invalid_sig_cls as exc:
        raise LicenseError("License signature verification failed (token tampered or wrong key)") from exc

    payload_bytes = decode_b64url(payload_b64)
    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LicenseError("License payload is not valid UTF-8 JSON") from exc

    validated = _validate_payload(payload)
    tier: Literal["indie", "team"] = "team" if validated["tier"] == "team" else "indie"
    exp = validated.get("exp")
    return LicenseInfo(
        token=cleaned,
        product=str(validated["product"]),
        tier=tier,
        seats=int(validated["seats"]),
        license_id=str(validated["sub"]).strip(),
        issued_at=int(validated["iat"]),
        expires_at=int(exp) if exp is not None else None,
        source=source,
    )


def license_file_path() -> Path:
    override = os.environ.get("WIRE2MCP_LICENSE_FILE", "").strip()
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "wire2mcp" / "license.json"


def resolve_license() -> tuple[LicenseInfo | None, str | None]:
    """Return ``(LicenseInfo, None)`` if valid, ``(None, error)`` if invalid, or ``(None, None)``."""
    env_token = os.environ.get("WIRE2MCP_LICENSE", "").strip()
    if env_token:
        try:
            return verify_license_token(env_token, source="env"), None
        except LicenseError as exc:
            return None, f"WIRE2MCP_LICENSE invalid: {exc}"

    path = license_file_path()
    if not path.exists():
        return None, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"Failed to read {path}: {exc}"
    if not isinstance(data, dict) or not isinstance(data.get("token"), str):
        return None, f"Malformed license file: {path}"
    try:
        return verify_license_token(data["token"], source="file"), None
    except LicenseError as exc:
        return None, f"Stored license in {path} is invalid: {exc}"


def current_license() -> LicenseInfo | None:
    info, _err = resolve_license()
    return info


def is_pro() -> bool:
    return current_license() is not None


def save_license_token(token: str, *, code: str | None = None) -> Path:
    """Verify ``token`` offline and persist it to the config license file with mode 0600."""
    info = verify_license_token(token, source="file")
    path = license_file_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        path.parent.chmod(stat.S_IRWXU)

    record: dict[str, Any] = {
        "token": info.token,
        "activated_at": int(time.time()),
    }
    if code:
        record["code"] = code.strip()
    payload = json.dumps(record, indent=2) + "\n"

    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".license-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(tmp_path, path)
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return path


def remove_license_file() -> bool:
    path = license_file_path()
    if not path.exists():
        return False
    path.unlink()
    return True


def _exchange_endpoint(api_url: str | None = None) -> str:
    raw = (api_url or os.environ.get("WIRE2MCP_LICENSE_API", "") or DEFAULT_LICENSE_API).strip()
    cleaned = raw.rstrip("/")
    if cleaned.endswith("/api/license/exchange"):
        return cleaned
    return f"{cleaned}/api/license/exchange"


def exchange_license_code(
    code: str,
    api_url: str | None = None,
    *,
    timeout: float = 15.0,
) -> str:
    """Exchange a short order/license code (e.g. ``W2M-...``) for an offline Ed25519 token."""
    cleaned_code = code.strip()
    if not cleaned_code:
        raise LicenseError("License code cannot be empty")
    endpoint = _exchange_endpoint(api_url)
    try:
        response = httpx.post(
            endpoint,
            json={"code": cleaned_code},
            timeout=timeout,
            headers={"accept": "application/json"},
        )
    except httpx.HTTPError as exc:
        raise LicenseError(f"Could not reach license server at {endpoint}: {exc}") from exc

    try:
        body = response.json()
    except ValueError as exc:
        raise LicenseError(
            f"License server returned non-JSON response (HTTP {response.status_code})"
        ) from exc

    if response.status_code >= 400:
        detail = ""
        if isinstance(body, dict):
            detail = str(body.get("message") or body.get("error") or "")
        raise LicenseError(
            detail or f"License code exchange failed (HTTP {response.status_code})"
        )

    token = body.get("token") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token.strip():
        raise LicenseError("License server response did not include a signed token")

    # Verify offline before accepting any token from the network.
    info = verify_license_token(token, source="inline")
    return info.token


def upgrade_message(feature: str, detail: str) -> str:
    """Human-readable Community-to-Pro upgrade prompt."""
    return (
        f"wire2mcp Pro required for {feature}.\n"
        f"{detail}\n"
        f"Get a lifetime license ($39 Indie / $99 Team 5-seat) at:\n"
        f"  {STORE_URL}\n"
        f"Then activate offline with:\n"
        f"  wire2mcp auth activate <w2m_pro_... or W2M-...>"
    )
