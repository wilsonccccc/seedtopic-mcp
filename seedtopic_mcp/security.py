"""Security validation and secret redaction primitives for SeedTopic MCP."""
from __future__ import annotations

import os
import re
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

DEFAULT_BASE_DOMAIN = "seedtopic.com"
DEFAULT_BASE_URL = "https://" + DEFAULT_BASE_DOMAIN
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_.:+/=-]{4,}")
_AUTH_HEADER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;\"']+")
_TOKEN_PREFIX_RE = re.compile(r"\b(?:st_live_|st_test_|mr_live_)[A-Za-z0-9_-]{8,}")
_HOST_CHARS_RE = re.compile(r"^[A-Za-z0-9.-]+$")


class SeedTopicMCPError(Exception):
    """Structured error safe to expose to MCP callers after redaction."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.details = details or {}

    def to_dict(self, extra_secrets: Iterable[str] = ()) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code,
            "message": redact_secrets(self.message, extra_secrets),
        }
        if self.status is not None:
            payload["http_status"] = self.status
        if self.details:
            payload["details"] = redact_value(self.details, extra_secrets)
        return payload


class ConfigurationError(SeedTopicMCPError):
    """Raised when environment configuration is missing or unsafe."""


class SecurityError(SeedTopicMCPError):
    """Raised when a URL, header, or identifier violates security boundaries."""


class ValidationError(SeedTopicMCPError):
    """Raised when tool arguments fail strict client-side validation."""


def is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    normalized = hostname.strip("[]").lower().rstrip(".")
    return normalized in LOOPBACK_HOSTS


def validate_base_url(raw_url: str | None) -> str:
    """Validate SEEDTOPIC_API_BASE_URL to prevent credential exfiltration & SSRF.

    Rules:
    - Defaults to official SeedTopic HTTPS origin when unset/empty.
    - Allows `https://` for remote origins.
    - Allows `http://` ONLY for loopback (`127.0.0.1`, `localhost`, `::1`).
    - Rejects embedded userinfo, query strings, fragments, non-root paths,
      control characters, and non-HTTP(S) schemes.
    """
    if raw_url is None or not str(raw_url).strip():
        return DEFAULT_BASE_URL

    candidate = str(raw_url).strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in candidate):
        raise SecurityError(
            "INSECURE_BASE_URL",
            "SEEDTOPIC_API_BASE_URL must not contain whitespace or control characters.",
        )

    parsed = urlsplit(candidate)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise SecurityError(
            "INSECURE_BASE_URL",
            "SEEDTOPIC_API_BASE_URL must use https:// (or http:// only for 127.0.0.1 / localhost).",
        )
    if parsed.username is not None or parsed.password is not None:
        raise SecurityError(
            "INSECURE_BASE_URL",
            "SEEDTOPIC_API_BASE_URL must not embed username or password credentials.",
        )
    if parsed.query or parsed.fragment:
        raise SecurityError(
            "INSECURE_BASE_URL",
            "SEEDTOPIC_API_BASE_URL must be an origin without query string or fragment.",
        )

    stripped_path = parsed.path.rstrip("/")
    if stripped_path:
        raise SecurityError(
            "INSECURE_BASE_URL",
            "SEEDTOPIC_API_BASE_URL must be a bare origin without a path suffix (omit /api/client/v1).",
        )

    try:
        port = parsed.port
    except ValueError:
        raise SecurityError("INSECURE_BASE_URL", "SEEDTOPIC_API_BASE_URL has an invalid port.") from None
    if port is not None and not (1 <= port <= 65535):
        raise SecurityError("INSECURE_BASE_URL", "SEEDTOPIC_API_BASE_URL port must be between 1 and 65535.")

    hostname = parsed.hostname
    if not hostname:
        raise SecurityError("INSECURE_BASE_URL", "SEEDTOPIC_API_BASE_URL must include a valid hostname.")

    normalized_host = hostname.strip("[]").lower().rstrip(".")
    if normalized_host != "::1" and not _HOST_CHARS_RE.fullmatch(normalized_host):
        raise SecurityError("INSECURE_BASE_URL", "SEEDTOPIC_API_BASE_URL contains invalid hostname characters.")

    if scheme == "http" and not is_loopback_host(normalized_host):
        raise SecurityError(
            "INSECURE_BASE_URL",
            "Plaintext http:// is blocked for remote hosts to protect SEEDTOPIC_API_KEY; "
            "use https:// or loopback http://127.0.0.1 / http://localhost.",
        )

    netloc_host = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    netloc = f"{netloc_host}:{port}" if port is not None else netloc_host
    return f"{scheme}://{netloc}"


def resolve_base_url(environ: dict[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    raw = env.get("SEEDTOPIC_API_BASE_URL")
    if raw is None or not raw.strip():
        raw = env.get("SEEDTOPIC_BASE_URL")
    return validate_base_url(raw)


def resolve_api_key(environ: dict[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    raw = env.get("SEEDTOPIC_API_KEY")
    if raw is None or not raw.strip():
        raise ConfigurationError(
            "MISSING_API_KEY",
            "SEEDTOPIC_API_KEY environment variable is not set. "
            "Create a scoped customer API key in the SeedTopic API Center and pass it via env.",
        )
    key = raw.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in key):
        raise ConfigurationError(
            "INVALID_API_KEY",
            "SEEDTOPIC_API_KEY must be a single-line token with no whitespace or control characters.",
        )
    return key


def resolve_ca_file(environ: dict[str, str] | None = None) -> str | None:
    env = os.environ if environ is None else environ
    ca_file = (env.get("SEEDTOPIC_CA_FILE") or "").strip()
    return ca_file or None


def validate_resource_id(value: Any, field_name: str = "order_id") -> str:
    """Reject path traversal, slashes, query injection, empty strings, or control chars."""
    if not isinstance(value, str) or not value:
        raise ValidationError(
            "INVALID_RESOURCE_ID",
            f"{field_name} must be a non-empty string.",
            details={"field": field_name},
        )
    if not _RESOURCE_ID_RE.fullmatch(value):
        raise ValidationError(
            "INVALID_RESOURCE_ID",
            f"{field_name} contains disallowed characters; only ASCII letters, digits, '_' and '-' (1-128 chars) are allowed.",
            details={"field": field_name},
        )
    return value


def validate_idempotency_key(value: Any, field_name: str = "idempotency_key") -> str:
    """Validate Idempotency-Key matching Customer REST API v1 contract."""
    if not isinstance(value, str) or not value:
        raise ValidationError(
            "INVALID_IDEMPOTENCY_KEY",
            f"{field_name} is required and must be a non-empty string.",
            details={"field": field_name},
        )
    if not _IDEMPOTENCY_KEY_RE.fullmatch(value):
        raise ValidationError(
            "INVALID_IDEMPOTENCY_KEY",
            f"{field_name} must match ^[A-Za-z0-9_.:-]{{1,128}}$.",
            details={"field": field_name},
        )
    return value


def redact_secrets(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub API keys and Bearer tokens from error strings and stderr diagnostics."""
    if not text:
        return ""
    scrubbed = str(text)
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            scrubbed = scrubbed.replace(secret, "[REDACTED]")
            encoded = quote(secret, safe="")
            if encoded != secret:
                scrubbed = scrubbed.replace(encoded, "[REDACTED]")
    scrubbed = _BEARER_RE.sub("Bearer [REDACTED]", scrubbed)
    scrubbed = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _TOKEN_PREFIX_RE.sub("[REDACTED_API_KEY]", scrubbed)
    return scrubbed


def redact_value(value: Any, extra_secrets: Iterable[str] = ()) -> Any:
    """Recursively redact strings inside dicts/lists for safe tool output."""
    secrets_tuple = tuple(s for s in extra_secrets if s)
    if isinstance(value, str):
        return redact_secrets(value, secrets_tuple)
    if isinstance(value, list):
        return [redact_value(item, secrets_tuple) for item in value]
    if isinstance(value, dict):
        return {str(k): redact_value(v, secrets_tuple) for k, v in value.items()}
    return value
