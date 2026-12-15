"""Zero-dependency HTTP client for SeedTopic Customer REST API v1."""
from __future__ import annotations

import json
import os
import socket
import ssl
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from . import __version__
from .security import (
    SeedTopicMCPError,
    is_loopback_host,
    redact_secrets,
    redact_value,
    resolve_api_key,
    resolve_base_url,
    resolve_ca_file,
    validate_base_url,
)

API_PREFIX = "/api/client/v1"
USER_AGENT = f"SeedTopic-MCP/{__version__}"
DEFAULT_TIMEOUT_SECONDS = 30.0


class SeedTopicAPIError(SeedTopicMCPError):
    """Structured upstream HTTP or transport error with guaranteed secret redaction."""


class _NoRedirectHandler(HTTPRedirectHandler):
    """Never follow 3xx redirects so Bearer credentials cannot leak cross-origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise HTTPError(req.full_url, code, f"Redirects are disabled ({code})", headers, fp)


@dataclass(frozen=True)
class APIResponse:
    data: Any
    http_status: int
    request_id: str | None
    environment: str | None
    rate_limit: dict[str, str]


def _resolve_timeout(environ: Mapping[str, str] | None = None) -> float:
    env = os.environ if environ is None else environ
    raw = (env.get("SEEDTOPIC_API_TIMEOUT_SECONDS") or "").strip()
    if not raw:
        return DEFAULT_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_TIMEOUT_SECONDS
    return max(1.0, min(120.0, value))


class SeedTopicClient:
    """Thin stdlib HTTP client bound exclusively to `/api/client/v1/*`."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        ca_file: str | None = None,
        timeout: float | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        env_dict = dict(os.environ if environ is None else environ)
        self.base_url = validate_base_url(base_url) if base_url is not None else resolve_base_url(env_dict)
        if api_key is not None:
            self._api_key = resolve_api_key({"SEEDTOPIC_API_KEY": api_key})
        else:
            self._api_key = resolve_api_key(env_dict)
        self.ca_file = ca_file if ca_file is not None else resolve_ca_file(env_dict)
        self.timeout = _resolve_timeout(env_dict) if timeout is None else max(1.0, min(120.0, float(timeout)))
        self._opener = self._build_opener()

    def _build_opener(self):
        handlers: list[Any] = [_NoRedirectHandler()]
        parsed = urlsplit(self.base_url)
        if is_loopback_host(parsed.hostname):
            # Bypass host/system proxies for loopback so local servers work reliably.
            handlers.append(ProxyHandler({}))
        if parsed.scheme == "https":
            ssl_ctx = ssl.create_default_context(cafile=self.ca_file)
            handlers.append(HTTPSHandler(context=ssl_ctx))
        return build_opener(*handlers)

    def _secrets(self) -> tuple[str, ...]:
        return (self._api_key,) if self._api_key else ()

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | None = None,
        body: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> APIResponse:
        if not path.startswith("/"):
            raise SeedTopicAPIError("INVALID_PATH", "API path must start with '/'.")

        url = self.base_url + API_PREFIX + path
        if query:
            clean_query = {k: str(v) for k, v in query.items() if v is not None and str(v) != ""}
            if clean_query:
                url = url + "?" + urlencode(clean_query)

        headers: dict[str, str] = {
            "Authorization": "Bearer " + self._api_key,
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if extra_headers:
            for k, v in extra_headers.items():
                headers[str(k)] = str(v)

        data_bytes: bytes | None = None
        if body is not None:
            data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"

        req = Request(url, data=data_bytes, headers=headers, method=method.upper())
        secrets = self._secrets()

        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw_bytes = resp.read()
                status = getattr(resp, "status", resp.getcode())
                resp_headers = resp.headers
                return self._parse_success(status, raw_bytes, resp_headers, secrets)
        except HTTPError as err:
            raw_bytes = b""
            try:
                raw_bytes = err.read()
            except Exception:
                raw_bytes = b""
            raise self._build_http_error(err.code, raw_bytes, err.headers, secrets) from None
        except (TimeoutError, socket.timeout):
            raise SeedTopicAPIError(
                "UPSTREAM_TIMEOUT",
                f"SeedTopic API request timed out after {self.timeout:.1f}s. "
                "For write operations, retry safely using the exact same idempotency_key.",
            ) from None
        except URLError as err:
            reason = redact_secrets(str(err.reason), secrets)
            raise SeedTopicAPIError(
                "UPSTREAM_UNREACHABLE",
                f"Failed to connect to SeedTopic API: {reason}",
            ) from None
        except Exception as err:
            msg = redact_secrets(str(err), secrets)
            raise SeedTopicAPIError(
                "UPSTREAM_CLIENT_ERROR",
                f"Unexpected HTTP client error: {msg}",
            ) from None

    def _extract_rate_limit(self, headers: Any) -> dict[str, str]:
        if not headers:
            return {}
        out: dict[str, str] = {}
        for key in ("X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "Retry-After"):
            val = headers.get(key)
            if val is not None:
                out[key] = str(val)
        return out

    def _parse_success(
        self,
        status: int,
        raw_bytes: bytes,
        headers: Any,
        secrets: tuple[str, ...],
    ) -> APIResponse:
        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            snippet = redact_secrets(raw_bytes[:200].decode("utf-8", errors="replace"), secrets)
            raise SeedTopicAPIError(
                "INVALID_UPSTREAM_JSON",
                f"Upstream returned non-JSON response (HTTP {status}): {snippet}",
                status=status,
            ) from None

        if not isinstance(payload, dict) or "data" not in payload:
            raise SeedTopicAPIError(
                "INVALID_UPSTREAM_ENVELOPE",
                f"Upstream response missing expected 'data' envelope (HTTP {status}).",
                status=status,
            )

        request_id = payload.get("request_id") or (headers.get("X-Request-ID") if headers else None)
        environment = headers.get("X-SeedTopic-Environment") if headers else None
        return APIResponse(
            data=redact_value(payload["data"], secrets),
            http_status=status,
            request_id=str(request_id) if request_id else None,
            environment=str(environment) if environment else None,
            rate_limit=self._extract_rate_limit(headers),
        )

    def _build_http_error(
        self,
        status: int,
        raw_bytes: bytes,
        headers: Any,
        secrets: tuple[str, ...],
    ) -> SeedTopicAPIError:
        request_id = headers.get("X-Request-ID") if headers else None
        retry_after = headers.get("Retry-After") if headers else None
        environment = headers.get("X-SeedTopic-Environment") if headers else None
        code = f"HTTP_{status}"
        message = f"SeedTopic API returned HTTP {status}."
        details: dict[str, Any] = {}

        if raw_bytes:
            try:
                parsed = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                snippet = redact_secrets(raw_bytes[:240].decode("utf-8", errors="replace"), secrets)
                if snippet:
                    message = f"SeedTopic API returned HTTP {status}: {snippet}"
            else:
                if isinstance(parsed, dict):
                    if parsed.get("request_id"):
                        request_id = str(parsed["request_id"])
                    err_obj = parsed.get("error")
                    if isinstance(err_obj, dict):
                        code = str(err_obj.get("code") or code)
                        message = str(err_obj.get("message") or message)
                        if err_obj.get("field_errors"):
                            details["field_errors"] = redact_value(err_obj["field_errors"], secrets)
                    elif parsed.get("message"):
                        message = str(parsed["message"])

        if request_id:
            details["request_id"] = redact_secrets(str(request_id), secrets)
        if retry_after:
            details["retry_after"] = str(retry_after)
        if environment:
            details["environment"] = str(environment)

        return SeedTopicAPIError(
            redact_secrets(code, secrets),
            redact_secrets(message, secrets),
            status=status,
            details=details,
        )
