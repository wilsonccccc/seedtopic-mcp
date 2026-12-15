#!/usr/bin/env python3
"""Executable stdio CLI entrypoint for SeedTopic MCP Server.

Supports all invocation modes:
  uvx --from git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0 seedtopic-mcp
  seedtopic-mcp                           (installed console script)
  python3 -m seedtopic_mcp                (installed module)
  python3 /path/to/seedtopic_mcp/cli.py   (direct script from any CWD)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

if __package__ in (None, ""):
    _PKG_PARENT = str(Path(__file__).resolve().parents[1])
    if _PKG_PARENT not in sys.path:
        sys.path.insert(0, _PKG_PARENT)
    from seedtopic_mcp import SERVER_NAME, SUPPORTED_PROTOCOL_VERSIONS, __version__
    from seedtopic_mcp.client import DEFAULT_TIMEOUT_SECONDS
    from seedtopic_mcp.protocol import MCPServer
    from seedtopic_mcp.security import (
        ConfigurationError,
        SecurityError,
        is_loopback_host,
        redact_secrets,
        resolve_api_key,
        resolve_base_url,
        resolve_ca_file,
    )
    from seedtopic_mcp.tools import list_tools
else:
    from . import SERVER_NAME, SUPPORTED_PROTOCOL_VERSIONS, __version__
    from .client import DEFAULT_TIMEOUT_SECONDS
    from .protocol import MCPServer
    from .security import (
        ConfigurationError,
        SecurityError,
        is_loopback_host,
        redact_secrets,
        resolve_api_key,
        resolve_base_url,
        resolve_ca_file,
    )
    from .tools import list_tools

MIN_PYTHON_VERSION = (3, 10)
PRINT_CONFIG_CLIENTS = ("claude-desktop", "cursor", "codex", "antigravity")
PLACEHOLDER_API_KEY = "st_live_YOUR_API_KEY"
UVX_PACKAGE_SPEC = f"git+https://github.com/Pocketaigc/seedtopic-mcp@v{__version__}"

SELF_CHECK_EXIT_OK = 0
SELF_CHECK_EXIT_ERROR = 1
SELF_CHECK_EXIT_MISSING_KEY = 2


def _mask_api_key_metadata(key: str) -> tuple[str, str]:
    """Return safe (key_type, masked_prefix) without revealing any secret token characters."""
    if key.startswith("st_live_"):
        return "live", "st_live_***"
    if key.startswith("st_test_"):
        return "sandbox", "st_test_***"
    if key.startswith("mr_live_"):
        return "legacy_live", "mr_live_***"
    return "custom", "***"


def run_self_check(
    environ: Mapping[str, str] | None = None,
    *,
    python_version_info: Sequence[int] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run offline runtime and configuration self-check without making network calls.

    Exit codes:
      0: Ready (Python >= 3.10, valid SEEDTOPIC_API_BASE_URL, valid SEEDTOPIC_API_KEY, valid optional CA file).
      2: Runtime & base URL valid, but SEEDTOPIC_API_KEY is not set yet.
      1: Unsupported Python, invalid/insecure SEEDTOPIC_API_BASE_URL, invalid API key format, or invalid CA file.
    """
    env = dict(os.environ if environ is None else environ)
    raw_key = env.get("SEEDTOPIC_API_KEY")
    extra_secrets: list[str] = []
    if isinstance(raw_key, str) and raw_key:
        extra_secrets.append(raw_key)
        stripped_key = raw_key.strip()
        if stripped_key and stripped_key != raw_key:
            extra_secrets.append(stripped_key)
        for part in stripped_key.split():
            if len(part) >= 4:
                extra_secrets.append(part)

    py_ver = tuple(int(x) for x in (sys.version_info[:3] if python_version_info is None else python_version_info[:3]))
    py_ok = py_ver[:2] >= MIN_PYTHON_VERSION
    python_check: dict[str, Any] = {
        "ok": py_ok,
        "version": ".".join(str(x) for x in py_ver),
        "minimum": f"{MIN_PYTHON_VERSION[0]}.{MIN_PYTHON_VERSION[1]}.0",
    }

    if env.get("SEEDTOPIC_API_BASE_URL", "").strip():
        base_source = "SEEDTOPIC_API_BASE_URL"
    elif env.get("SEEDTOPIC_BASE_URL", "").strip():
        base_source = "SEEDTOPIC_BASE_URL"
    else:
        base_source = "default"

    try:
        resolved_url = resolve_base_url(env)
        parsed = urlsplit(resolved_url)
        base_url_check: dict[str, Any] = {
            "ok": True,
            "source": base_source,
            "resolved": redact_secrets(resolved_url, extra_secrets),
            "is_loopback": is_loopback_host(parsed.hostname),
        }
    except SecurityError as err:
        base_url_check = {
            "ok": False,
            "source": base_source,
            "resolved": None,
            "error_code": err.code,
            "message": redact_secrets(err.message, extra_secrets),
        }

    try:
        validated_key = resolve_api_key(env)
        key_type, masked = _mask_api_key_metadata(validated_key)
        api_key_check: dict[str, Any] = {
            "ok": True,
            "configured": True,
            "key_type": key_type,
            "masked": masked,
        }
    except ConfigurationError as err:
        api_key_check = {
            "ok": False,
            "configured": err.code != "MISSING_API_KEY",
            "error_code": err.code,
            "message": redact_secrets(err.message, extra_secrets),
        }

    ca_file = resolve_ca_file(env)
    if ca_file is None:
        ca_file_check: dict[str, Any] = {
            "ok": True,
            "configured": False,
        }
    else:
        ca_path = Path(ca_file)
        ca_readable = ca_path.is_file() and os.access(ca_path, os.R_OK)
        ca_file_check = {
            "ok": ca_readable,
            "configured": True,
        }
        if not ca_readable:
            ca_file_check["error_code"] = "INVALID_CA_FILE"
            ca_file_check["message"] = "SEEDTOPIC_CA_FILE does not point to a readable regular file."

    raw_timeout = (env.get("SEEDTOPIC_API_TIMEOUT_SECONDS") or "").strip()
    if not raw_timeout:
        timeout_check: dict[str, Any] = {
            "ok": True,
            "configured": False,
            "effective_seconds": DEFAULT_TIMEOUT_SECONDS,
        }
    else:
        try:
            parsed_timeout = float(raw_timeout)
            timeout_check = {
                "ok": True,
                "configured": True,
                "effective_seconds": max(1.0, min(120.0, parsed_timeout)),
            }
        except ValueError:
            timeout_check = {
                "ok": False,
                "configured": True,
                "effective_seconds": DEFAULT_TIMEOUT_SECONDS,
                "error_code": "INVALID_TIMEOUT",
                "message": "SEEDTOPIC_API_TIMEOUT_SECONDS must be a number (1..120).",
            }

    hard_checks_ok = (
        python_check["ok"]
        and base_url_check["ok"]
        and ca_file_check["ok"]
        and timeout_check["ok"]
    )
    if hard_checks_ok and api_key_check["ok"]:
        exit_code = SELF_CHECK_EXIT_OK
        status = "ok"
    elif hard_checks_ok and api_key_check.get("error_code") == "MISSING_API_KEY":
        exit_code = SELF_CHECK_EXIT_MISSING_KEY
        status = "missing_api_key"
    else:
        exit_code = SELF_CHECK_EXIT_ERROR
        status = "error"

    report: dict[str, Any] = {
        "ok": exit_code == SELF_CHECK_EXIT_OK,
        "ready": exit_code == SELF_CHECK_EXIT_OK,
        "status": status,
        "exit_code": exit_code,
        "package": {
            "name": SERVER_NAME,
            "version": __version__,
            "tool_count": len(list_tools()),
            "supported_protocol_versions": list(SUPPORTED_PROTOCOL_VERSIONS),
        },
        "checks": {
            "python_version": python_check,
            "api_base_url": base_url_check,
            "api_key": api_key_check,
            "ca_file": ca_file_check,
            "timeout_seconds": timeout_check,
        },
    }
    return exit_code, report


def render_client_config(client: str) -> str:
    """Render a deterministic, zero-plaintext-secret MCP client configuration snippet."""
    uvx_args = ["--from", UVX_PACKAGE_SPEC, SERVER_NAME]
    if client in ("claude-desktop", "cursor", "antigravity"):
        payload = {
            "mcpServers": {
                "seedtopic": {
                    "command": "uvx",
                    "args": uvx_args,
                    "env": {
                        "SEEDTOPIC_API_KEY": PLACEHOLDER_API_KEY,
                    },
                }
            }
        }
        return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if client == "codex":
        return (
            "[mcp_servers.seedtopic]\n"
            'command = "uvx"\n'
            f'args = ["--from", "{UVX_PACKAGE_SPEC}", "{SERVER_NAME}"]\n'
            'env_vars = ["SEEDTOPIC_API_KEY"]\n'
        )
    raise ValueError(f"Unsupported MCP client target: {client!r}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=SERVER_NAME,
        description=(
            "SeedTopic MCP Server (JSON-RPC 2.0 over stdio, Python 3.10+ stdlib-only). "
            "Set SEEDTOPIC_API_KEY (and optional SEEDTOPIC_API_BASE_URL) in environment."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--version",
        action="store_true",
        help="Print server name and version, then exit.",
    )
    mode.add_argument(
        "--list-tools",
        action="store_true",
        help="Print JSON tool definitions to stdout and exit.",
    )
    mode.add_argument(
        "--self-check",
        action="store_true",
        help=(
            "Run offline runtime and environment checks (Python >= 3.10, SEEDTOPIC_API_BASE_URL, "
            "and redacted SEEDTOPIC_API_KEY status) without printing secrets, then exit."
        ),
    )
    mode.add_argument(
        "--print-config",
        choices=PRINT_CONFIG_CLIENTS,
        metavar="{" + ",".join(PRINT_CONFIG_CLIENTS) + "}",
        help="Print a zero-plaintext-secret JSON/TOML client configuration snippet and exit.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.version:
        sys.stdout.write(f"{SERVER_NAME} {__version__}\n")
        return 0
    if args.list_tools:
        sys.stdout.write(json.dumps({"tools": list_tools()}, ensure_ascii=False, indent=2) + "\n")
        return 0
    if args.self_check:
        exit_code, report = run_self_check()
        raw_key = os.environ.get("SEEDTOPIC_API_KEY") or ""
        secrets = [s for s in (raw_key, raw_key.strip()) if s]
        rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        sys.stdout.write(redact_secrets(rendered, secrets))
        return exit_code
    if args.print_config:
        sys.stdout.write(render_client_config(args.print_config))
        return 0
    server = MCPServer()
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
