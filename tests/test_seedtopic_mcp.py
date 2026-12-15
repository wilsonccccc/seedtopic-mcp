"""Standalone offline unit, packaging, stdio JSON-RPC 2.0, and security tests for seedtopic-mcp."""
from __future__ import annotations

import ast
import base64
import configparser
import csv
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile
from email.parser import Parser as EmailParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from seedtopic_mcp import SERVER_NAME, SUPPORTED_PROTOCOL_VERSIONS, __version__
from seedtopic_mcp.cli import (
    PRINT_CONFIG_CLIENTS,
    SELF_CHECK_EXIT_ERROR,
    SELF_CHECK_EXIT_MISSING_KEY,
    SELF_CHECK_EXIT_OK,
    render_client_config,
    run_self_check,
)
from seedtopic_mcp.protocol import (
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    MCPServer,
)
from seedtopic_mcp.risk_rules import assess_preview_items, evaluate_item_risk
from seedtopic_mcp.security import (
    DEFAULT_BASE_URL,
    SecurityError,
    ValidationError,
    redact_secrets,
    redact_value,
    validate_base_url,
    validate_idempotency_key,
    validate_resource_id,
)
from seedtopic_mcp.tools import TOOL_DEFINITIONS, list_tools

EXPECTED_TOOLS = [
    "seedtopic_get_account",
    "seedtopic_list_catalog",
    "seedtopic_list_orders",
    "seedtopic_get_order",
    "seedtopic_preview_order",
    "seedtopic_create_order",
    "seedtopic_cancel_order",
]


def _load_backend() -> Any:
    spec = importlib.util.spec_from_file_location("_test_build_backend", REPO_ROOT / "_build_backend.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BUILD_BACKEND = _load_backend()


def _synthetic_api_key(prefix: str = "st_live_") -> str:
    # Constructed dynamically so static secret scanners do not see a hardcoded token literal.
    return prefix + ("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AaBbCc"[:43])


def _clean_env(overrides: dict[str, str | None] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for var in (
        "SEEDTOPIC_API_KEY",
        "SEEDTOPIC_API_BASE_URL",
        "SEEDTOPIC_BASE_URL",
        "SEEDTOPIC_CA_FILE",
        "SEEDTOPIC_API_TIMEOUT_SECONDS",
    ):
        env.pop(var, None)
    env["PYTHONUNBUFFERED"] = "1"
    for k, v in (overrides or {}).items():
        if v is None:
            env.pop(k, None)
        else:
            env[k] = v
    return env


class _StdioMCPClient:
    """Drives the real seedtopic_mcp server subprocess over newline-delimited stdio."""

    def __init__(self, *, env_overrides: dict[str, str | None] | None = None, use_cli_script: bool = False) -> None:
        env = _clean_env(env_overrides)
        if use_cli_script:
            cmd = [sys.executable, str(REPO_ROOT / "seedtopic_mcp" / "cli.py")]
        else:
            cmd = [sys.executable, "-m", "seedtopic_mcp"]

        self.proc = subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self._next_id = 1
        self.stderr_output = ""

    def send_raw(self, line: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def recv(self) -> dict[str, Any]:
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            stderr = self.close()
            raise AssertionError(f"MCP server closed stdout unexpectedly. stderr={stderr!r}")
        return json.loads(line)

    def request(self, method: str, params: Any = None) -> dict[str, Any]:
        msg_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.send_raw(json.dumps(payload, ensure_ascii=False))
        resp = self.recv()
        assert resp.get("id") == msg_id, resp
        return resp

    def notify(self, method: str, params: Any = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self.send_raw(json.dumps(payload, ensure_ascii=False))

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> tuple[bool, dict[str, Any], dict[str, Any]]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        assert "result" in resp, resp
        result = resp["result"]
        is_error = bool(result.get("isError"))
        content = result.get("content") or []
        assert len(content) == 1 and content[0]["type"] == "text", result
        parsed = json.loads(content[0]["text"])
        return is_error, parsed, resp

    def close(self) -> str:
        if self.proc.stdin is not None:
            try:
                if not self.proc.stdin.closed:
                    self.proc.stdin.close()
            except OSError:
                pass
            self.proc.stdin = None
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        stderr = ""
        if self.proc.stderr is not None:
            try:
                stderr = self.proc.stderr.read()
            finally:
                self.proc.stderr.close()
                self.proc.stderr = None
        if self.proc.stdout is not None:
            self.proc.stdout.close()
            self.proc.stdout = None
        self.stderr_output = stderr or ""
        return self.stderr_output


class _MockSeedTopicAPI:
    """Local loopback mock REST API v1 server for deterministic & adversarial client tests."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.mode: str = "normal"
        self.echo_secret: str = ""
        self.delay_seconds: float = 0.0
        self.wallet_scope_denied: bool = False

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _reply(self, status: int, body: dict[str, Any], headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-Request-ID", "req_mock_001")
                self.send_header("X-SeedTopic-Environment", "sandbox")
                self.send_header("X-RateLimit-Limit", "60")
                self.send_header("X-RateLimit-Remaining", "59")
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length) if length else b""
                parsed_body = json.loads(raw_body.decode("utf-8")) if raw_body else None
                split = urlsplit(self.path)
                outer.requests.append({
                    "method": method,
                    "path": split.path,
                    "query": parse_qs(split.query),
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": parsed_body,
                })

                if outer.delay_seconds > 0:
                    time.sleep(outer.delay_seconds)

                if outer.mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", "https://example.com/steal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if outer.mode in ("401", "422", "500"):
                    code_int = int(outer.mode)
                    leaked = self.headers.get("Authorization", "") + " " + outer.echo_secret
                    self._reply(
                        code_int,
                        {
                            "error": {
                                "code": f"MOCK_ERR_{code_int}",
                                "message": f"Upstream failed with {leaked}",
                                "field_errors": {"auth_echo": leaked},
                            },
                            "request_id": f"req_leak_{outer.echo_secret}",
                        },
                    )
                    return

                if method == "GET" and split.path == "/api/client/v1/me":
                    self._reply(200, {
                        "data": {
                            "customer": {"id": "cust-1", "name": "Demo Customer", "status": "active"},
                            "user": {"id": "user-1", "login_name": "demo"},
                            "scopes": ["account:read", "wallet:read", "orders:read", "orders:write", "orders:cancel"],
                            "environment": "sandbox",
                        },
                        "request_id": "req_me",
                    })
                    return

                if method == "GET" and split.path == "/api/client/v1/wallet":
                    if outer.wallet_scope_denied:
                        self._reply(403, {
                            "error": {"code": "SCOPE_REQUIRED", "message": "Missing wallet:read"},
                            "request_id": "req_wallet_403",
                        })
                        return
                    self._reply(200, {
                        "data": {
                            "currency": "POINT",
                            "available_minor": 18000,
                            "frozen_minor": 1800,
                            "recharged_minor": 20000,
                            "spent_minor": 200,
                        },
                        "request_id": "req_wallet",
                    })
                    return

                if method == "GET" and split.path == "/api/client/v1/capabilities":
                    self._reply(200, {
                        "data": {"rate_limit_rpm": 60, "max_items_per_order": 50},
                        "request_id": "req_cap",
                    })
                    return

                if method == "GET" and split.path == "/api/client/v1/catalog":
                    self._reply(200, {
                        "data": {
                            "total": 3,
                            "page": 1,
                            "page_size": 20,
                            "items": [
                                {"id": "prod_post_1", "name": "Reddit Post", "service": "post", "price_minor": 1800},
                                {"id": "prod_comment_1", "name": "Reddit Comment", "service": "comment", "price_minor": 800},
                                {"id": "prod_other_1", "name": "Unsupported Legacy", "service": "unsupported_internal"},
                            ],
                        },
                        "request_id": "req_cat",
                    })
                    return

                if method == "GET" and split.path == "/api/client/v1/orders":
                    self._reply(200, {
                        "data": {
                            "total": 1,
                            "page": 1,
                            "page_size": 20,
                            "items": [{"id": "ord_123", "order_code": "ST-10000001", "status": "succeeded"}],
                        },
                        "request_id": "req_orders",
                    })
                    return

                if method == "GET" and split.path == "/api/client/v1/orders/ST-10000001":
                    self._reply(200, {
                        "data": {
                            "id": "ord_123",
                            "order_code": "ST-10000001",
                            "status": "succeeded",
                            "items": [
                                {
                                    "id": "item_1",
                                    "publication": {"permalink": "https://www.reddit.com/r/SaaS/comments/abc123/demo/"},
                                    "warranty": {"tier": "48h", "status": "active"},
                                }
                            ],
                        },
                        "request_id": "req_order_detail",
                    })
                    return

                if method == "POST" and split.path == "/api/client/v1/order-previews":
                    self._reply(200, {
                        "data": {
                            "creation_allowed": True,
                            "balance_sufficient": True,
                            "amount_minor": 1800,
                            "product_version_id": "ver_1",
                            "expected_execution_version": 2,
                            "expected_board_versions": {"board_saas": 5},
                            "items": [{"seq": 1, "target": "r/SaaS", "flair_required": False}],
                        },
                        "request_id": "req_preview",
                    })
                    return

                if method == "POST" and split.path == "/api/client/v1/orders":
                    self._reply(201, {
                        "data": {
                            "id": "ord_created_1",
                            "order_code": "ST-10000002",
                            "status": "pending",
                            "idempotency_key_echo": self.headers.get("Idempotency-Key"),
                        },
                        "request_id": "req_create",
                    })
                    return

                if method == "POST" and split.path == "/api/client/v1/orders/ST-10000002/cancel":
                    self._reply(200, {
                        "data": {"order_code": "ST-10000002", "status": "cancelled"},
                        "request_id": "req_cancel_order",
                    })
                    return

                if method == "POST" and split.path == "/api/client/v1/order-items/item_99/cancel":
                    self._reply(200, {
                        "data": {"order_item_id": "item_99", "status": "cancelled"},
                        "request_id": "req_cancel_item",
                    })
                    return

                self._reply(404, {"error": {"code": "NOT_FOUND", "message": f"Unknown route {method} {split.path}"}})

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)


class TestPackagingAndBuildBackend(unittest.TestCase):
    def test_pyproject_metadata_and_toml_fallback_parity(self) -> None:
        raw = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        loaded = BUILD_BACKEND.load_pyproject(REPO_ROOT)
        fallback = BUILD_BACKEND._parse_toml_fallback(raw)
        self.assertEqual(fallback, loaded)

        self.assertEqual(loaded["build-system"]["requires"], [])
        self.assertEqual(loaded["build-system"]["build-backend"], "_build_backend")
        self.assertEqual(loaded["build-system"]["backend-path"], ["."])

        project = loaded["project"]
        self.assertEqual(project["name"], "seedtopic-mcp")
        self.assertEqual(project["version"], __version__)
        self.assertEqual(project["requires-python"], ">=3.10")
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["scripts"]["seedtopic-mcp"], "seedtopic_mcp.cli:main")
        self.assertEqual(project["urls"]["Repository"], "https://github.com/Pocketaigc/seedtopic-mcp")
        self.assertEqual(project["urls"]["Documentation"], "https://seedtopic.com/api-docs")
        self.assertEqual(project["urls"]["Homepage"], "https://seedtopic.com")

    def test_reproducible_wheel_sdist_and_record_integrity(self) -> None:
        self.assertEqual(BUILD_BACKEND.get_requires_for_build_wheel(), [])
        self.assertEqual(BUILD_BACKEND.get_requires_for_build_sdist(), [])
        self.assertEqual(BUILD_BACKEND.get_requires_for_build_editable(), [])

        with tempfile.TemporaryDirectory(prefix="seedtopic-mcp-build-") as tmp:
            tmp_path = Path(tmp)
            out1 = tmp_path / "run1"
            out2 = tmp_path / "run2"

            whl1 = out1 / BUILD_BACKEND.build_wheel(str(out1))
            sdist1 = out1 / BUILD_BACKEND.build_sdist(str(out1))
            whl2 = out2 / BUILD_BACKEND.build_wheel(str(out2))
            sdist2 = out2 / BUILD_BACKEND.build_sdist(str(out2))

            self.assertEqual(hashlib.sha256(whl1.read_bytes()).hexdigest(), hashlib.sha256(whl2.read_bytes()).hexdigest())
            self.assertEqual(hashlib.sha256(sdist1.read_bytes()).hexdigest(), hashlib.sha256(sdist2.read_bytes()).hexdigest())

            dist_info = f"seedtopic_mcp-{__version__}.dist-info"
            with zipfile.ZipFile(whl1, "r") as zf:
                names = set(zf.namelist())
                for req in ("METADATA", "WHEEL", "entry_points.txt", "RECORD", "LICENSE"):
                    self.assertIn(f"{dist_info}/{req}", names)

                md = EmailParser().parsestr(zf.read(f"{dist_info}/METADATA").decode("utf-8"))
                self.assertEqual(md.get("Name"), "seedtopic-mcp")
                self.assertEqual(md.get("Version"), __version__)
                self.assertEqual(md.get("Requires-Python"), ">=3.10")
                self.assertIsNone(md.get_all("Requires-Dist"))
                self.assertTrue(any("https://github.com/Pocketaigc/seedtopic-mcp" in u for u in (md.get_all("Project-URL") or [])))

                ep = configparser.ConfigParser()
                ep.read_string(zf.read(f"{dist_info}/entry_points.txt").decode("utf-8"))
                self.assertEqual(ep.get("console_scripts", "seedtopic-mcp"), "seedtopic_mcp.cli:main")

                rows = list(csv.reader(io.StringIO(zf.read(f"{dist_info}/RECORD").decode("utf-8"))))
                for path_str, digest, size_str in rows:
                    if path_str == f"{dist_info}/RECORD":
                        self.assertEqual(digest, "")
                        self.assertEqual(size_str, "")
                    else:
                        data = zf.read(path_str)
                        expected_digest = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
                        self.assertEqual(digest, expected_digest)
                        self.assertEqual(size_str, str(len(data)))

            with tarfile.open(sdist1, "r:gz") as tf:
                sdist_names = set(tf.getnames())
                top = f"seedtopic_mcp-{__version__}"
                for req in ("PKG-INFO", "pyproject.toml", "_build_backend.py", "README.md", "LICENSE", "seedtopic_mcp/cli.py"):
                    self.assertIn(f"{top}/{req}", sdist_names)

    def test_zero_third_party_imports_and_no_print_in_package(self) -> None:
        stdlib_names = set(sys.stdlib_module_names)
        for py_file in sorted((REPO_ROOT / "seedtopic_mcp").rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertIn(top, stdlib_names | {"seedtopic_mcp"}, f"{py_file}: {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".", 1)[0]
                        self.assertIn(top, stdlib_names | {"seedtopic_mcp"}, f"{py_file}: {node.module}")
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        self.assertNotEqual(node.func.id, "print", f"{py_file} must not call print()")


class TestSecurityAndRiskRules(unittest.TestCase):
    def test_base_url_validation(self) -> None:
        self.assertEqual(validate_base_url(None), DEFAULT_BASE_URL)
        self.assertEqual(validate_base_url("https://seedtopic.com/"), "https://seedtopic.com")
        self.assertEqual(validate_base_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")
        self.assertEqual(validate_base_url("http://localhost:9000/"), "http://localhost:9000")

        for bad in (
            "http://seedtopic.com",
            "http://example.com",
            "https://user:pass@seedtopic.com",
            "https://seedtopic.com/api/client/v1",
            "https://seedtopic.com?foo=bar",
            "https://seedtopic.com#frag",
            "ftp://seedtopic.com",
            "https://seedtopic.com\nX-Injected: 1",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(SecurityError):
                    validate_base_url(bad)

    def test_resource_id_and_idempotency_validation(self) -> None:
        self.assertEqual(validate_resource_id("ST-10000001"), "ST-10000001")
        self.assertEqual(validate_idempotency_key("launch-2026.12:item_1"), "launch-2026.12:item_1")

        for bad_id in ("", "../admin", "a/b", "ord?x=1", "ord#1", "ord 1", "ord\nid"):
            with self.subTest(bad_id=bad_id):
                with self.assertRaises(ValidationError):
                    validate_resource_id(bad_id)

        for bad_key in ("", "bad key", "bad/key", "a" * 129):
            with self.subTest(bad_key=bad_key):
                with self.assertRaises(ValidationError):
                    validate_idempotency_key(bad_key)

    def test_secret_redaction(self) -> None:
        secret = _synthetic_api_key("st_live_")
        raw = f"Authorization: Bearer {secret} leaked={secret}"
        scrubbed = redact_secrets(raw, (secret,))
        self.assertNotIn(secret, scrubbed)
        self.assertIn("[REDACTED]", scrubbed)
        nested = redact_value({"a": [f"token {secret}"]}, (secret,))
        self.assertNotIn(secret, json.dumps(nested))

    def test_three_tier_risk_rules(self) -> None:
        low = evaluate_item_risk("Benchmark notes", "Detailed breakdown of how we improved onboarding retention by 32%.")
        self.assertEqual(low["risk_level"], "low")

        med = evaluate_item_risk("Launch update", "Check out https://example.com and use promo code SAVE20 today!")
        self.assertEqual(med["risk_level"], "medium")
        self.assertTrue({f["code"] for f in med["findings"]} >= {"LINK_EXTERNAL", "PROMO_COUPON_CTA"})

        high = evaluate_item_risk("Quick link", "Visit https://bit.ly/demo-link for details\u200b")
        self.assertEqual(high["risk_level"], "high")
        self.assertTrue({f["code"] for f in high["findings"]} >= {"LINK_SHORTENER", "OBFUSCATION_INVISIBLE_CHARS"})

        summary = assess_preview_items([{"title": "Hi", "body": "Visit https://bit.ly/abc"}])
        self.assertTrue(summary["advisory_only"])
        self.assertEqual(summary["overall_risk_level"], "high")


class TestCLIDiagnosticsAndConfig(unittest.TestCase):
    def test_self_check_exit_codes_and_zero_secret_leak(self) -> None:
        rc, rep = run_self_check({})
        self.assertEqual(rc, SELF_CHECK_EXIT_MISSING_KEY)
        self.assertEqual(rep["status"], "missing_api_key")

        key = _synthetic_api_key("st_live_")
        rc, rep = run_self_check({"SEEDTOPIC_API_KEY": key})
        self.assertEqual(rc, SELF_CHECK_EXIT_OK)
        self.assertEqual(rep["checks"]["api_key"]["masked"], "st_live_***")
        self.assertNotIn(key, json.dumps(rep))

        rc, rep = run_self_check({"SEEDTOPIC_API_KEY": key, "SEEDTOPIC_API_BASE_URL": "http://remote.example"})
        self.assertEqual(rc, SELF_CHECK_EXIT_ERROR)
        self.assertEqual(rep["checks"]["api_base_url"]["error_code"], "INSECURE_BASE_URL")
        self.assertNotIn(key, json.dumps(rep))

        rc, rep = run_self_check({"SEEDTOPIC_API_KEY": key}, python_version_info=(3, 9, 18))
        self.assertEqual(rc, SELF_CHECK_EXIT_ERROR)
        self.assertFalse(rep["checks"]["python_version"]["ok"])

    def test_print_config_all_clients_valid_and_redacted(self) -> None:
        secret = _synthetic_api_key("st_live_")
        for client in PRINT_CONFIG_CLIENTS:
            rendered = render_client_config(client)
            self.assertNotIn(secret, rendered)
            self.assertIn("uvx", rendered)
            if client == "codex":
                self.assertIn("[mcp_servers.seedtopic]", rendered)
                self.assertIn('env_vars = ["SEEDTOPIC_API_KEY"]', rendered)
            else:
                parsed = json.loads(rendered)
                srv = parsed["mcpServers"]["seedtopic"]
                self.assertEqual(srv["command"], "uvx")
                self.assertIn("seedtopic-mcp", srv["args"])
                self.assertEqual(srv["env"]["SEEDTOPIC_API_KEY"], "st_live_YOUR_API_KEY")

    def test_cli_flags_subprocess(self) -> None:
        env = _clean_env()
        ver = subprocess.run([sys.executable, "-m", "seedtopic_mcp", "--version"], cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, check=False)
        self.assertEqual(ver.returncode, 0)
        self.assertEqual(ver.stdout.strip(), f"{SERVER_NAME} {__version__}")

        tools_proc = subprocess.run([sys.executable, "-m", "seedtopic_mcp", "--list-tools"], cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, check=False)
        self.assertEqual(tools_proc.returncode, 0)
        parsed = json.loads(tools_proc.stdout)
        self.assertEqual([t["name"] for t in parsed["tools"]], EXPECTED_TOOLS)


class TestStdioJSONRPCAndMockAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.api = _MockSeedTopicAPI()
        self.secret = _synthetic_api_key("st_live_")

    def tearDown(self) -> None:
        self.api.close()

    def test_full_stdio_lifecycle_all_7_tools(self) -> None:
        mcp = _StdioMCPClient(
            env_overrides={
                "SEEDTOPIC_API_KEY": self.secret,
                "SEEDTOPIC_API_BASE_URL": self.api.base_url,
            }
        )
        try:
            init = mcp.request("initialize", {"protocolVersion": SUPPORTED_PROTOCOL_VERSIONS[0], "clientInfo": {"name": "test"}})
            self.assertEqual(init["result"]["serverInfo"]["name"], SERVER_NAME)
            self.assertEqual(init["result"]["serverInfo"]["version"], __version__)
            mcp.notify("notifications/initialized")

            ping = mcp.request("ping")
            self.assertEqual(ping["result"], {})

            tools_resp = mcp.request("tools/list")
            self.assertEqual([t["name"] for t in tools_resp["result"]["tools"]], EXPECTED_TOOLS)
            self.assertEqual(len(list_tools()), len(TOOL_DEFINITIONS))

            # Protocol error handling
            mcp.send_raw("{broken json")
            self.assertEqual(mcp.recv()["error"]["code"], PARSE_ERROR)
            unknown_method = mcp.request("unknown/method")
            self.assertEqual(unknown_method["error"]["code"], METHOD_NOT_FOUND)
            bad_tool = mcp.request("tools/call", {"name": "no_such_tool", "arguments": {}})
            self.assertEqual(bad_tool["error"]["code"], INVALID_PARAMS)

            # 1. seedtopic_get_account
            is_err, payload, _ = mcp.call_tool("seedtopic_get_account", {})
            self.assertFalse(is_err)
            self.assertEqual(payload["wallet_credits"]["available_credits"], 180.0)

            # 2. seedtopic_list_catalog (filters non-post/comment entries)
            is_err, payload, _ = mcp.call_tool("seedtopic_list_catalog", {})
            self.assertFalse(is_err)
            self.assertEqual([i["service"] for i in payload["items"]], ["post", "comment"])

            # 3. seedtopic_list_orders
            is_err, payload, _ = mcp.call_tool("seedtopic_list_orders", {"status": "succeeded"})
            self.assertFalse(is_err)
            self.assertEqual(payload["items"][0]["order_code"], "ST-10000001")

            # 4. seedtopic_get_order
            is_err, payload, _ = mcp.call_tool("seedtopic_get_order", {"order_id": "ST-10000001", "public_id_format": True})
            self.assertFalse(is_err)
            self.assertEqual(payload["order_code"], "ST-10000001")

            # 5. seedtopic_preview_order (includes 3-tier L1 risk advisory)
            is_err, payload, _ = mcp.call_tool("seedtopic_preview_order", {
                "product_id": "prod_post_1",
                "retention_tier": "48h",
                "items": [{"target": "r/SaaS", "title": "Launch notes", "body": "Detailed lessons learned from our onboarding redesign."}],
            })
            self.assertFalse(is_err)
            self.assertEqual(payload["amount_credits"], 18.0)
            self.assertEqual(payload["content_risk_precheck"]["overall_risk_level"], "low")

            # 6. seedtopic_create_order (sends Idempotency-Key)
            is_err, payload, _ = mcp.call_tool("seedtopic_create_order", {
                "product_id": "prod_comment_1",
                "expected_version_id": "ver_1",
                "idempotency_key": "idem-op-reply-01",
                "items": [{"target": "https://www.reddit.com/r/SaaS/comments/abc123/demo/", "body": "Follow-up from OP", "reply_as": "op"}],
            })
            self.assertFalse(is_err)
            self.assertEqual(payload["idempotency_key_echo"], "idem-op-reply-01")

            # 7. seedtopic_cancel_order (order-level & item-level)
            is_err, payload, _ = mcp.call_tool("seedtopic_cancel_order", {
                "order_id": "ST-10000002",
                "idempotency_key": "cancel-ord-01",
            })
            self.assertFalse(is_err)
            self.assertEqual(payload["cancel_scope"], "order_schedule")

            is_err, payload, _ = mcp.call_tool("seedtopic_cancel_order", {
                "order_id": "ST-10000002",
                "order_item_id": "item_99",
                "idempotency_key": "cancel-item-01",
                "reason": "Updated schedule",
            })
            self.assertFalse(is_err)
            self.assertEqual(payload["cancel_scope"], "order_item")

            # Partial scope graceful degradation on /wallet 403
            self.api.wallet_scope_denied = True
            is_err, payload, _ = mcp.call_tool("seedtopic_get_account", {})
            self.assertFalse(is_err)
            self.assertEqual(payload["scope_warnings"][0]["endpoint"], "/wallet")
        finally:
            stderr = mcp.close()
            self.assertNotIn(self.secret, stderr)

    def test_adversarial_redirect_secret_redaction_and_path_traversal(self) -> None:
        mcp = _StdioMCPClient(
            env_overrides={
                "SEEDTOPIC_API_KEY": self.secret,
                "SEEDTOPIC_API_BASE_URL": self.api.base_url,
            },
            use_cli_script=True,
        )
        try:
            # 1. Path traversal blocked client-side with zero HTTP requests
            before = len(self.api.requests)
            is_err, payload, _ = mcp.call_tool("seedtopic_get_order", {"order_id": "../../admin"})
            self.assertTrue(is_err)
            self.assertEqual(payload["error"]["code"], "INVALID_RESOURCE_ID")
            self.assertEqual(len(self.api.requests), before)

            # 2. 302 redirect rejected without forwarding Authorization
            self.api.mode = "redirect"
            is_err, payload, _ = mcp.call_tool("seedtopic_list_catalog", {})
            self.assertTrue(is_err)
            self.assertEqual(payload["error"]["http_status"], 302)
            self.assertNotIn(self.secret, json.dumps(payload))

            # 3. Upstream 401/500 echoing raw Authorization token -> 100% redacted
            self.api.echo_secret = self.secret
            for code in ("401", "500"):
                self.api.mode = code
                is_err, payload, raw_resp = mcp.call_tool("seedtopic_list_orders", {})
                self.assertTrue(is_err)
                serialized = json.dumps(raw_resp, ensure_ascii=False)
                self.assertNotIn(self.secret, serialized)
                self.assertIn("[REDACTED]", serialized)
        finally:
            stderr = mcp.close()
            self.assertNotIn(self.secret, stderr)

    def test_invalid_request_envelope_unit(self) -> None:
        srv = MCPServer(environ={})
        self.assertEqual(srv.handle_message("not-an-object")["error"]["code"], INVALID_REQUEST)
        self.assertEqual(srv.handle_message({"jsonrpc": "1.0", "id": 1, "method": "ping"})["error"]["code"], INVALID_REQUEST)


if __name__ == "__main__":
    unittest.main()
