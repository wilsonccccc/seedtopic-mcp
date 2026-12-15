"""Pure-stdlib JSON-RPC 2.0 over stdio MCP protocol server."""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Mapping, TextIO

from . import SERVER_NAME, SUPPORTED_PROTOCOL_VERSIONS, __version__
from .client import SeedTopicClient
from .security import SeedTopicMCPError, redact_secrets
from .tools import TOOL_HANDLERS, execute_tool, list_tools

JSONRPC_VERSION = "2.0"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

SERVER_INSTRUCTIONS = (
    "SeedTopic official MCP server for compliant Reddit post, comment, and original-poster (OP) "
    "follow-up reply automation via Customer REST API v1. "
    "Recommended workflow: seedtopic_get_account -> seedtopic_list_catalog -> "
    "seedtopic_preview_order (zero-cost rule & risk check) -> seedtopic_create_order -> seedtopic_get_order."
)


class MCPServer:
    """Stateless-friendly JSON-RPC 2.0 MCP server operating over newline-delimited stdio."""

    def __init__(
        self,
        *,
        client: SeedTopicClient | None = None,
        environ: Mapping[str, str] | None = None,
        stderr: TextIO | None = None,
    ) -> None:
        self._client = client
        self._environ = os.environ if environ is None else environ
        self._stderr = sys.stderr if stderr is None else stderr
        self.initialized = False
        self.negotiated_protocol_version: str = SUPPORTED_PROTOCOL_VERSIONS[0]

    def _active_secrets(self) -> tuple[str, ...]:
        secrets: list[str] = []
        key = self._environ.get("SEEDTOPIC_API_KEY")
        if key and key.strip():
            secrets.append(key.strip())
        if self._client is not None and getattr(self._client, "_api_key", None):
            secrets.append(self._client._api_key)
        return tuple(dict.fromkeys(secrets))

    def _log_stderr(self, message: str) -> None:
        safe = redact_secrets(message, self._active_secrets())
        try:
            self._stderr.write(f"[seedtopic-mcp] {safe}\n")
            self._stderr.flush()
        except Exception:
            pass

    def _ok(self, msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": JSONRPC_VERSION,
            "id": msg_id,
            "result": result,
        }

    def _err(self, msg_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
        err_obj: dict[str, Any] = {
            "code": code,
            "message": redact_secrets(message, self._active_secrets()),
        }
        if data is not None:
            err_obj["data"] = data
        return {
            "jsonrpc": JSONRPC_VERSION,
            "id": msg_id,
            "error": err_obj,
        }

    def _tool_result(self, payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
        serialized = json.dumps(payload, ensure_ascii=False, indent=2)
        serialized = redact_secrets(serialized, self._active_secrets())
        return {
            "content": [{"type": "text", "text": serialized}],
            "isError": is_error,
        }

    def handle_message(self, message: Any) -> dict[str, Any] | None:
        """Process one decoded JSON-RPC 2.0 message; return response dict or None for notifications."""
        if not isinstance(message, dict):
            return self._err(None, INVALID_REQUEST, "Invalid Request: message must be a JSON object.")

        has_id = "id" in message
        msg_id = message.get("id")
        if has_id and msg_id is not None and (isinstance(msg_id, bool) or not isinstance(msg_id, (str, int))):
            return self._err(None, INVALID_REQUEST, "Invalid Request: 'id' must be a string, integer, or null.")

        if message.get("jsonrpc") != JSONRPC_VERSION:
            return self._err(msg_id if has_id else None, INVALID_REQUEST, "Invalid Request: 'jsonrpc' must be '2.0'.")

        method = message.get("method")
        if not isinstance(method, str) or not method:
            return self._err(msg_id if has_id else None, INVALID_REQUEST, "Invalid Request: 'method' must be a non-empty string.")

        params = message.get("params")
        is_notification = not has_id

        # Notifications produce no JSON-RPC response
        if method == "notifications/initialized":
            self.initialized = True
            return None
        if method.startswith("notifications/"):
            return None
        if is_notification:
            # Unknown notification with no id -> ignore per JSON-RPC 2.0 spec
            return None

        try:
            if method == "initialize":
                return self._handle_initialize(msg_id, params)
            if method == "ping":
                return self._ok(msg_id, {})
            if method == "tools/list":
                if params is not None and not isinstance(params, dict):
                    return self._err(msg_id, INVALID_PARAMS, "Invalid params: expected object or omitted.")
                return self._ok(msg_id, {"tools": list_tools()})
            if method == "tools/call":
                return self._handle_tools_call(msg_id, params)
            return self._err(msg_id, METHOD_NOT_FOUND, f"Method not found: {method}")
        except Exception as exc:
            self._log_stderr(f"Unhandled error in method {method}: {type(exc).__name__}: {exc}")
            return self._err(msg_id, INTERNAL_ERROR, "Internal server error.")

    def _handle_initialize(self, msg_id: Any, params: Any) -> dict[str, Any]:
        if params is not None and not isinstance(params, dict):
            return self._err(msg_id, INVALID_PARAMS, "Invalid params: 'initialize' expects an object.")
        requested_version = params.get("protocolVersion") if isinstance(params, dict) else None
        if requested_version is not None and not isinstance(requested_version, str):
            return self._err(msg_id, INVALID_PARAMS, "Invalid params: 'protocolVersion' must be a string.")
        if requested_version in SUPPORTED_PROTOCOL_VERSIONS:
            self.negotiated_protocol_version = requested_version
        else:
            self.negotiated_protocol_version = SUPPORTED_PROTOCOL_VERSIONS[0]

        return self._ok(
            msg_id,
            {
                "protocolVersion": self.negotiated_protocol_version,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": __version__,
                },
                "instructions": SERVER_INSTRUCTIONS,
            },
        )

    def _handle_tools_call(self, msg_id: Any, params: Any) -> dict[str, Any]:
        if not isinstance(params, dict):
            return self._err(msg_id, INVALID_PARAMS, "Invalid params: 'tools/call' requires an object.")
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return self._err(msg_id, INVALID_PARAMS, "Invalid params: 'name' must be a non-empty string.")
        if name not in TOOL_HANDLERS:
            return self._err(msg_id, INVALID_PARAMS, f"Unknown tool: {name}")
        arguments = params.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return self._err(msg_id, INVALID_PARAMS, "Invalid params: 'arguments' must be a JSON object.")

        secrets = self._active_secrets()
        try:
            payload = execute_tool(
                name,
                arguments,
                client=self._client,
                environ=self._environ,
            )
            return self._ok(msg_id, self._tool_result(payload, is_error=False))
        except SeedTopicMCPError as err:
            self._log_stderr(f"Tool '{name}' failed ({err.code}): {err.message}")
            return self._ok(
                msg_id,
                self._tool_result(
                    {"ok": False, "error": err.to_dict(secrets)},
                    is_error=True,
                ),
            )
        except Exception as exc:
            self._log_stderr(f"Unexpected error in tool '{name}': {type(exc).__name__}: {exc}")
            return self._ok(
                msg_id,
                self._tool_result(
                    {
                        "ok": False,
                        "error": {
                            "code": "TOOL_EXECUTION_ERROR",
                            "message": redact_secrets(
                                f"Tool execution failed unexpectedly ({type(exc).__name__}).",
                                secrets,
                            ),
                        },
                    },
                    is_error=True,
                ),
            )

    def handle_raw_line(self, line: str) -> dict[str, Any] | None:
        stripped = line.strip()
        if not stripped:
            return None
        try:
            decoded = json.loads(stripped)
        except ValueError:
            return self._err(None, PARSE_ERROR, "Parse error: invalid JSON.")
        return self.handle_message(decoded)

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        in_stream = sys.stdin if stdin is None else stdin
        out_stream = sys.stdout if stdout is None else stdout
        for raw_line in in_stream:
            response = self.handle_raw_line(raw_line)
            if response is not None:
                encoded = json.dumps(response, ensure_ascii=False, separators=(",", ":"))
                out_stream.write(encoded + "\n")
                out_stream.flush()
        return 0
