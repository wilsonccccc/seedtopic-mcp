"""SeedTopic MCP Server tool registry and handlers (7 tools, 100% REST API v1 aligned)."""
from __future__ import annotations

import os
from typing import Any, Callable, Mapping

from .client import APIResponse, SeedTopicAPIError, SeedTopicClient
from .risk_rules import assess_preview_items
from .security import (
    SeedTopicMCPError,
    ValidationError,
    validate_idempotency_key,
    validate_resource_id,
)

ALLOWED_PUBLIC_SERVICES = ("post", "comment")
ORDER_STATUSES = ("pending", "succeeded", "failed", "cancelled", "deleted_refunded")
RETENTION_TIERS = ("48h", "7d", "14d", "30d")
RETENTION_DAYS = (2, 7, 14, 30)
SCHEDULE_MODES = ("immediate", "scheduled")
REPLY_AS_MODES = ("pool", "op")

_ORDER_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["target"],
    "additionalProperties": False,
    "properties": {
        "target": {
            "type": "string",
            "minLength": 1,
            "maxLength": 2048,
            "description": (
                "For 'post': target subreddit name (e.g. 'SaaS' or 'r/SaaS'). "
                "For 'comment' / OP reply: full Reddit HTTPS post or comment URL."
            ),
        },
        "title": {
            "type": "string",
            "maxLength": 300,
            "description": "Post title (required for 'post', max 300 chars).",
        },
        "body": {
            "type": "string",
            "description": "Post body text or comment/OP-reply text.",
        },
        "material_ids": {
            "type": "array",
            "maxItems": 10,
            "items": {"type": "string"},
            "description": "Optional uploaded material IDs (up to 10 for post, 1 for comment).",
        },
        "flair": {
            "type": "string",
            "maxLength": 100,
            "description": "Optional subreddit flair text (for 'post').",
        },
        "flair_template_id": {
            "type": "string",
            "description": "Optional subreddit flair template ID (for 'post').",
        },
        "retention_tier": {
            "type": "string",
            "enum": list(RETENTION_TIERS),
            "description": "Retention warranty tier for post ('48h', '7d', '14d', '30d'); comment uses '48h'.",
        },
        "retention_days": {
            "type": "integer",
            "enum": list(RETENTION_DAYS),
            "description": "Optional numeric retention days matching retention_tier (2, 7, 14, or 30).",
        },
        "schedule_mode": {
            "type": "string",
            "enum": list(SCHEDULE_MODES),
            "description": "'immediate' (default) or 'scheduled'.",
        },
        "scheduled_at": {
            "type": "string",
            "description": "ISO 8601 timestamp with timezone (at least 10 minutes in the future, up to 30 days).",
        },
        "scheduled_at_utc": {
            "type": "string",
            "description": "UTC ISO 8601 timestamp with timezone (alternative to scheduled_at).",
        },
        "client_timezone": {
            "type": "string",
            "description": "IANA timezone name (e.g. 'UTC', 'America/New_York', 'Asia/Shanghai').",
        },
        "reply_as": {
            "type": "string",
            "enum": list(REPLY_AS_MODES),
            "description": "Comment account mode: 'pool' (default) or 'op' (original poster follow-up reply).",
        },
        "parent_author": {
            "type": "string",
            "description": "Optional parent comment author for manual reply targeting.",
        },
        "parent_body": {
            "type": "string",
            "description": "Optional parent comment body excerpt for manual reply targeting.",
        },
        "reply_after_seq": {
            "type": "integer",
            "minimum": 1,
            "description": "Reply after an earlier item sequence number (1-based) in the same batch.",
        },
        "reply_after_item_id": {
            "type": "string",
            "description": "Reply after an existing customer order item ID (mutually exclusive with reply_after_seq).",
        },
        "reply_interval_minutes": {
            "type": "integer",
            "minimum": 11,
            "description": "Custom reply interval in minutes (omit for default 10 minutes; custom >= 11).",
        },
        "reply_delay_seconds": {
            "type": "integer",
            "minimum": 600,
            "description": "Legacy reply delay in seconds (>= 600); prefer reply_interval_minutes.",
        },
    },
}

_SHARED_ORDER_PROPERTIES: dict[str, Any] = {
    "product_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 80,
        "description": "Product ID from seedtopic_list_catalog (post or comment).",
    },
    "items": {
        "type": "array",
        "minItems": 1,
        "maxItems": 50,
        "items": _ORDER_INPUT_SCHEMA,
        "description": "1 to 50 delivery items for this order.",
    },
    "group_id": {
        "type": "string",
        "description": "Optional order group ID (defaults to account's default group).",
    },
    "retention_tier": {
        "type": "string",
        "enum": list(RETENTION_TIERS),
        "description": "Order-level retention tier: '48h' (18 credits), '7d' (38), '14d' (68), '30d' (98) for posts; '48h' for comments.",
    },
    "retention_days": {
        "type": "integer",
        "enum": list(RETENTION_DAYS),
        "description": "Optional numeric retention days matching retention_tier (2, 7, 14, 30).",
    },
    "schedule_mode": {
        "type": "string",
        "enum": list(SCHEDULE_MODES),
        "description": "Order-level schedule mode: 'immediate' or 'scheduled'.",
    },
    "scheduled_at": {
        "type": "string",
        "description": "Order-level ISO 8601 scheduled time with timezone.",
    },
    "scheduled_at_utc": {
        "type": "string",
        "description": "Order-level UTC ISO 8601 scheduled time with timezone.",
    },
    "client_timezone": {
        "type": "string",
        "description": "IANA timezone name (e.g. 'UTC', 'America/Los_Angeles').",
    },
    "tags": {
        "type": "array",
        "maxItems": 5,
        "items": {"type": "string", "minLength": 1, "maxLength": 24},
        "description": "Up to 5 short tags (1-24 chars each).",
    },
}


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "seedtopic_get_account",
        "description": (
            "Get SeedTopic account identity, granted API scopes, credit wallet balance "
            "(available/frozen/spent in POINT minor units & credits), order groups, and API capabilities/quotas. "
            "Calls GET /api/client/v1/me, GET /api/client/v1/wallet, and GET /api/client/v1/capabilities. "
            "查询 SeedTopic 客户账号信息、积分余额、分组与 API 配额能力（只读）。"
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "group_id": {
                    "type": "string",
                    "description": "Optional order group ID to populate wallet group_summary.",
                },
                "include_capabilities": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether to also fetch GET /api/client/v1/capabilities (default true).",
                },
            },
        },
        "annotations": {
            "title": "Get SeedTopic Account & Wallet",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "seedtopic_list_catalog",
        "description": (
            "List orderable SeedTopic Reddit post and comment products (including 4 retention tiers "
            "48h/7d/14d/30d for posts, and pool/OP-reply comment products) via GET /api/client/v1/catalog. "
            "查询可下单的合规发帖与评论商品目录及留存档位（只读）。"
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "page": {"type": "integer", "minimum": 1, "maximum": 100000, "description": "Page number (default 1)."},
                "page_size": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Items per page (1-100, default 20)."},
                "search": {"type": "string", "maxLength": 200, "description": "Case-insensitive product name keyword."},
                "service": {
                    "type": "string",
                    "enum": list(ALLOWED_PUBLIC_SERVICES),
                    "description": "Filter by compliant service type: 'post' or 'comment'.",
                },
            },
        },
        "annotations": {
            "title": "List SeedTopic Product Catalog",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "seedtopic_list_orders",
        "description": (
            "List and filter historical SeedTopic orders with pagination via GET /api/client/v1/orders. "
            "Supports filtering by order_code, status, item_status, service ('post'/'comment'), group_id, "
            "client_reference, and date range (YYYY-MM-DD in Asia/Shanghai time). "
            "分页查询历史订单与状态（只读）。"
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "page": {"type": "integer", "minimum": 1, "maximum": 100000},
                "page_size": {"type": "integer", "minimum": 1, "maximum": 100},
                "id": {"type": "string", "maxLength": 128, "description": "Order UUID or public order_code."},
                "order_no": {"type": "string", "maxLength": 128, "description": "Order number filter."},
                "order_code": {"type": "string", "maxLength": 32, "description": "Public order code (e.g. ST-XXXXXXXX)."},
                "title": {"type": "string", "maxLength": 200, "description": "Post title keyword."},
                "service": {"type": "string", "enum": list(ALLOWED_PUBLIC_SERVICES)},
                "status": {"type": "string", "enum": list(ORDER_STATUSES), "description": "Order aggregate status."},
                "item_status": {"type": "string", "enum": list(ORDER_STATUSES), "description": "Match orders having any item in this status."},
                "group_id": {"type": "string", "maxLength": 128},
                "client_reference": {"type": "string", "maxLength": 128, "description": "Exact match on external client_reference."},
                "date_type": {"type": "string", "enum": ["created", "published"], "description": "Date filter field: 'created' or 'published'."},
                "date_from": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$", "description": "Start date YYYY-MM-DD (inclusive, Beijing time)."},
                "date_to": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$", "description": "End date YYYY-MM-DD (inclusive, Beijing time)."},
            },
        },
        "annotations": {
            "title": "List SeedTopic Orders",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "seedtopic_get_order",
        "description": (
            "Fetch full details for a single SeedTopic order (delivery items, Reddit permalink, "
            "retention warranty status, 24h/48h/72h exposure stages, attention/exception states, and billing) "
            "via GET /api/client/v1/orders/{order_id}. Accepts either order UUID or public order_code (ST-XXXXXXXX). "
            "查询单笔订单明细、发布链接 permalink、质保与异常状态（只读）。"
        ),
        "inputSchema": {
            "type": "object",
            "required": ["order_id"],
            "additionalProperties": False,
            "properties": {
                "order_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "pattern": r"^[A-Za-z0-9_-]{1,128}$",
                    "description": "Order UUID or public order_code (e.g. ST-XXXXXXXX).",
                },
                "public_id_format": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, requests public ST-XXXXXXXX identifiers via X-SeedTopic-Order-Id-Format: public.",
                },
            },
        },
        "annotations": {
            "title": "Get SeedTopic Order Detail",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "seedtopic_preview_order",
        "description": (
            "Run a zero-cost pre-submission check via POST /api/client/v1/order-previews BEFORE creating an order. "
            "Validates target subreddit rules & flairs, calculates exact credit cost & balance sufficiency, "
            "returns required version locks (product_version_id, expected_execution_version, expected_board_versions), "
            "and provides a non-blocking 3-tier (low/medium/high) L1 content removal risk assessment. Does NOT charge credits. "
            "下单前免费预检：核验目标 Subreddit 版规、删除风险三档提示与精确积分试算，不扣费（只读）。"
        ),
        "inputSchema": {
            "type": "object",
            "required": ["product_id", "items"],
            "additionalProperties": False,
            "properties": dict(_SHARED_ORDER_PROPERTIES),
        },
        "annotations": {
            "title": "Preview SeedTopic Order & Subreddit Rules",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "seedtopic_create_order",
        "description": (
            "Create and freeze credits for a compliant Reddit post, comment, or OP follow-up reply (reply_as='op') "
            "order via POST /api/client/v1/orders. WRITE OPERATION that freezes customer credits—always run "
            "seedtopic_preview_order first to confirm subreddit rules, cost, and expected version locks. "
            "Requires a caller-generated idempotency_key (reuse the exact same key when retrying after a timeout). "
            "创建合规发帖/评论/OP原号追评订单（写操作，冻结积分，支持4档留存与定时，强制幂等键防重单）。"
        ),
        "inputSchema": {
            "type": "object",
            "required": ["product_id", "items", "expected_version_id", "idempotency_key"],
            "additionalProperties": False,
            "properties": {
                **_SHARED_ORDER_PROPERTIES,
                "expected_version_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Product version ID returned by seedtopic_preview_order (product_version_id).",
                },
                "expected_execution_version": {
                    "type": "integer",
                    "description": "Execution config version returned by seedtopic_preview_order (required for live production products).",
                },
                "expected_board_versions": {
                    "type": "object",
                    "additionalProperties": {"type": "integer", "minimum": 1},
                    "description": "Map of board_id -> board version returned by seedtopic_preview_order.",
                },
                "client_reference": {
                    "type": "string",
                    "maxLength": 128,
                    "description": "Optional external business reference ID for querying (does NOT replace idempotency_key).",
                },
                "idempotency_key": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "pattern": r"^[A-Za-z0-9_.:-]+$",
                    "description": "Required unique idempotency key sent in Idempotency-Key header. Reuse identical key on retries.",
                },
                "public_id_format": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, requests public ST-XXXXXXXX identifiers in response.",
                },
            },
        },
        "annotations": {
            "title": "Create SeedTopic Order",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "seedtopic_cancel_order",
        "description": (
            "Cancel an unstarted SeedTopic order before dispatch. By default cancels a scheduled order via "
            "POST /api/client/v1/orders/{order_id}/cancel (empty body). When order_item_id is also provided, "
            "cancels that specific delivery item via POST /api/client/v1/order-items/{order_item_id}/cancel. "
            "Requires idempotency_key and orders:cancel API scope. "
            "取消未开始派发的排期订单或指定交付项（写操作，需幂等键）。"
        ),
        "inputSchema": {
            "type": "object",
            "required": ["order_id", "idempotency_key"],
            "additionalProperties": False,
            "properties": {
                "order_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "pattern": r"^[A-Za-z0-9_-]{1,128}$",
                    "description": "Order UUID or public order_code (ST-XXXXXXXX) to cancel.",
                },
                "idempotency_key": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "pattern": r"^[A-Za-z0-9_.:-]+$",
                    "description": "Required unique idempotency key sent in Idempotency-Key header.",
                },
                "order_item_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "pattern": r"^[A-Za-z0-9_-]{1,128}$",
                    "description": "Optional specific order item ID; if set, calls POST /api/client/v1/order-items/{order_item_id}/cancel.",
                },
                "reason": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 500,
                    "description": "Cancellation reason (used when order_item_id is provided; default 'Cancelled via SeedTopic MCP').",
                },
            },
        },
        "annotations": {
            "title": "Cancel SeedTopic Order",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
]


def _require_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (minimum <= value <= maximum):
        raise ValidationError(
            "INVALID_ARGUMENT",
            f"{name} must be an integer between {minimum} and {maximum}.",
            details={"field": name},
        )
    return value


def _require_str(value: Any, name: str, max_length: int = 2048, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValidationError("INVALID_ARGUMENT", f"{name} must be a string.", details={"field": name})
    if not allow_empty and not value.strip():
        raise ValidationError("INVALID_ARGUMENT", f"{name} must be a non-empty string.", details={"field": name})
    if len(value) > max_length:
        raise ValidationError(
            "INVALID_ARGUMENT",
            f"{name} exceeds maximum length of {max_length}.",
            details={"field": name},
        )
    return value


def _validate_order_items(raw_items: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_items, list) or not (1 <= len(raw_items) <= 50):
        raise ValidationError(
            "INVALID_ARGUMENT",
            "items must be a non-empty list of 1 to 50 order item objects.",
            details={"field": "items"},
        )
    allowed_keys = set(_ORDER_INPUT_SCHEMA["properties"].keys())
    cleaned: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_items, 1):
        if not isinstance(entry, dict):
            raise ValidationError(
                "INVALID_ARGUMENT",
                f"items[{idx - 1}] must be an object.",
                details={"field": f"items.{idx - 1}"},
            )
        unknown = sorted(set(entry.keys()) - allowed_keys)
        if unknown:
            raise ValidationError(
                "INVALID_ARGUMENT",
                f"items[{idx - 1}] contains unsupported fields: {', '.join(unknown)}.",
                details={"field": f"items.{idx - 1}", "unknown_fields": unknown},
            )
        _require_str(entry.get("target"), f"items[{idx - 1}].target", 2048)
        if "reply_as" in entry and entry["reply_as"] not in REPLY_AS_MODES:
            raise ValidationError(
                "INVALID_ARGUMENT",
                f"items[{idx - 1}].reply_as must be 'pool' or 'op'.",
                details={"field": f"items.{idx - 1}.reply_as"},
            )
        if "retention_tier" in entry and entry["retention_tier"] not in RETENTION_TIERS:
            raise ValidationError(
                "INVALID_ARGUMENT",
                f"items[{idx - 1}].retention_tier must be one of {', '.join(RETENTION_TIERS)}.",
                details={"field": f"items.{idx - 1}.retention_tier"},
            )
        if "schedule_mode" in entry and entry["schedule_mode"] not in SCHEDULE_MODES:
            raise ValidationError(
                "INVALID_ARGUMENT",
                f"items[{idx - 1}].schedule_mode must be 'immediate' or 'scheduled'.",
                details={"field": f"items.{idx - 1}.schedule_mode"},
            )
        cleaned.append(dict(entry))
    return cleaned


def _build_order_payload(args: Mapping[str, Any], *, creating: bool) -> dict[str, Any]:
    product_id = _require_str(args.get("product_id"), "product_id", 80)
    items = _validate_order_items(args.get("items"))
    payload: dict[str, Any] = {
        "product_id": product_id,
        "items": items,
    }
    optional_keys = (
        "group_id",
        "retention_tier",
        "retention_days",
        "schedule_mode",
        "scheduled_at",
        "scheduled_at_utc",
        "client_timezone",
        "tags",
    )
    for key in optional_keys:
        if key in args and args[key] is not None:
            if key == "retention_tier" and args[key] not in RETENTION_TIERS:
                raise ValidationError(
                    "INVALID_ARGUMENT",
                    f"retention_tier must be one of {', '.join(RETENTION_TIERS)}.",
                    details={"field": "retention_tier"},
                )
            if key == "retention_days" and (isinstance(args[key], bool) or args[key] not in RETENTION_DAYS):
                raise ValidationError(
                    "INVALID_ARGUMENT",
                    f"retention_days must be one of {list(RETENTION_DAYS)}.",
                    details={"field": "retention_days"},
                )
            if key == "schedule_mode" and args[key] not in SCHEDULE_MODES:
                raise ValidationError(
                    "INVALID_ARGUMENT",
                    "schedule_mode must be 'immediate' or 'scheduled'.",
                    details={"field": "schedule_mode"},
                )
            payload[key] = args[key]

    if creating:
        payload["expected_version_id"] = _require_str(args.get("expected_version_id"), "expected_version_id", 128)
        if "expected_execution_version" in args and args["expected_execution_version"] is not None:
            if isinstance(args["expected_execution_version"], bool) or not isinstance(args["expected_execution_version"], int):
                raise ValidationError(
                    "INVALID_ARGUMENT",
                    "expected_execution_version must be an integer.",
                    details={"field": "expected_execution_version"},
                )
            payload["expected_execution_version"] = args["expected_execution_version"]
        if "expected_board_versions" in args and args["expected_board_versions"] is not None:
            if not isinstance(args["expected_board_versions"], dict):
                raise ValidationError(
                    "INVALID_ARGUMENT",
                    "expected_board_versions must be an object mapping board_id to integer version.",
                    details={"field": "expected_board_versions"},
                )
            payload["expected_board_versions"] = dict(args["expected_board_versions"])
        if "client_reference" in args and args["client_reference"] is not None:
            payload["client_reference"] = _require_str(args["client_reference"], "client_reference", 128)

    return payload


def _meta(resp: APIResponse) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if resp.request_id:
        out["request_id"] = resp.request_id
    if resp.environment:
        out["environment"] = resp.environment
    if resp.rate_limit:
        out["rate_limit"] = resp.rate_limit
    return out


def _minor_to_credits(minor: Any) -> float | None:
    if isinstance(minor, (int, float)) and not isinstance(minor, bool):
        return round(float(minor) / 100.0, 2)
    return None


def _handle_get_account(client: SeedTopicClient, args: Mapping[str, Any]) -> dict[str, Any]:
    group_id = args.get("group_id")
    if group_id is not None:
        group_id = validate_resource_id(group_id, "group_id")
    include_caps = args.get("include_capabilities", True)
    if not isinstance(include_caps, bool):
        raise ValidationError("INVALID_ARGUMENT", "include_capabilities must be a boolean.")

    account_data: dict[str, Any] | None = None
    wallet_data: dict[str, Any] | None = None
    capabilities_data: dict[str, Any] | None = None
    request_ids: dict[str, str] = {}
    scope_warnings: list[dict[str, Any]] = []
    environment: str | None = None

    try:
        me_resp = client.request("GET", "/me")
        account_data = me_resp.data
        environment = me_resp.environment or (account_data.get("environment") if isinstance(account_data, dict) else None)
        if me_resp.request_id:
            request_ids["me"] = me_resp.request_id
    except SeedTopicAPIError as err:
        if err.status == 403 and err.code == "SCOPE_REQUIRED":
            scope_warnings.append({"endpoint": "/me", "code": err.code, "message": err.message})
        else:
            raise

    wallet_query = {"group_id": group_id} if group_id else None
    try:
        wallet_resp = client.request("GET", "/wallet", query=wallet_query)
        wallet_data = wallet_resp.data
        environment = environment or wallet_resp.environment
        if wallet_resp.request_id:
            request_ids["wallet"] = wallet_resp.request_id
    except SeedTopicAPIError as err:
        if err.status == 403 and err.code == "SCOPE_REQUIRED" and account_data is not None:
            scope_warnings.append({"endpoint": "/wallet", "code": err.code, "message": err.message})
        else:
            raise

    if include_caps and account_data is not None:
        try:
            cap_resp = client.request("GET", "/capabilities")
            capabilities_data = cap_resp.data
            if cap_resp.request_id:
                request_ids["capabilities"] = cap_resp.request_id
        except SeedTopicAPIError as err:
            if err.status == 403 and err.code == "SCOPE_REQUIRED":
                scope_warnings.append({"endpoint": "/capabilities", "code": err.code, "message": err.message})
            else:
                raise

    if account_data is None and wallet_data is None:
        raise SeedTopicAPIError(
            "SCOPE_REQUIRED",
            "API key lacks both account:read and wallet:read scopes.",
            status=403,
        )

    wallet_credits = None
    if isinstance(wallet_data, dict):
        wallet_credits = {
            "unit": "credits (1 credit = 100 POINT minor units)",
            "available_credits": _minor_to_credits(wallet_data.get("available_minor")),
            "frozen_credits": _minor_to_credits(wallet_data.get("frozen_minor")),
            "recharged_credits": _minor_to_credits(wallet_data.get("recharged_minor")),
            "spent_credits": _minor_to_credits(wallet_data.get("spent_minor")),
        }

    result: dict[str, Any] = {
        "ok": True,
        "environment": environment,
        "account": account_data,
        "wallet": wallet_data,
        "wallet_credits": wallet_credits,
        "capabilities": capabilities_data,
        "request_ids": request_ids,
    }
    if scope_warnings:
        result["scope_warnings"] = scope_warnings
    return result


def _handle_list_catalog(client: SeedTopicClient, args: Mapping[str, Any]) -> dict[str, Any]:
    query: dict[str, Any] = {}
    if "page" in args and args["page"] is not None:
        query["page"] = _require_int(args["page"], "page", 1, 100000)
    if "page_size" in args and args["page_size"] is not None:
        query["page_size"] = _require_int(args["page_size"], "page_size", 1, 100)
    if "search" in args and args["search"] is not None:
        query["search"] = _require_str(args["search"], "search", 200, allow_empty=True)
    if "service" in args and args["service"] is not None:
        service = _require_str(args["service"], "service", 32)
        if service not in ALLOWED_PUBLIC_SERVICES:
            raise ValidationError(
                "INVALID_ARGUMENT",
                "service must be 'post' or 'comment'.",
                details={"field": "service", "allowed": list(ALLOWED_PUBLIC_SERVICES)},
            )
        query["service"] = service

    resp = client.request("GET", "/catalog", query=query)
    data = dict(resp.data) if isinstance(resp.data, dict) else {"items": []}
    raw_items = data.get("items") if isinstance(data.get("items"), list) else []
    filtered_items = [
        item for item in raw_items
        if isinstance(item, dict) and item.get("service") in ALLOWED_PUBLIC_SERVICES
    ]
    if len(filtered_items) != len(raw_items):
        removed = len(raw_items) - len(filtered_items)
        data["items"] = filtered_items
        if isinstance(data.get("total"), int):
            data["total"] = max(len(filtered_items), data["total"] - removed)

    return {
        "ok": True,
        **data,
        "meta": _meta(resp),
    }


def _handle_list_orders(client: SeedTopicClient, args: Mapping[str, Any]) -> dict[str, Any]:
    query: dict[str, Any] = {}
    if "page" in args and args["page"] is not None:
        query["page"] = _require_int(args["page"], "page", 1, 100000)
    if "page_size" in args and args["page_size"] is not None:
        query["page_size"] = _require_int(args["page_size"], "page_size", 1, 100)

    if "service" in args and args["service"] is not None:
        service = _require_str(args["service"], "service", 32)
        if service not in ALLOWED_PUBLIC_SERVICES:
            raise ValidationError(
                "INVALID_ARGUMENT",
                "service must be 'post' or 'comment'.",
                details={"field": "service"},
            )
        query["service"] = service

    for status_field in ("status", "item_status"):
        if status_field in args and args[status_field] is not None:
            val = _require_str(args[status_field], status_field, 32)
            if val not in ORDER_STATUSES:
                raise ValidationError(
                    "INVALID_ARGUMENT",
                    f"{status_field} must be one of {', '.join(ORDER_STATUSES)}.",
                    details={"field": status_field},
                )
            query[status_field] = val

    if "date_type" in args and args["date_type"] is not None:
        dt = _require_str(args["date_type"], "date_type", 16)
        if dt not in ("created", "published"):
            raise ValidationError(
                "INVALID_ARGUMENT",
                "date_type must be 'created' or 'published'.",
                details={"field": "date_type"},
            )
        query["date_type"] = dt

    for str_field in ("id", "order_no", "order_code", "title", "group_id", "client_reference", "date_from", "date_to"):
        if str_field in args and args[str_field] is not None:
            query[str_field] = _require_str(args[str_field], str_field, 200)

    resp = client.request("GET", "/orders", query=query)
    data = dict(resp.data) if isinstance(resp.data, dict) else {"items": []}
    return {
        "ok": True,
        **data,
        "meta": _meta(resp),
    }


def _handle_get_order(client: SeedTopicClient, args: Mapping[str, Any]) -> dict[str, Any]:
    order_id = validate_resource_id(args.get("order_id"), "order_id")
    public_id_format = args.get("public_id_format", False)
    if not isinstance(public_id_format, bool):
        raise ValidationError("INVALID_ARGUMENT", "public_id_format must be a boolean.")
    extra_headers = {"X-SeedTopic-Order-Id-Format": "public"} if public_id_format else None
    resp = client.request("GET", f"/orders/{order_id}", extra_headers=extra_headers)
    data = dict(resp.data) if isinstance(resp.data, dict) else {"order": resp.data}
    return {
        "ok": True,
        **data,
        "meta": _meta(resp),
    }


def _handle_preview_order(client: SeedTopicClient, args: Mapping[str, Any]) -> dict[str, Any]:
    payload = _build_order_payload(args, creating=False)
    risk_assessment = assess_preview_items(payload["items"])
    resp = client.request("POST", "/order-previews", body=payload)
    data = dict(resp.data) if isinstance(resp.data, dict) else {}
    return {
        "ok": True,
        **data,
        "amount_credits": _minor_to_credits(data.get("amount_minor")),
        "content_risk_precheck": risk_assessment,
        "meta": _meta(resp),
    }


def _handle_create_order(client: SeedTopicClient, args: Mapping[str, Any]) -> dict[str, Any]:
    idempotency_key = validate_idempotency_key(args.get("idempotency_key"), "idempotency_key")
    payload = _build_order_payload(args, creating=True)
    public_id_format = args.get("public_id_format", False)
    if not isinstance(public_id_format, bool):
        raise ValidationError("INVALID_ARGUMENT", "public_id_format must be a boolean.")
    extra_headers = {"X-SeedTopic-Order-Id-Format": "public"} if public_id_format else None
    resp = client.request(
        "POST",
        "/orders",
        body=payload,
        idempotency_key=idempotency_key,
        extra_headers=extra_headers,
    )
    data = dict(resp.data) if isinstance(resp.data, dict) else {"order": resp.data}
    return {
        "ok": True,
        **data,
        "meta": _meta(resp),
    }


def _handle_cancel_order(client: SeedTopicClient, args: Mapping[str, Any]) -> dict[str, Any]:
    order_id = validate_resource_id(args.get("order_id"), "order_id")
    idempotency_key = validate_idempotency_key(args.get("idempotency_key"), "idempotency_key")
    order_item_id = args.get("order_item_id")
    if order_item_id is not None and order_item_id != "":
        validated_item_id = validate_resource_id(order_item_id, "order_item_id")
        reason = args.get("reason")
        reason_str = (
            _require_str(reason, "reason", 500)
            if reason is not None
            else "Cancelled via SeedTopic MCP"
        )
        resp = client.request(
            "POST",
            f"/order-items/{validated_item_id}/cancel",
            body={"reason": reason_str},
            idempotency_key=idempotency_key,
        )
        cancel_scope = "order_item"
    else:
        resp = client.request(
            "POST",
            f"/orders/{order_id}/cancel",
            body={},
            idempotency_key=idempotency_key,
        )
        cancel_scope = "order_schedule"

    data = dict(resp.data) if isinstance(resp.data, dict) else {"result": resp.data}
    return {
        "ok": True,
        "cancel_scope": cancel_scope,
        **data,
        "meta": _meta(resp),
    }


ToolHandler = Callable[[SeedTopicClient, Mapping[str, Any]], dict[str, Any]]

TOOL_HANDLERS: dict[str, ToolHandler] = {
    "seedtopic_get_account": _handle_get_account,
    "seedtopic_list_catalog": _handle_list_catalog,
    "seedtopic_list_orders": _handle_list_orders,
    "seedtopic_get_order": _handle_get_order,
    "seedtopic_preview_order": _handle_preview_order,
    "seedtopic_create_order": _handle_create_order,
    "seedtopic_cancel_order": _handle_cancel_order,
}


def list_tools() -> list[dict[str, Any]]:
    return [dict(tool) for tool in TOOL_DEFINITIONS]


def execute_tool(
    name: str,
    arguments: Mapping[str, Any],
    *,
    client: SeedTopicClient | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    handler = TOOL_HANDLERS.get(name)
    if handler is None:
        raise KeyError(f"Unknown tool: {name}")

    # Validate high-risk path/idempotency inputs before reading credentials or touching network
    if name == "seedtopic_get_order":
        validate_resource_id(arguments.get("order_id"), "order_id")
    elif name == "seedtopic_cancel_order":
        validate_resource_id(arguments.get("order_id"), "order_id")
        validate_idempotency_key(arguments.get("idempotency_key"), "idempotency_key")
        if arguments.get("order_item_id") not in (None, ""):
            validate_resource_id(arguments.get("order_item_id"), "order_item_id")
    elif name == "seedtopic_create_order":
        validate_idempotency_key(arguments.get("idempotency_key"), "idempotency_key")

    active_client = client or SeedTopicClient(environ=os.environ if environ is None else environ)
    return handler(active_client, arguments)


__all__ = [
    "ALLOWED_PUBLIC_SERVICES",
    "TOOL_DEFINITIONS",
    "TOOL_HANDLERS",
    "SeedTopicMCPError",
    "execute_tool",
    "list_tools",
]
