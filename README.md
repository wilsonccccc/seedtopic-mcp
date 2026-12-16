# SeedTopic MCP Server (`v0.1.0`)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-pocketaigc-seedtopic-mcp-ca79c0cb/badge.svg)](https://www.tensorblock.co/mcp/servers/github-pocketaigc-seedtopic-mcp-ca79c0cb)

**Official zero-dependency Python 3.10+ Model Context Protocol (MCP) server for AI agents** — preview subreddit rules, run 3-tier deletion-risk checks, and manage compliant Reddit posts, comments, and original-poster (OP) follow-up replies via the public **SeedTopic Customer REST API v1** (`https://seedtopic.com/api/client/v1/*`).

**SeedTopic 官方零依赖 MCP 服务器（Python 3.10+ 原生标准库，JSON-RPC 2.0 over stdio）** —— 让 **Claude Desktop、Cursor、Codex CLI、Antigravity** 及任何标准 MCP 客户端通过公开的 SeedTopic 客户 REST API v1（`https://seedtopic.com/api/client/v1/*`）安全、幂等地完成 Subreddit 版规与三档删除风险预检，以及合规 Reddit 发帖、评论与 OP 原号追评管理。

---

## Highlights / 核心特性

- **Zero External Dependencies / 零第三方依赖**：Built 100% on the Python 3.10+ standard library (`urllib`, `json`, `ssl`, `argparse`). Fast startup, minimal supply-chain surface.
- **Compliant Publishing Scope / 合规发布边界**：Exposes strictly compliant `post` (`48h` / `7d` / `14d` / `30d` retention tiers), `comment` (`reply_as="pool"`), and OP follow-up reply (`reply_as="op"`) workflows, plus read-only account/catalog/order lookup, zero-cost pre-submission rule & deletion-risk checks, and pre-dispatch cancellation.
- **Built-in Diagnostics & Config Generator / 内置离线自检与配置生成**：Includes `--version`, `--list-tools`, `--self-check`, and `--print-config <client>` with zero plaintext secret output.
- **Hardened Security by Default / 默认安全加固**：Strict HTTPS-only base URL enforcement, disabled 3xx redirects, strict resource ID path-traversal protection, and automatic secret redaction.

---

## Quickstart (1-Line Zero Install) / 一行零安装上手

### 1. Create a Scoped API Key / 获取最小权限 API Key

Sign in to the SeedTopic Console and create a scoped Customer API key at:
登录 SeedTopic 控制台并在 API 中心签发最小权限密钥：

- **API Center**: [https://seedtopic.com/app#api-center](https://seedtopic.com/app#api-center)

### 2. Run Directly with `uvx` / 使用 `uvx` 一行直跑

```bash
# Verify version / 验证版本
uvx --from git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0 seedtopic-mcp --version

# Offline runtime & config self-check (0 network calls, never prints your key)
SEEDTOPIC_API_KEY="st_live_YOUR_API_KEY" \
  uvx --from git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0 seedtopic-mcp --self-check

# Start stdio MCP server / 启动标准 stdio MCP 服务
SEEDTOPIC_API_KEY="st_live_YOUR_API_KEY" \
  uvx --from git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0 seedtopic-mcp
```

### Alternative: Install via `pip` / 可选：`pip` 安装

```bash
# Install directly from GitHub release tag
pip install "git+https://github.com/Pocketaigc/seedtopic-mcp.git@v0.1.0"

# Or install from the GitHub Release wheel (.whl)
pip install https://github.com/Pocketaigc/seedtopic-mcp/releases/download/v0.1.0/seedtopic_mcp-0.1.0-py3-none-any.whl
```

After installing with `pip`, you can invoke `seedtopic-mcp` directly (or `python3 -m seedtopic_mcp`).

---

## Plug-and-Play Client Configs / 主流客户端即插即用配置

Replace `st_live_YOUR_API_KEY` with a scoped key generated at [https://seedtopic.com/app#api-center](https://seedtopic.com/app#api-center). You can also generate any of these snippets via:

```bash
uvx --from git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0 seedtopic-mcp --print-config claude-desktop
uvx --from git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0 seedtopic-mcp --print-config cursor
uvx --from git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0 seedtopic-mcp --print-config codex
uvx --from git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0 seedtopic-mcp --print-config antigravity
```

> If you installed via `pip`, you may replace `"command": "uvx", "args": ["--from", "...", "seedtopic-mcp"]` with `"command": "seedtopic-mcp", "args": []`.

### 1. Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "seedtopic": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0",
        "seedtopic-mcp"
      ],
      "env": {
        "SEEDTOPIC_API_KEY": "st_live_YOUR_API_KEY"
      }
    }
  }
}
```

### 2. Cursor

Add to `~/.cursor/mcp.json` (user-scoped config recommended so credentials never enter git):

```json
{
  "mcpServers": {
    "seedtopic": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0",
        "seedtopic-mcp"
      ],
      "env": {
        "SEEDTOPIC_API_KEY": "st_live_YOUR_API_KEY"
      }
    }
  }
}
```

### 3. Codex CLI

Add to `~/.codex/config.toml` (inherits `SEEDTOPIC_API_KEY` from your shell environment — zero plaintext secret stored in config):

```toml
[mcp_servers.seedtopic]
command = "uvx"
args = ["--from", "git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0", "seedtopic-mcp"]
env_vars = ["SEEDTOPIC_API_KEY"]
```

Then export your key in your shell before running Codex:

```bash
export SEEDTOPIC_API_KEY="st_live_YOUR_API_KEY"
```

### 4. Antigravity

Add to your local Antigravity `mcp_config.json`:

```json
{
  "mcpServers": {
    "seedtopic": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/Pocketaigc/seedtopic-mcp@v0.1.0",
        "seedtopic-mcp"
      ],
      "env": {
        "SEEDTOPIC_API_KEY": "st_live_YOUR_API_KEY"
      }
    }
  }
}
```

---

## Tool Reference (7 Tools) / 7 个官方工具速查表

| Tool Name | Mode | REST API v1 Endpoint | Scope | Description / 说明 |
| --- | --- | --- | --- | --- |
| `seedtopic_get_account` | Read-only | `GET /api/client/v1/me` + `/wallet` + `/capabilities` | `account:read`, `wallet:read` | Fetch account identity, credit balance (minor units & credits), groups, and quotas. / 查询账号身份、积分余额、分组与配额。 |
| `seedtopic_list_catalog` | Read-only | `GET /api/client/v1/catalog` | `account:read` | List compliant `post` (`48h`/`7d`/`14d`/`30d`) and `comment` products. / 查询合规发帖与评论商品目录及留存档位。 |
| `seedtopic_list_orders` | Read-only | `GET /api/client/v1/orders` | `orders:read` | Paginated order list with status, `order_code`, `client_reference`, and date filters. / 分页查询历史订单与状态。 |
| `seedtopic_get_order` | Read-only | `GET /api/client/v1/orders/{order_id}` | `orders:read` | Full order detail: verified Reddit `permalink`, retention warranty, exposure stages, and billing. / 查询单笔订单明细、permalink 与质保状态。 |
| `seedtopic_preview_order` | Read-only (0 cost) | `POST /api/client/v1/order-previews` | `orders:write` | Zero-cost subreddit rule & flair check, 3-tier (`low`/`medium`/`high`) L1 deletion-risk advisory, exact quote, and version locks. / 下单前免费版规预检、三档删除风险提示与精确报价。 |
| `seedtopic_create_order` | Write (Idempotent) | `POST /api/client/v1/orders` | `orders:write` | Create compliant `post`, `comment`, or OP follow-up (`reply_as="op"`) order with `Idempotency-Key`, 4 retention tiers, and optional `scheduled_at`. / 创建合规订单（强制幂等键防重单）。 |
| `seedtopic_cancel_order` | Write (Idempotent) | `POST /api/client/v1/orders/{order_id}/cancel` (or `/order-items/{order_item_id}/cancel`) | `orders:cancel` | Cancel an unstarted scheduled order or specific unstarted delivery item before dispatch. / 取消未开始派发的排期订单或指定交付项。 |

### Recommended Agent Workflow / 推荐工作流

```text
seedtopic_get_account
  -> seedtopic_list_catalog
  -> seedtopic_preview_order   (zero-cost subreddit rules, 3-tier deletion risk, balance & version locks)
  -> seedtopic_create_order    (pass expected_version_id, expected_execution_version, expected_board_versions, idempotency_key)
  -> seedtopic_get_order       (poll delivery status, verified permalink & retention warranty)
```

1. **Preview first (`seedtopic_preview_order`)**: Validate target subreddit rules, required flairs, credit quote, and `content_risk_precheck.overall_risk_level` (`low` / `medium` / `high`) at zero credit cost.
2. **Create with idempotency (`seedtopic_create_order`)**: Pass the version locks returned by preview plus a unique caller-generated `idempotency_key`. On network timeout, retry with the **exact same payload and `idempotency_key`** to prevent duplicate orders.
3. **Track or cancel (`seedtopic_get_order` / `seedtopic_cancel_order`)**: Poll delivery status and verified Reddit permalinks, or cancel scheduled items before dispatch cutoff.

---

## CLI Diagnostics & Environment Variables / 命令行自检与环境变量

| Variable | Required | Default | Description / 说明 |
| --- | --- | --- | --- |
| `SEEDTOPIC_API_KEY` | Yes (for tool calls) | None | Scoped Customer API key from [https://seedtopic.com/app#api-center](https://seedtopic.com/app#api-center) (`st_live_...` or `st_test_...`). |
| `SEEDTOPIC_API_BASE_URL` | No | `https://seedtopic.com` | Optional bare HTTPS origin override (omit `/api/client/v1`). `http://` is allowed **only** for loopback (`127.0.0.1` / `localhost` / `::1`). |
| `SEEDTOPIC_CA_FILE` | No | System trust store | Optional PEM CA bundle path for corporate TLS inspection (TLS verification always stays enabled). |
| `SEEDTOPIC_API_TIMEOUT_SECONDS` | No | `30` | HTTP request timeout in seconds (clamped to `1..120`). |

### `--self-check` Exit Codes / 自检退出码

| Exit Code | Status | Meaning / 说明 |
| --- | --- | --- |
| `0` | `ok` | Python `>= 3.10`, base URL, API key format, optional CA file, and timeout are all valid. / 全部通过，可直接启动。 |
| `2` | `missing_api_key` | Runtime and base URL are valid, but `SEEDTOPIC_API_KEY` is not set yet. / 环境合法但尚未配置 API Key。 |
| `1` | `error` | Unsupported Python (`< 3.10`), insecure/invalid base URL, malformed API key, invalid CA file, or invalid timeout. / 配置或运行环境存在错误。 |

---

## Security / 安全说明

- **Strict HTTPS-only base URL**: Plaintext `http://` is blocked for all remote hosts to protect `SEEDTOPIC_API_KEY` in transit (`http://` is restricted strictly to loopback addresses for local mock/testing). Embedded URL credentials, paths, queries, fragments, and control characters are rejected.
- **No redirect token leakage**: HTTP `3xx` redirects are explicitly disabled in the HTTP client (`_NoRedirectHandler`) so `Authorization: Bearer ...` headers are never forwarded across origins.
- **Path-traversal protection**: `order_id`, `order_item_id`, and `group_id` are strictly validated against `^[A-Za-z0-9_-]{1,128}$` before URL construction, blocking `../`, slashes, and query injection before any network call is attempted.
- **Zero plaintext secret logging**: `SEEDTOPIC_API_KEY` and `Bearer` tokens are automatically redacted from `--self-check` output, structured tool errors, upstream error echoes, and `stderr` logs. `stdout` is strictly reserved for JSON-RPC 2.0 frames in server mode.

---

## Official Documentation & Support / 官方文档与支持

- **API Documentation**: [https://seedtopic.com/api-docs](https://seedtopic.com/api-docs)
- **Reddit Marketing API Overview**: [https://seedtopic.com/features/reddit-marketing-api](https://seedtopic.com/features/reddit-marketing-api)
- **API Key Management**: [https://seedtopic.com/app#api-center](https://seedtopic.com/app#api-center)
- **Support**: [support@seedtopic.com](mailto:support@seedtopic.com)

> **Independent Platform Notice**: SeedTopic (`seedtopic.com`) is an independent software platform and is not affiliated with, sponsored by, or endorsed by Reddit, Inc.

## License

MIT License — see [LICENSE](LICENSE).
