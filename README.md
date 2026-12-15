# mcptun

Self-hosted, single-binary Rust remote MCP development gateway.

```text
MCP Client (Claude / ChatGPT / Cursor / curl)
    │  HTTPS Streamable HTTP (POST /d/<workspace-id>/mcp)
    ▼
Cloudflare Tunnel (optional) ──▶ mcptun relay public plane (:8787)
                                      ▲           ▲
             Admin Dashboard (:8788,  │           │ Outbound-only WSS (/agent/ws)
             loopback-only) ──────────┘           │
                                            mcptun join (dev machine)
                                                  │
                                            Workspace-bounded tools
                     (list_dir, find_files, read_file, read_many_files, search,
                       edit_file, write_file, move_file, delete_file, exec_command)
```

## 30-Second Local Demo

```bash
# 1. Inspect kernel & Landlock LSM readiness
mcptun doctor --dir .

# 2. Terminal 1: Start Relay
#    - :8787 serves public /agent/ws and /d/<ws>/mcp
#    - :8788 serves local-only Web Dashboard & /api/admin/*
mcptun relay

# 3. Terminal 2: Join your dev directory (read-only by default; add --allow-edit for atomic edits)
MCPTUN_PAIR_TOKEN=<pair_...> mcptun join http://127.0.0.1:8787 . --allow-edit

# 4. Open Dashboard in browser: http://127.0.0.1:8788/
```

## Cloudflare Tunnel (Instant Public HTTPS)

### Option A: Quick Tunnel (zero account setup, instant `trycloudflare.com` URL)

Enter `nix develop` (bundles `cloudflared`) or ensure `cloudflared` is installed:

```bash
# Terminal 1: Launches Relay + managed cloudflared Quick Tunnel.
# Automatically enables per-workspace MCP Bearer auth and prints a ready-to-copy
# `MCPTUN_PAIR_TOKEN=... mcptun join https://<random>.trycloudflare.com .` command.
mcptun relay --cf-tunnel

# Terminal 2: Connect any machine outbound over HTTPS/WSS
MCPTUN_PAIR_TOKEN=<pair_...> mcptun join https://<random>.trycloudflare.com . --allow-edit
```

Open the **local-only** Dashboard at `http://127.0.0.1:8788/` to copy the workspace's HTTPS MCP URL + `Authorization: Bearer mcp_...` snippet, test tools live, or rotate/revoke tokens.

### Option B: Named Tunnel (custom domain like `mcp.example.com`)

Managed via token:

```bash
export CLOUDFLARED_TOKEN="<your-cloudflare-tunnel-token>"
mcptun relay --public-url https://mcp.example.com --cf-tunnel-token "$CLOUDFLARED_TOKEN"
```

Or run `cloudflared` separately with [deploy/cloudflared-config.example.yml](deploy/cloudflared-config.example.yml) pointing strictly at `http://127.0.0.1:8787`:

```bash
mcptun relay --public-url https://mcp.example.com
```

## Test with `curl` (Streamable HTTP)

```bash
# Replace <MCP_TOKEN> when Bearer auth is active (enabled automatically for tunnels)
curl -s https://<host>/d/mcptun/mcp \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <MCP_TOKEN>' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}' | jq .

curl -s https://<host>/d/mcptun/mcp \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <MCP_TOKEN>' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_dir","arguments":{}}}' | jq .
```

## Standalone Local MCP Mode

```bash
mcptun up . --listen 127.0.0.1:8789
```

## NixOS Development & Disk Guard

```bash
nix develop
cargo test --workspace
cargo build --release -p mcptun-cli
./scripts/trim-target.sh     # enforce <= 1024 MiB target/ (override with MAX_TARGET_MB)
# Optional: cargo clean --release   or   cargo sweep --maxsize 1024
```

## Security & OAuth 2.1 Guarantees

- **Built-in OAuth 2.1 Authorization Server**: Exposes RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource/...`), RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`), PKCE S256, CIMD (`client_id_metadata_document_supported: true`), DCR (`/oauth/register`), static client registration in Dashboard, refresh token rotation, and workspace-scoped grant revocation.
- **Split public vs. admin planes**: Public tunnel port (`:8787`) serves ONLY `/`, `/healthz`, `/agent/ws`, `/d/{id}/mcp`, and OAuth 2.1 endpoints. Admin Dashboard and `/api/admin/*` bind strictly to loopback (`:8788`) and explicitly reject proxied headers (`CF-Ray`, `CF-Connecting-IP`, `X-Forwarded-For`, `Forwarded`).
- **Auto-armed MCP Bearer auth**: Exposing Relay via `--cf-tunnel`, `--cf-tunnel-token`, or `--public-url` automatically enables per-workspace Bearer authentication (rotatable from the Dashboard).
- **Token- & latency-optimized MCP transport**: Compact plain-text `content` responses (no duplicated `structuredContent` or pretty-JSON escaping), `search` `context_lines`/`files_only`, streaming `read_file` with optional `include_sha256: false`, `gzip`/`br` HTTP compression, and `TCP_NODELAY` on Agent sockets.
- **Outbound-only Agent**: Dev machines never open inbound ports; 15s WebSocket control pings keep Cloudflare Tunnel connections alive.
- **Workspace containment & dual-backend `exec` sandbox**: `..`, absolute paths, external symlinks, `.git` metadata writes, and non-regular files are rejected; write tools (`edit_file`, `write_file`, `move_file`) default to disabled unless `--allow-edit` is passed, `delete_file` is separately gated behind `--allow-delete`, and edits/overwrites enforce `expected_sha256` optimistic locking with atomic temp-file writes and unified diff output. Command execution (`exec_command`) requires `--allow-exec` (network disabled by default unless `--allow-net`), running inside Tier 1 Bubblewrap (`--tmpfs /`, strict `/nix/store` + system ro-binds, `.git` ro-lock, `.env*` `/dev/null` masking) or asymmetrically degraded read-only Tier 2 Linux Landlock (`PR_SET_NO_NEW_PRIVS`, TCP isolation on ABI v4+).
