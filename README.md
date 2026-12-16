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
        (list_dir, find_files, read_files, search, edit_files,
         run_command, jobs, project_context, git, worktrees, checks)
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

Open the **local-only** Dashboard at `http://127.0.0.1:8788/` to copy a configuration keyed by the public workspace ID, probe workspace readiness, inspect the tool catalog, or rotate/revoke tokens.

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
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}' | jq .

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
./scripts/check.sh           # fmt + check-deps + clippy -D warnings + workspace tests
cargo run -p mcptun -- doctor --dir .
cargo build --release -p mcptun
./scripts/trim-target.sh     # enforce <= 1024 MiB target/ (override with MAX_TARGET_MB)
# Optional: cargo clean --release   or   cargo sweep --maxsize 1024
```

## Security & OAuth 2.1 Guarantees

- **Built-in OAuth 2.1 Authorization Server**: Exposes RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource/...`), RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`), PKCE S256, CIMD (`client_id_metadata_document_supported: true`), DCR (`/oauth/register`), static client registration in Dashboard, refresh token rotation, and workspace-scoped grant revocation. MCP HTTP endpoints negotiate up to protocol version `2025-11-25` and strictly validate `MCP-Protocol-Version`.
- **Split public vs. admin planes**: Public tunnel port (`:8787`) serves ONLY `/`, `/healthz`, `/agent/ws`, `/d/{id}/mcp`, and OAuth 2.1 endpoints. Admin Dashboard and `/api/admin/*` bind strictly to loopback (`:8788`) and explicitly reject proxied headers (`CF-Ray`, `CF-Connecting-IP`, `X-Forwarded-For`, `Forwarded`).
- **Auto-armed MCP Bearer auth**: Exposing Relay via `--cf-tunnel`, `--cf-tunnel-token`, or `--public-url` automatically enables per-workspace Bearer authentication (rotatable from the Dashboard).
- **Token- & latency-optimized MCP transport**: Compact plain-text `content` responses (no duplicated `structuredContent` or pretty-JSON escaping), `search` `action: text|files|count` with `context_lines`, streaming `read_files` with optional `include_sha256: false`, `known_sha256` body-skipping, and `expected_sha256` pagination guards, `gzip`/`br` HTTP compression, and `TCP_NODELAY` on Agent sockets.
- **Outbound-only Agent**: Dev machines never open inbound ports; 15s WebSocket control pings keep Cloudflare Tunnel connections alive. Same-device capability expansion or workspace root replacement invalidates stale static tokens and OAuth authorizations.
- **Workspace containment, capability convergence & dual-backend `exec` sandbox**: `..`, absolute paths, external symlinks, `.git` metadata writes, and non-regular files are rejected; `edit_files` (write/patch/move/delete with `expected_sha256` optimistic locking and atomic writes) requires `--allow-edit` (`delete` requires `--allow-delete`). `WorkspaceEngine` converges requested CLI flags against host isolation via `CapabilityResolution { requested, effective, restrictions }`, keeping `effective` immutable per registration while failing closed on runtime re-verification across one-shot commands, queued job steps, and persistent `sh` sessions (stale Bubblewrap sessions terminate on new/replaced `.env*` files rather than executing unmasked commands). A bounded streaming scanner traverses all readable directories without skipping `.git`, `target`, or `node_modules` and preserves only `.env.{example,sample,template,dist}` exceptions. Tier 1 Bubblewrap (`--tmpfs /`, `.git` ro-lock, `--unshare-net` blocking TCP and UDP, 0-byte empty-file bind masking) is strongly preferred; Tier 2 Landlock strictly requires `ABI >= 3` (`FS_TRUNCATE`), read-only mode, `--allow-net`, and zero sensitive files (otherwise disabling `exec` without downgrading workspace reads/edits; inspect with `mcptun doctor --dir .`).
- **Background jobs**: `start` and `parallel` share a per-workspace limit of 8 running and 32 queued jobs. For `start`, `timeout_ms` includes queue time. For `parallel`, it limits only the foreground wait; the job continues under its own 10-minute deadline. Use `wait`, `get`, `list`, or `cancel` with the returned job ID. Already-running synchronous operations finish before the job releases its slot.
- **Job history**: With `MCPTUN_HOME` set, the Agent saves finished jobs under `$MCPTUN_HOME/jobs/<sanitized_workspace_id>-<canonical_path_hash>/`, including up to 8 KiB of transcript tail. The in-memory table retains up to 200 jobs; this is not a disk cleanup policy. A confirmed root replacement archives the old directory as `<namespace>.archived-<uuid>/` before a new engine loads history.
- **Repo-aware helpers**: `project_context` (manifests + README head + git facts + layout in one call), read-only `git` (`status`/`diff`/`log` with hardened env — no hooks, fsmonitor, textconv or protocol escapes), `worktrees` (`list`/`create` inside the workspace, needs `--allow-edit`), and `checks` (manifest-derived recipes — cargo/npm/make/go/pytest — run sandboxed).
