# mcptun Technical Reference

[Quick start](../README.md) · [Deployment](#deployment) · [MCP requests](#mcp-requests) · [Permissions](#workspace-permissions) · [Runtime limits](#runtime-limits) · [Troubleshooting](#troubleshooting) · [Security](#security-and-oauth)

## Deployment

`mcptun up` serves a local workspace directly. For remote access, run `mcptun relay` on the host that serves MCP clients and `mcptun join` on the development machine. The Agent opens the connection to the Relay.

```text
MCP Client (Claude / ChatGPT / Cursor / curl)
    │  HTTPS Streamable HTTP (POST /d/<mount-id>/mcp)
    ▼
Cloudflare Tunnel (optional) ──▶ mcptun relay public plane (:8787)
                                      ▲           ▲
             Admin Dashboard (:8788,  │           │ Outbound-only WSS (/agent/ws)
             default bind) ───────────┘           │
                                            mcptun join (dev machine)
                                                  │
                                            Workspace-bounded tools
        (read_files, search, find_files, change_files,
         run_command, shell, jobs, worktrees, workspace)
```

### Standalone Local MCP

```bash
mcptun up . --listen 127.0.0.1:8789
```

Connect to `http://127.0.0.1:8789/mcp` with `Authorization: Bearer <MCP_TOKEN>`. `up` prints a fresh token on each launch. It binds only to loopback and runs the same tools without the Relay, pairing, or Agent job persistence.

### Mounts and Device Management

Use the MCP URL printed by the Agent or shown in `mcptun status`. The Relay may add a suffix to the public mount ID when two devices use the same name. For a single address spanning approved sibling projects, use `--collection`. For independent addresses and permissions, use [local profiles](#local-profiles). To migrate from `--workspace NAME=PATH`, define one mount per directory using its previous ID, absolute path and capabilities. Start `join` with `--config` and select mounts with `--mount`.

Run `mcptun pair`, `mcptun status --json`, or `mcptun revoke <device_id>` on the Relay host. Pairing tokens are single-use and expire after 10 minutes. The Agent prints a workspace Bearer token when issued. Status queries omit its value. If you lose it, use **Rotate Token** in the Dashboard and update your client with the new value shown once.

### Restart and Recovery

The state directory defaults to `$XDG_STATE_HOME/mcptun` or `$HOME/.local/state/mcptun`. Set `MCPTUN_HOME` to an absolute path to override it. Keep it private, on a local filesystem and outside all mounts. Use the same state directory for the Relay and its admin commands. The Agent can use its own directory on another machine.

- `relay` exclusively opens `relay.sqlite3`. It retains devices, mount mappings, tool catalogs, authorization summaries, unconsumed pairing tokens, OAuth clients and grants, expirations and revocations. Only credential hashes enter the database. Pending approvals, OAuth codes, calls, connections and audit events are transient. Devices start offline and reconnect automatically while their Agents are running.
- On first pairing, `join` saves `agents/<relay-hash>/identity.json` with mode `0600`. This file contains the device credential and private extension signing key. Subsequent launches use the canonical Relay WebSocket endpoint to select the identity. Use the same URL and repeat the intended mount selection. Only one `join` can own that identity at a time. Another `MCPTUN_HOME` creates an independent device. Use a stable Relay URL for long-lived deployments.
- To start a new pairing, explicitly supply a fresh `--pair-token` or `MCPTUN_PAIR_TOKEN` once. Clear the environment variable before restarting. A failed pairing leaves the previous identity intact. Replacing the local identity does not revoke the previous device on the Relay. Revoke it explicitly when retiring it. A revoked device is denied on the Relay immediately. The Agent removes the saved identity on receiving `Revoked`, including after reconnecting from offline.
- `join` reopens the configured roots and recalculates effective permissions. Unchanged mounts recover bounded job snapshots and managed checkouts. Changed root identity, effective capabilities, extension grants or pairing get fresh scopes. Interrupted jobs become `unknown` and are never replayed. Live sessions, request receipts, outputs and review IDs expire on Agent restart. Look up jobs by `job_id` and review checkouts again before applying changes.

Startup rejects damaged, empty, locked or incompatible databases and legacy anonymous databases. For an anonymous database, select a new empty `MCPTUN_HOME` and pair devices again. The original records are preserved. The main SQLite database has a 256 MiB limit. Allow additional space for transaction journals. Stop the Relay before moving its state. Restoring an older database can restore older permissions and revoked credentials.

### Project Collections

Use the Agent account and the same private `MCPTUN_HOME` for review, approval and service startup. Review the first-level project names, then pass the printed digest to approve that exact snapshot. All state lives outside the projects.

```bash
mcptun collection ~/projects
mcptun collection ~/projects --approve DIGEST
mcptun up ~/projects --collection --allow-edit --allow-exec
mcptun join https://relay.example ~/projects --collection --allow-edit --allow-exec
```

Choose either `up` or `join`. The collection publishes one MCP address. Discovery accepts up to 512 visible direct directories and skips symlinks, hidden entries and loose files. The mount reserves `.worktrees`. Review membership again after adding, renaming or replacing a project. Restart the Agent to publish changes. Registration drops missing or replaced identities. Any membership change or switch of mount mode rotates the Bearer token and requires fresh OAuth consent. Save the newly printed token privately. For upgrades, back up the stopped services' state and binary together. Existing single roots retain their identity. Review outstanding managed checkouts under the original scope before switching.

Use `workspace` with `{}` to list a collection or inspect a single mount, and `{"path":"app"}` to inspect a specific project. Reads and searches can span approved projects. Use `app/src/main.rs` for files and `"cwd":"app"` for commands. Each mutation batch and execution targets one copy. Sessions retain their original project. The collection root provides directory discovery only. Local extensions require a single project profile.

Use `worktrees` with `{"action":"checkout","path":"app"}` to create a managed checkout from HEAD or an explicit `ref`. Pass the returned `.worktrees/<id>` to file tools or as `cwd`. List managed copies across projects with `{"action":"list"}`. List by project with `{"action":"list","path":"app"}` and use the [review and delivery workflow](#worktree-delivery). Close sessions before removal. Each mount caches up to 32 active workspaces, releasing idle entries after fifteen minutes.

### Project environments

Granting execution trusts the selected checkout's environment scripts, including later changes by remote editors. In full-access mode these scripts run as the Agent account. In sandbox mode they run under the command's filesystem and network rules. Discovery and inspection read metadata only. The reported environment kind identifies the provider, and initialization happens at launch.

Each command or new shell uses the first matching entry at the checkout root. Managed worktrees use their own files. The command runs in the requested working directory after setup.

- **direnv** — A root `.envrc` takes precedence. McpTun uses a temporary direnv configuration and authorization for the current launch. The user's personal direnv configuration and approval records are separate. Use `use flake` in the file to load a devShell as well.
- **nix** — With only `flake.nix`, McpTun runs `nix develop` with the default shell and the requested command. Nix handles lock files, evaluation and dynamic shell hooks.
- **system** — Other projects use the controlled system path.

Install Bash and the selected tools on the Agent's executable path. Fix failing environment scripts through the file tools. Restart persistent shells to pick up changes. These are noninteractive commands and pipe-based shells. Export variables needed by child processes.

Linked worktrees whose Git metadata is outside the mount use a path flake for the default devShell and argument-free `use flake`. This can include untracked files.

**Migration.** Remove `mcptun env` steps from local automation. Prior exports in `MCPTUN_HOME/environments` are unused. Keep them for rollback or retire their profiles after checking the new environment. Reconnect clients to authorize the updated execution policy.

### Host Nix daemon

Set `MCPTUN_NIX_SOCKET` on the Agent to the absolute path of a Nix daemon socket serving **untrusted** clients. This enables every sandbox command and shell on that Agent to request persistent builds, even in projects without a flake. The socket path is part of the execution authorization. Restart the Agent and reconnect clients after changing it. Omit the variable to keep the daemon inaccessible.

The sandbox sees a read-only `/nix/store` and the selected socket at the standard daemon path. Nix owns downloads, builds, reuse and garbage collection. The daemon's own downloads follow host policy even with `net` disabled. Fetches performed directly by the Nix client still follow the command's network restrictions. A new remote flake input may require prior fetching on the host.

Check the endpoint as the Agent account using `nix store info --json`. With `trusted: false` on the system daemon, set `MCPTUN_NIX_SOCKET=/nix/var/nix/daemon-socket/socket`. A trusted Nix client has root-equivalent privileges. For a trusted Agent account, use Nix's untrusted forwarding mode on a private socket. Example user service for NixOS with Nix 2.35:

```ini
[Unit]
Description=Nix daemon for untrusted McpTun clients

[Service]
RuntimeDirectory=mcptun-gemini-nix
RuntimeDirectoryMode=0700
UMask=0077
Restart=on-failure
Environment=NIX_REMOTE=unix:///nix/var/nix/daemon-socket/socket
ExecStart=/run/current-system/sw/bin/nix --extra-experimental-features daemon-trust-override daemon --force-untrusted --socket-path %t/mcptun-gemini-nix/socket
ExecStartPost=/run/current-system/sw/bin/timeout 5 /bin/sh -c 'until test -S %t/mcptun-gemini-nix/socket; do sleep 0.05; done'
ExecStartPost=/run/current-system/sw/bin/chmod 0600 %t/mcptun-gemini-nix/socket
```

Save as `mcptun-gemini-nix.service` and add this drop-in to the Agent service:

```ini
[Unit]
Wants=mcptun-gemini-nix.service
After=mcptun-gemini-nix.service

[Service]
Environment=MCPTUN_NIX_SOCKET=%t/mcptun-gemini-nix/socket
```

Reload the user service manager, start the Nix service, and verify the endpoint before restarting the Agent:

```bash
systemctl --user daemon-reload
systemctl --user start mcptun-gemini-nix.service
nix store info --store "unix://$XDG_RUNTIME_DIR/mcptun-gemini-nix/socket" --json | jq -e '.trusted == false'
```

### Local Profiles

Use an explicit TOML file outside all configured workspace roots. `up` requires exactly one `--mount`. `join` accepts repeated `--mount` options and defaults to all configured mounts. Directory arguments, `--name` and `--allow-*` flags cannot override a profile.

```bash
mcptun up --config ~/.config/mcptun/local.toml --mount review
mcptun join https://relay.example --config ~/.config/mcptun/local.toml --mount dev --mount review
```

The two mounts in this example share files. Each has its own catalog, access credentials, jobs, sessions, receipts and outputs. Replace the absolute workspace paths with local directories.

```toml
[profiles.developer]
capabilities = ["read", "edit", "exec"]
agents = ["coder"]

[profiles.reviewer]
capabilities = ["read"]
mcp = ["issues"]

[mounts.dev]
path = "/home/dev/app"
profile = "developer"

[mounts.review]
path = "/home/dev/app"
profile = "reviewer"

[mcp.issues]
url = "http://127.0.0.1:9000/mcp"
tools = ["get_issue", "list_issues"]
lifecycle = "shared"

[agents.coder]
adapter = "acp"
command = "opencode"
args = ["acp"]
workspaces = ["current", "worktree"]
```

The Dashboard, `status` and OAuth consent page show the three permission sets. A service grant exposes [mcp](#local-mcp-servers). A usable agent preset exposes [subagent](#local-subagents). Worktree-only presets require `edit`. Loading a profile starts no processes and makes no upstream requests.

- Omitted `capabilities` means `["read"]`. An empty list removes all five built-in capabilities. `net` requires `exec`. Both extension lists default to empty. Built-in read-only mode places no restrictions on external programs.
- Each MCP service selects one transport, `command` with optional `args` for stdio, or an HTTP(S) `url`. Set `lifecycle` to `shared` or `session` and `tools` to a nonempty list. `["*"]` authorizes all current and future tools from that identity. Presets use `adapter = "acp"` and a nonempty set of `current` or `worktree` modes.
- Set nonsecret command variables with `env = { LANG = "C.UTF-8" }`. Use `secrets = { API_KEY = { env = "ISSUES_TOKEN" } }` or `bearer = { file = "/home/dev/.config/issues.token" }` for a process variable or an HTTP credential. Both reference forms work for either kind of credential. Keep secret files outside workspace roots and mcptun state. Keep secrets out of arguments, URLs and plain `env` values. The controlled launcher reserves `PATH`, `TMPDIR` and `HOME`. `real_home = true` explicitly selects the user's home for a command.
- Selected credentials are resolved once per configuration load. Restart `join` to apply a new snapshot. The independent HMAC key stays with the device across restarts and device token renewal. Replacing that key changes extension identities on the next registration. Use explicit revocation for immediate removal. Commands, arguments, URLs, credential references and resolved values remain local.

### Local MCP Servers

The `mcp` tool connects to named services on the development machine. The example above uses Streamable HTTP. For stdio, add a service like the following and include `browser` in the profile's `mcp` list. Use a locally installed program and the tool names it advertises.

```toml
[mcp.browser]
command = "/opt/tools/browser-mcp"
args = ["--stdio"]
lifecycle = "session"
tools = ["navigate", "screenshot"]
```

These are MCP `tools/call` parameters. Use the returned session ID for subsequent calls. For a `shared` server, omit `open`, `close` and `session_id`.

```json
{"name":"mcp","arguments":{"action":"list"}}
{"name":"mcp","arguments":{"action":"open","server":"browser"}}
{"name":"mcp","arguments":{"action":"search","server":"browser","session_id":"mcp_1","query":"screen","limit":10}}
{"name":"mcp","arguments":{"action":"describe","server":"browser","session_id":"mcp_1","tool":"screenshot"}}
{"name":"mcp","arguments":{"action":"call","server":"browser","session_id":"mcp_1","tool":"screenshot","arguments":{},"wait_ms":0,"request_key":"shot-1aa6198a-8c75-4abc-a525-6b4fcc130678"}}
{"name":"jobs","arguments":{"action":"observe","targets":[{"job_id":"job_42"}],"wait_ms":30000}}
{"name":"mcp","arguments":{"action":"close","session_id":"mcp_1"}}
```

`list` reads the configured scope without connecting. `search` filters names and descriptions and accepts `next_offset` as the next `offset`. Omit `server` to search across services. Failed services appear in `unavailable`. `describe` returns the upstream `inputSchema`. Discovery on a session server without a session ID uses a temporary instance. Each call checks both the allowlist and the live upstream catalog.

Shared calls serialize on one lazy connection per mount and service. Each `open` creates an independent instance. Concurrent operations on that session return `Busy`. A lost session requires a new `open`. HTTP servers must issue `Mcp-Session-Id` to use `session` mode. HTTP supports JSON and SSE responses to POST, optional Bearer credentials and best-effort session DELETE. The client disables redirects, proxies and automatic request retries. Stdio uses the controlled process launcher. Both transports trust the configured service with its own host permissions and credentials.

Each `call` creates a job. Upstream `structuredContent` is nested under `result`. Text, images and audio are delivered inline or through [outputs](#output-retrieval). Use a compact `jobs observe` without a cursor to retrieve background results. `jobs cancel` requests cancellation and closes the instance. Losing the response after dispatch, including an unconfirmed HTTP stop, can leave `status=unknown`. Check upstream state before retrying.

### Local Subagents

`subagent` delegates work to a trusted local ACP v1 executable over stdio. The example above uses OpenCode. Install and configure the provider on the development machine. Use an absolute executable path if it is outside the controlled `PATH`. The default temporary home is empty. Supply the provider's required environment variables through the preset, or explicitly grant `real_home = true` to use the host account's configuration and credentials.

**The external program runs outside the built-in sandbox.** Its own tools, configuration, credentials and network access determine what it can do. Even a profile with `capabilities = []` may grant a powerful agent. A remote caller selects a named preset and supplies task text. The caller cannot override the command, environment, working directory, model or server list through the tool schema. The gateway passes no MCP servers and declines interactive requests for additional permissions.

Use the `name` and `arguments` below as MCP `tools/call` parameters. Replace the example IDs with those returned for your mount. Generate a fresh `request_key` for each new turn and keep the same key on retries.

```json
{"name":"subagent","arguments":{"action":"list"}}
{"name":"subagent","arguments":{"action":"start","provider":"coder","workspace":"current","task":"Inspect the failing parser test.","request_key":"client:67760420-8773-45ef-a86c-4072cd8c0f9a","wait_ms":0}}
{"name":"jobs","arguments":{"action":"observe","targets":[{"job_id":"job_42","cursor":0}],"wake_on":"output","wait_ms":10000}}
{"name":"jobs","arguments":{"action":"recover","request_key":"client:67760420-8773-45ef-a86c-4072cd8c0f9a"}}
{"name":"subagent","arguments":{"action":"message","agent_id":"agent_7","message":"Add a regression test.","request_key":"client:29f691bb-7f61-4406-9f25-01fbbb2124b5"}}
{"name":"subagent","arguments":{"action":"close","agent_id":"agent_7"}}
```

- `list` returns available providers, capabilities, actions and mount-local sessions. The current ACP adapter supports incremental text, tool activity and cancellation. It reports `resume=false` and `steer=false`. `steer` requires a supporting provider and both the current `agent_id` and `job_id`.
- `start` opens a conversation and creates its first job. The default is `current` unless the preset only allows `worktree`. In `current`, changes appear immediately in the shared directory. With built-in `read`, the initial response includes `git_before` with HEAD and staged, unstaged and untracked entry counts. A truncated result, non-repository, timeout or unavailable status does not block the turn. The summary cannot establish authorship.
- `message` uses the idle conversation and returns a new `job_id`. A busy `message` or `close` reports the active job. If the caller disconnects, use `jobs recover` to find both IDs. Resume the event stream with the last delivered `next_cursor`. Agent text is never counted as test evidence.
- `jobs cancel` requests that the active turn stop. An interrupted turn with a confirmed stop ends as `cancelled` or `timeout`. Lost transport or an unconfirmed stop after prompt delivery can leave `status=unknown`. Inspect the shared directory before deciding whether to start again. Failed or interrupted ACP turns close the conversation. `close` releases an idle agent. Neither operation rolls back writes.

### Worktree Delivery

Use `workspace="worktree"` with a Git repository and an authorized preset. Creation requires `edit`. `base="head"` (default) checks out the fixed commit selected by `ref` (default `HEAD`) without inheriting local changes. `base="current"` also overlays local tracked changes and deletions, using visible file contents in preference to the staged version. `include_untracked` selects literal, non-ignored files for `current`. Omitted files, ignored dependencies and build products are left behind. Sensitive paths, symlinks, submodules and non-regular files in the required inputs stop creation. The checkout uses raw Git blobs without checkout filters.

```json
{"name":"subagent","arguments":{"action":"start","provider":"coder","workspace":"worktree","base":"current","include_untracked":["src/new.rs"],"task":"Add parser tests.","request_key":"task-7452b8eb-6a42-4cdd-8615-27144be5c739"}}
{"name":"subagent","arguments":{"action":"close","agent_id":"agent_7"}}
{"name":"worktrees","arguments":{"action":"diff","worktree_id":"wt_3"}}
{"name":"worktrees","arguments":{"action":"apply","change_id":"change_4","paths":["tests/parser.rs"]}}
{"name":"worktrees","arguments":{"action":"remove","worktree_id":"wt_3"}}
```

- `start`, `message`, job snapshots and `jobs recover` carry `worktree_id` alongside `agent_id` and `job_id`. A queued ID is a reservation. The directory becomes available after initialization. Subsequent turns stay in that checkout. The agent runs with host permissions and shares Git metadata with the parent. Treat this mode as a review workflow.
- `worktrees list` reports managed IDs on this mount. Use `worktrees diff` with `read` for a review relative to the original delivery baseline, including selected local changes. The text contains a unified diff, while file metadata carries the change kind and truncation flag. A truncated preview includes an output reference for the complete diff. Full hashes and executable flags remain in the frozen review.
- `apply` accepts only distinct reviewed paths. The source must still match the review. The parent must match the baseline or already contain the result (`unchanged`). Additions and modifications require `edit`, deletions require `delete`. Preflight covers the entire batch. The edit transaction rechecks versions, publishes each file atomically and attempts rollback on conflict. Other host processes can still race the transaction. No commit, merge or parent index update occurs.
- Close the conversation before `remove`. With undelivered or ignored files, explicitly set `discard=true` to abandon them. Cancellation, disconnect and stopping the service leave completed checkouts on disk. Existing manually created Git worktrees remain on disk. Manage them locally with Git. Use `checkout` for new copies.

Managed copies and baselines live under `worktrees/` in the [state directory](#restart-and-recovery). `up` uses the canonical config path, mount ID, effective capabilities and root identity. `join` binds ownership to the paired device, Relay, local mount, scope, effective permissions, extension identities and root identity. The same owner can reopen a verified checkout and generate a new review after restart. Restart clears prior `change_id` values. A new pairing cannot access previous copies. Missing or damaged ownership or baseline records require local inspection and prevent automatic delivery and cleanup.

### External HTTPS

Set the externally reachable base URL at Relay startup. Pairing links, OAuth metadata and MCP URLs use this address. The public HTTP listener defaults to loopback. Forward only port 8787 and keep the admin listener on 127.0.0.1:8788.

```bash
mcptun relay --listen 127.0.0.1:8787 --public-url https://mcp.example.com
```

For Cloudflare Tunnel, systemd owns the connector, credentials, logs and restart policy. Remove the old tunnel flags and token environment from the Relay unit. Install `cloudflared` separately. For a remotely managed tunnel, configure the hostname to route to `http://127.0.0.1:8787` and save `TUNNEL_TOKEN=...` in a private mode-0600 file at `~/.config/cloudflared/tunnel.env`. Example user unit at `~/.config/systemd/user/cloudflared.service`, adjusting the executable path for the host:

```ini
[Unit]
Description=Cloudflare Tunnel

[Service]
EnvironmentFile=%h/.config/cloudflared/tunnel.env
ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate run
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now cloudflared.service
```

For locally managed credentials, use the [ingress example](../deploy/cloudflared-config.example.yml) and the command shown there as the unit's `ExecStart` in place of the token-based setup.

## MCP Requests

Replace `mcptun` in the URL with your public mount ID. Both local and remote endpoints [support](../crates/mcptun-mcp/src/mcp.rs) `2025-11-25`, `2025-06-18`, and `2025-03-26`. Send the version returned by `initialize` on later requests. An omitted header defaults to `2025-03-26`; an unsupported header returns HTTP 400.

Upgrade the Relay and Agent together. Wire v10 carries Agent directory and HTTPS review snapshots, scoped decisions and acknowledgements. Both peers must accept JSON text and binary messages prefixed with 0x01 (raw DEFLATE). Senders try compression for JSON of at least 1024 bytes and use it only when the result is smaller. The 1 MiB limit applies before compression and during decompression. The `Hello` and `Welcome` include the extension authorization summary even when empty. MCP clients keep using the date versions above. A reconnect with an unchanged registration preserves the mount and bearer token without sending the token again in `Welcome`.

```bash
# Use the token issued by the Agent or returned by Dashboard rotation.
curl -s 'https://<host>/d/mcptun/mcp' \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <MCP_TOKEN>' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}' | jq .

curl -s 'https://<host>/d/mcptun/mcp' \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <MCP_TOKEN>' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"find_files","arguments":{}}}' | jq .
```

## Workspace Permissions

`up` and `join` start read-only. Every authorized client of a mount sees the same tool catalog. The Engine also checks each action at execution time.

| Requested flag | Effect when granted |
|---|---|
| `--mode full-access` | Grant all built-ins and execute directly with Agent account permissions. |
| `--review-dir` | Require Dashboard approval for an additional sandbox HOME subtree. Repeatable. |
| `--allow-edit` | Create, overwrite, edit or move files with `change_files` and create Git worktrees. |
| `--allow-delete` | Delete files with `change_files`. Either edit or delete exposes `change_files`, `worktrees list`, and `jobs recover`. |
| `--allow-exec` | Run commands and use all `jobs` actions when the Linux sandbox meets the requested isolation. |
| `--allow-net` | Allow [registry HTTPS](#registry-https) for built-in commands. Requires `--allow-exec`. |

Use `tools/list` for the current schemas.

Every mount can read its own outputs. `jobs observe`, `list` and `cancel` require `exec` or an extension grant. `recover` additionally allows `edit` or `delete`.

To explore a project, call [find_files](#file-discovery) with `{}` and pass selected paths to [read_files](#file-reads) in one batch. Consult project instructions, scripts and CI configuration for the commands to run. For general Git queries, use `run_command` with `exec` or a separately authorized local extension. A read-only mount has no built-in Git query tool.

To reduce output, use `search` with `output: files` or `count`, or supply `known_version` to `read_files` to skip unchanged content. Long transcripts appear only in `content`.

### File Discovery

`find_files` requires `read` and can run as a Job step. Call it with `{}` to browse the root or pass up to 20 distinct starting directories. A collection root lists approved project names. Recursive queries walk approved projects individually.

```json
{"paths":["src","tests","docs"],"limit":60}
```

Without `globs`, the default depth is one. Supply `globs` to search recursively, or set `max_depth` to bound either query. One-level browsing includes ignored names by default and identifies symlinks, including `symlink_external`. Recursive walks respect ignore files by default, skip `.git` and never follow symlinks encountered during traversal. Set `include_ignored` to override ignore filtering. For example, use `{"globs":["*.rlib"],"include_ignored":true}` to find ignored build outputs.

```json
{"paths":["app","lib"],"globs":["*.rs","Cargo.toml","!generated/","lib.*"]}
```

Gitignore-style globs match files and directories relative to each starting directory. Positive patterns form a union. Leading `!` excludes matches regardless of order and prunes excluded directories. With exclusions alone, all other eligible entries match. Invalid patterns report their zero-based index.

Overlapping patterns share one row per starting directory. In the example, `app/src/lib.rs` ends with `[0,3]`. If it is the only result, the page's `glob_counts` is `[1,0,null,1]`. Exclusion slots are null. Indices and counts appear only for multiple patterns with at least one positive pattern.

Both one-level and recursive listings display paths relative to the mount, including the project or managed checkout prefix. Pass file paths directly to `read_files`. Groups follow input order. Within each group, traversal sorts by path component. Structured `dirs` reports each input's `path`, `status`, `shown` and `truncated`. Plain one-level listings give an exact `total`. Filtered and recursive results use null to avoid scanning ahead. Check `skipped.unreadable` and up to three `skipped.unreadable_samples` for incomplete traversal.

An ordinary lookup failure such as a missing directory returns a tool error for a single path. In a batch it returns `status: "error"` and an `error` message for that path. A workspace boundary violation or two paths resolving to the same directory reject the batch. Remove the offending path or duplicate and retry.

### Discovery Pages

Each round assigns one whole row per directory while the shared `limit` and 64 KiB text budget allow. If `truncated` is true, pass the entire `next` object back to `find_files`. It also appears on the final text line. Split the batch or narrow the query if no row fits with the continuation.

`next.paths` contains unfinished directories, starting after the most recent recipient. Each `after` key names a starting directory and its value marks the last returned path relative to that directory. Directories that received no rows keep their previous cursors. For example, after returning only `src/a.rs`, the next page starts with `tests`.

```json
{"paths":["tests","src"],"globs":["*.rs"],"limit":1,"after":{"src":"a.rs"}}
```

Treat cursors as opaque strings. Some names require encoding to preserve their original bytes. Each call checks permissions and reads the live workspace again. The last returned entry may have been deleted. An insertion before a cursor can be missed, and a rename across a cursor can cause the same file to appear under another name. Restart from the first page to recheck the current tree.

### Workspace Search

`search` requires `read`. Supply `patterns` even for a single pattern, such as `{"patterns":["FileVersion"]}`. The singular `pattern` field is rejected. A batch shares 1–20 `paths` (directories or files), `globs`, `mode`, `case_sensitive` setting and result budget. Patterns and globs are relative to each root. Avoid overlapping roots when counting matches.

```json
{"patterns":["FileVersion","ReadFileItem","ToolError"],"paths":["crates"],"globs":["*.rs","*.toml","!tests/","!Cargo.lock"]}
```

`mode` defaults to `literal`. A pattern such as `foo.bar()` matches the exact substring, including the dot and parentheses. Set `mode` to `regex` to use Rust regular expressions for the whole batch. Escape backslashes in JSON strings.

```json
{"patterns":["fn\\s+\\w+","struct\\s+\\w+"],"mode":"regex","globs":["*.rs","*.toml","!tests/","!Cargo.lock"]}
```

An invalid regex rejects the batch before traversal with `InvalidInput`. The diagnostic identifies the zero-based pattern index, the one-based line and column within that pattern, and the cause. Correct the expression or send literal strings in a separate call. There is no automatic fallback.

Each optional filter accepts 1–32 Gitignore-style patterns. Includes match as a union, exclusions take precedence and prune matching directories. Prefix exclusions with `!`. Omit `globs` to include all eligible files.

Both modes match one line at a time and are case sensitive by default. Set `case_sensitive` to `false` to ignore case. Directory walks respect `.gitignore` even when a glob is supplied. A line matches if any pattern matches it. Repeated or overlapping matches count once per line.

`output` defaults to `text`, which shows matching lines and optionally `context_lines` before and after. `files` lists each matching path once. `count` reports matching line counts per file. `limit` limits matching lines in `text` and files in the other modes. Pages share the result budget across patterns. Each matching row occupies one slot for its least represented matching pattern. The page selects early occurrences from each pattern and displays them in walk order. A rare pattern may require scanning the entire scope.

When `truncated` is true, pass the returned `next` object directly to `search`. If the full request exceeds the response budget, copy the returned `after` into the original request. Each page replays the sorted search. Restart after edits or changes to the collection. Counts and skip reports cover the current call.

Multi-pattern results use zero-based indices into `patterns`. For `["FileVersion","Version","ToolError","Missing"]`, a file containing `FileVersion` and `ToolError` on separate lines produces the following `text` output.

```text
# search (2 matches, 1 files searched)
# shown lines by pattern: [1,1,1,0]
symbols:1 [0,1]: FileVersion
symbols:2 [2]: ToolError
```

`files` returns `symbols [0,1,2]`. `count` returns `symbols: 2 [0=1,1=1,2=1]`, where each `index=count` gives the number of lines matching that pattern. The total counts distinct lines, so overlapping pattern counts can add up to more than the total. Matching uses the full line before preview clipping. Context lines carry no indices.

Structured results include `truncated`. For multiple patterns they also include `pattern_counts` in input order and `pattern_unit` (`files` for `files`, `lines` for `text` and `count`). Counts cover only the returned lines or files. A zero means no hit in those results. Skipped files and results beyond a limit may still contain matches. Single-pattern searches omit indices and the per-pattern summary.

All three modes report `skipped` only when a candidate could not be searched. The header counts files that reached matching. Entries excluded by `.gitignore`, the glob or the directory walk do not count as skips.

```text
# search (0 matches, 128 files searched)
# skipped: 3 binary, 2 oversized, 1 unreadable
# unreadable samples: ["src/private.rs"]
```

`skipped.oversized` counts files larger than 4 MiB. The Engine checks size first and scans the full candidate for NUL before matching. `skipped.binary` counts files containing NUL, using complete code units for UTF-16 with a byte order mark. `skipped.unreadable` counts failures during directory traversal, file opening, metadata lookup or reading. An inaccessible directory counts once, regardless of its contents. When available, `skipped.unreadable_samples` lists up to three complete workspace-relative UTF-8 paths of at most 256 bytes each as encoded JSON strings.

`skipped` and `truncated` are independent. If the result or text limit stops the walk, the skip counts cover only candidates encountered so far. Check sample paths and permissions before retrying. For a known oversized text file within the [file read limit](#runtime-limits), use `read_files`.

### File Reads

`read_files` accepts one entry per resolved path. Group all requested lines in `ranges` as inclusive, 1-based `[first, last]` pairs. Use `[[20,40]]` for one range or set `tail_lines` to a positive integer to read the last N lines. Omit both for the whole file. Tail reads use the original line numbers and resume with versioned absolute ranges. The Engine rejects `start_line` and `end_line`, empty ranges, reversed endpoints and duplicate paths, including internal symlink aliases.

```json
{
  "files": [
    {"path": "engine.rs", "ranges": [[20,40], [180,210], [500,530]]},
    {"path": "config.rs"}
  ]
}
```

Overlapping and adjacent ranges merge in file order. Each file has one header, its original line numbers and a single share of `max_bytes`. Each file can also set a smaller cap. The Engine compares the cumulative UTF-8 byte counts each file would reach with its next complete numbered line and delivers the smallest first. Input order breaks ties and determines file order in the response. Short reads release unused space. If a line cannot fit even on its own, the diagnostic gives the required size or hard limit.

`read_files` and `change_files` use the same `version`, the first 16 hexadecimal characters of the SHA-256 of the original file bytes. Input is case insensitive and output is lowercase. Workspace scans the whole file even for a single range. Each `ok` result includes the version, delivered `ranges` and `total_lines`. Ranges past EOF contribute no lines.

Send `known_version` to skip content you already have. A match returns `unchanged`, a mismatch returns the current content. Send `version` to require a match. A mismatch returns `Conflict` for a single file or `status: conflict` with `current_version` in a batch. Neither a conflict nor an unchanged file consumes body budget. If both conditions are present, `version` is checked first.

To resume a batch, collect the `next` objects from partially read and `skipped` files and pass them directly as the next call's `files` array. Text responses show the same JSON on a `next: ` line under each affected header. Each object contains the original `path`, all remaining `ranges` up to EOF and the file's `version`. An explicit per-file `max_bytes` travels with the continuation. The next call distributes its own shared budget. For example, after line 40 above, the remaining ranges are `[[180,210],[500,530]]`. Completed and failed items have no `next`.

Choose a fresh `max_bytes` for each call or use the default. A version change anywhere in the file invalidates the continuation. Read the file again to get a fresh version. The 64-bit check has a collision risk. Full digests are still used for publication, worktree delivery and output integrity.

### File Changes

`change_files` accepts grouped operations. Send 1 to 50 operations across the authorized arrays. Omit unused groups. The order is `writes`, `edits`, `moves`, `deletes`, independent of JSON key order. Use each path once. An edit and move may share the original file path, as in this preview for `names.txt` containing `A B\n`.

```json
{
  "writes": [{"path": "expected.txt", "content": "B C\n"}],
  "edits": [{"path": "names.txt", "version": "c36bc118e5e9457c", "replacements": [
    {"old_string": "A", "new_string": "B"},
    {"old_string": "B", "new_string": "C"}
  ]}],
  "moves": [{"from": "names.txt", "to": "labels.txt"}],
  "dry_run": true
}
```

Both final files would contain `B C\n`. A preview reserves nothing. To commit, omit `dry_run` or set it to false. Use a fresh top-level `request_key` for the commit.

- `writes` takes `path` and `content`. Omit `version` to create. Supply it to overwrite. Each `deletes` entry requires `path` and `version` for a regular file.
- `edits` takes `path` and `replacements`. Each nonempty `old_string` must match the original exactly once unless `expected_count` specifies another positive count. All matches must be disjoint. An optional inclusive, 1-based `line_range` such as `[4, 4]` requires the file's `version`. Without a range, `version` is optional. Uniform LF and CRLF files accept either spelling and keep the original convention. Mixed endings match literally. New files use LF.
- `moves` takes `from` and `to`. A file may have a source `version`. For a combined edit and move, put it only on the edit. Directory moves take no version. Targets must be absent. New parent directories are created as needed.
- `version` is the first 16 hexadecimal characters of the SHA-256 of the original bytes. It is a short optimistic check with a collision risk. Publication rechecks the full SHA-256. Unchanged content skips rewriting. An edited move publishes the destination before removing the source, so other processes may briefly see both.

`result` is `preview` or `committed` on success. `files` records each final file's input position, status, paths, versions and line counts where available. `changed` excludes `unchanged` files. The default `diff_mode` is `summary` on commit and `full` on preview. Set either explicitly to override it. Summary skips unified diff rendering and storage. Large full diffs set `diff_truncated` and include the complete diff in `outputs` for [retrieval](#output-retrieval). Without `read` the tool omits diff content and line counts.

`preflight_failed` means no workspace writes. Check `errors`, `omitted`, `omitted_range` and `unchecked`. A publication failure reports `rolled_back` or `rollback_incomplete`. Inspect files marked `rollback_conflict` or `unknown` before retrying. `reverted` means restored, `failed` means publication failed before writing the file, and `untouched` means the item had not started. Per-file publication is atomic. A batch has no isolation from other processes. After a lost response, query `jobs recover` with the original key. If the receipt is `unknown`, inspect the files before resubmitting.

### Job Outcomes

Each Job owns one command, persistent shell command, upstream MCP call or subagent turn. To migrate from `jobs.start` or `jobs.parallel`, call the tools directly. Submit independent calls concurrently with `wait_ms: 0` and a separate `request_key` per operation. For dependent calls, check the previous result before submitting the next operation. The client owns sequencing, failure handling and grouping.

Use `{"action":"list"}` to find jobs by ID, status and short name. Each row shows elapsed time, logical cwd when available, and a bounded label for the command, shell session, MCP tool or agent preset. Command labels omit arbitrary argument values and script bodies. Older history without a name displays `job`. The default page contains up to 20 jobs, active first and newest first within each group. Set `limit` to 1–100 and `status` to `all` (default), `active` (queued, running, cancelling), `finished` (all terminal states) or `failed` (failed only).

Pass the list's opaque `next_cursor` as `cursor` with the same filter to continue a stable snapshot. Each mount retains the latest 16 paginated snapshots in memory. Restart the list without a cursor to refresh status or recover from an expired cursor. Event cursors for individual jobs are separate.

Use `shell` with `{"action":"list"}` to find sessions on this mount. Each entry gives the session ID, last reported logical cwd, state, idle milliseconds and active job ID when busy.

Use `jobs` with `{"action":"cancel","job_id":"job_a","wait_ms":5000}` to request cancellation and wait for the terminal status. Omit the wait for immediate acknowledgement. The maximum is 300000 ms. A timeout or saturated wait quota can return `cancelling`. Observe the same job to confirm completion. A finished process may have an `exit_code`.

Pass the returned IDs to `jobs`. Results follow target order. Read `jobs[i].status`, `exit_code` and `error_code` directly on each job and retain its own `next_cursor`.

```json
{"action":"observe","wait_ms":30000,"targets":[{"job_id":"job_a"},{"job_id":"job_b"}],"mode":"all"}
```

`run_command` and `shell exec` accept `output_mode` (`auto` or `raw`). The default `auto` folds runs of at least ten similar progress lines, keeping the first and last two. Recognized patterns include counters such as `[3/50]`, percentages, versioned items and repeated actions such as `Downloading`. Common diagnostic words such as `warning` and `error` interrupt a run. Use `raw` for exact line-by-line inspection within the inline budget. Auto also shortens lines over 1 KiB and samples up to three diagnostics from truncated logs. Both modes retain a bounded head and tail and stream overflow to temporary storage. Use [output retrieval](#output-retrieval) for the original bytes of folded or truncated streams. System events show elapsed time relative to the job start.

`run_command` accepts `allowed_exit_codes`, a nonempty list of integers from 0 to 255. It replaces the default `[0]`. For example, this command treats a search with no matches as a valid result while preserving the actual exit code.

```json
{
  "program": "grep",
  "args": ["TODO", "README.md"],
  "allowed_exit_codes": [0, 1]
}
```

Timeout and signal termination cannot be accepted through this list. A persistent `shell exec` requires a completion record with exit code 0. A lost shell fails the command. A rejected action or failed direct execution sets `isError: true` and keeps diagnostics. A successful `jobs observe` can return a failed job with `isError: false`. Invalid requests, unknown tools and transport failures return JSON-RPC errors.

With `2025-06-18` and `2025-11-25`, `result.structuredContent` includes `phase` (`rejected`, `accepted`, or `done`) and compact facts such as `job_id`, `status`, `exit_code`, `error_code`, or `jobs` where applicable. For example, a completed command that exited 1 can return `{"phase":"done","job_id":"job_123","status":"failed","exit_code":1}`. Querying this job returns `phase: done` for the query and `status: failed` for the job. `2025-03-26` omits `structuredContent` and renders resource links as text.

### Verification Commands

Run the project's verification command with `run_command`. For example, this request allows up to ten minutes for a Rust workspace test and immediately returns a job ID.

```json
{"program":"cargo","args":["test","--workspace","--locked"],"timeout_ms":600000,"wait_ms":0}
```

Execution status follows the exit code policy and termination reason for every program. Test counts and failures are available in the tool's output. Inspect that output or the project's own report to determine which tests ran. Clients using the former `evidence` field should read the command output.

### Output Retrieval

Each internal message has a 1 MiB limit including routing fields, JSON escapes and Base64 expansion. Large reports keep their execution phase, result and key facts inline. Look for `outputs` in structured results or a URI in the text. Stored references include `path`, `name`, `mime_type`, `length` in bytes, `sha256`, `complete` (capture reached the end) and `expires_at_ms` in Unix milliseconds. Interrupted captures may contain only a prefix. If a command stream cannot be saved, its entry reports `complete=false`, `reason` and `dropped_bytes` from the preview. Other delivery failures may report `content_unavailable`. Check the job or receipt before retrying a write.

Use the returned path on the same mount. Only explicit output URIs are readable without workspace `read` access. Outputs expire after one hour or on Agent restart. They cannot be used as write targets or working directories.

Stored text uses independent read positions and an index every 512 newlines. Range and tail reads start near the first requested line and reuse the stored digest. Search streams lines from the output. A single exceptionally long line may still require a large search buffer.

Read numbered text with `read_files`, including mixed batches with project files. Use the returned `next` entry for continuation.

```json
{"files":[{"path":"Cargo.toml","ranges":[[1,5]]},{"path":"mcptun://output/<id>/stdout","tail_lines":50}]}
```

Search a text output with `search` using the same patterns and context as a project file.

```json
{"paths":["mcptun://output/<id>/stdout"],"patterns":["error","warning"],"context_lines":2}
```

For exact bytes or an oversized line, pass one output to `read_files`. Put the byte budget inside the file entry. Choose either `offset` or `thumbnail` and omit line and version selectors.

```json
{"files":[{"path":"mcptun://output/<id>/stdout","offset":0,"max_bytes":65536}]}
```

The first text block describes the chunk. Clients that previously decoded every text block as Base64 must check `encoding`. For valid UTF-8 text and JSON, the second block contains the original text (`utf8`), with a default page size of 16 KiB. Binary data and invalid UTF-8 use `base64` with a default of 512 KiB. Both accept `max_bytes` up to 512 KiB. Text pages may end earlier to keep whole characters and fit the encoded message. For a full download, start at offset zero and pass `next_offset` until the page’s `complete` is true. All offsets and lengths count original bytes. Verify the assembled length and SHA-256 against the reference. A complete PNG or JPEG that fits in one read is an image block. Set `thumbnail` to `true` without an offset for a PNG preview up to 320 pixels on its longest side. Previews leave `next_offset` at 0 and do not count toward the original bytes.


## Runtime Limits

Tool arguments named `timeout_ms` take milliseconds. The table shows durations in human-readable units. The Relay's wait budget and the Engine's execution deadline are independent.

| Scope | Default and limit |
|---|---|
| [Relay](../crates/mcptun-relay/src/state/registry/queue.rs) | 64 pending requests per Agent connection, including calls waiting to send: 8 control, 8 query, 48 ordinary (including probes). Long waits also have a limit of 4 per mount and 8 per device. At capacity, tool calls return `Busy` and admin probes return HTTP 503 immediately. Deadlines include queue time and are 75 s for calls and 5 s for probes. |
| [Agent](../crates/mcptun-agent/src/session.rs) and [wire protocol](../crates/mcptun-protocol/src/wire.rs) | Local classified quotas per device: 8 `Control`, 8 `Query`, 8 `Wait` (4 per mount), 16 `Execute`, plus 2 independent probes per connection. Excess calls return `Busy` immediately. Each encoded message is limited to 1 MiB including JSON escaping. |
| [Internal Git operations](../crates/mcptun-workspace/src/repository.rs) | 30 s per subprocess. Record queries reject output above 256 KiB before parsing. The shared-workspace preflight counts up to 500 paths within 500 ms. |
| [Managed checkouts](../crates/mcptun-workspace/src/worktree/managed.rs) | 16 retained copies per owner, 16,384 files, 4 MiB per file and 64 MiB per snapshot. Up to 256 selected untracked paths. Reviews last up to 1 h, latest 16 per mount. Previews share 32 KiB, up to 8 KiB per file. Complete diff up to 64 MiB. Select 1 to 50 paths per apply. |
| [Upstream MCP](../crates/mcptun-engine/src/upstream.rs) | One shared instance per mount and service, eligible for cleanup after 5 min idle. Up to 8 independent sessions per mount and 32 total instances per device. Discovery timeout 15 s, catalog 64 pages or 4 MiB, response 32 MiB. Call deadline 10 min (100 ms to 6 h). Foreground wait 30 s (0 to 300 s). |
| [File discovery](../crates/mcptun-engine/src/tools/find_files.rs) | 1 to 20 directories, optional 1 to 32 globs. Explicit `max_depth` from 1 to 20. Shared `limit` defaults to 200, range 1 to 1,000. Text up to 64 KiB including summaries and continuation. |
| [Workspace search](../crates/mcptun-engine/src/tools/search.rs) | 1 to 32 nonempty patterns. 50 results by default, up to 200. Up to 10 context lines on each side in `text`. Files over 4 MiB are skipped. Lines preview up to 400 characters. The 64 KiB text budget includes indices and the summary. |
| [File reads](../crates/mcptun-engine/src/tools/read_files.rs) | 1 to 20 files, up to 10 MiB each. Omit `ranges` or send 1 to 32 pairs per file. Shared read budget 64 KiB by default, up to 200 KiB. |
| [File changes](../crates/mcptun-engine/src/tools/change_files/) | 50 operations per batch. Up to 50 replacements and 65,536 matching spans per edited file. `writes` content up to 400 KiB per entry. File snapshots up to 4 MiB each, 64 MiB total before and after. Preflight shows up to 32 diagnostics within 8 KiB. Inline diff up to 32 KiB per batch, full diff up to 64 MiB. |
| [One-shot commands](../crates/mcptun-engine/src/execution/exec.rs) | `run_command` defaults to 5 min (100 ms to 10 min), including queue time. `run_command` previews 48 KiB each for stdout and stderr. |
| [Persistent sessions](../crates/mcptun-engine/src/execution/session.rs) | 8 per workspace, eligible for cleanup after 5 min idle; one active job per session (`shell close` and concurrent commands return `Busy` immediately); 60 s per command (100 ms to 300 s), 64 KiB output preview. |
| [Local subagents](../crates/mcptun-engine/src/tools/subagent.rs) | 2 sessions per mount, 4 per device, one active turn per session. Deadline 10 min (100 ms to 6 h) including queue time. Foreground wait 30 s (0 to 300 s). Git preflight up to 500 ms. ACP initialization up to 15 s, cancellation confirmation up to 2 s. Text input up to 128 KiB, ACP lines up to 1 MiB, reply head and tail up to 60 KiB. |
| [Jobs](../crates/mcptun-runtime/src/jobs.rs) | Each mount allows 8 running, 40 total active or queued, 200 finished and 4 shared sandbox execution slots (`exec`, `run_command`). Each job has a 64 KiB transcript budget and a bounded [event ring](../crates/mcptun-runtime/src/events.rs) (64 KiB, 1,024 entries, max 2 KiB per event). |
| `jobs observe` | Omit `wait_ms` or use zero to query immediately. Positive waits run up to 300 s. `run_command` also accepts `wait_ms=0` to return `job_id` immediately. Multi-job observation watches 1 to 32 jobs with a shared `max_bytes` budget (16 KiB default, up to 64 KiB). |
| [Idempotency receipts](../crates/mcptun-runtime/src/receipts.rs) | In memory per registration (`scope_id`, `request_key` of 1..=128 ASCII graphic characters). Active entries stay pinned. Up to 512 terminal entries are retained for 1 h. Summary and error text share 8 KiB including truncation markers. Direct writes retain up to 64 KiB of structured facts separately (`details_truncated` if unavailable). IDs, status and error codes are retained separately. Restart clears receipts. |
| [Outputs](../crates/mcptun-runtime/src/output.rs) | Each mount retains up to 128 anonymous files totaling 256 MiB for 1 h. Each object is limited to 64 MiB. Each read returns up to 512 KiB of original bytes. Restart clears all outputs. |

For long operations, pass `wait_ms: 0` to the producer. Follow the returned ID with `jobs.observe`. Each target accepts `job_id` and an optional `cursor`. Wait supports `mode` (`any` or `all`) and `wake_on` (`done`, `change` or `output`). Waiting can end while execution continues. Use `jobs.cancel` with the individual ID to request cancellation.

`max_bytes` covers event payloads across all targets in request order. If a target's first unread event cannot fit, its `next_cursor` stays unchanged and `required_bytes` gives the size of that event. Retry that target with at least that many bytes. `jobs recover` returns `latest_cursor` when the log is available. This is the newest recorded sequence. Resume from your last delivered `next_cursor`, or use 0 on the first read.

Use `shell` with `{"action":"start","cwd":"app"}`, then `{"action":"exec","session_id":"sess_1","command":"pwd"}` and `{"action":"close","session_id":"sess_1"}`. Persistent sessions merge command stdout and stderr. A timeout or explicit `jobs cancel` after a command has been sent to the shell kills the session process group and permanently invalidates the `session_id`; an abort or timeout before writing preserves the idle session. Repeated `shell close` calls succeed once idle, or return `Busy` while an active job owns the session. The Agent resets its reconnect delay after 30 seconds of stable service.

`mcp call`, `subagent start`/`message`, `run_command`, `shell` (`start`/`exec`), `change_files`, and `worktrees` (`checkout`/`apply`/`remove`) accept an optional `request_key`. Retrying with the same `(scope_id, request_key)` and identical canonical parameters deduplicates concurrent or completed calls and returns the existing job or bounded receipt. Reusing a key with different parameters returns `Conflict`. `jobs recover(request_key)` queries receipt state without creating an execution, reports `history=expired` when job history was evicted before the receipt expired, and returns `unknown` after receipt eviction, TTL expiry, or process restart.

An accepted edit or worktree creation keeps its admission slot and receipt through completion even if the caller disconnects. Retries are matched after workspace identity and permission checks, before resolving the current working directory or executable. Foreground waits do not affect identity. A retry after queued cancellation or timeout returns the job ID, terminal status and reason even when the transcript is empty.

End the HTTP request to stop observing. The Relay drops unsent requests and sends an internal `Detach` for calls already dispatched. If the notification is lost, the remaining transport budget limits the Agent's observation. Neither this budget nor a disconnected socket cancels accepted work. Use `jobs cancel` to request a stop. Keep `request_key` unique across clients sharing a mount, for example `client-name:<UUID>`.

Ordinary reconnects reuse the same Engine, scope, jobs and receipts. A replacement connection retires the previous connection without a reconnect loop and stops jobs in removed or changed scopes. Authentication rejection stops retries and lets accepted jobs finish. Device revocation stops admission and cancels jobs on receipt, including on reconnect with a revoked credential. Local SIGINT/SIGTERM also requests shutdown. Already accepted writes drain before shutdown or root archival.

`join` writes [job snapshots](../crates/mcptun-runtime/src/jobs/persistence.rs) on admission and completion under `agents/<relay-hash>/scopes/<scope_id>/jobs/<sanitized_workspace_id>-<canonical_path_hash>/` in the state directory. Each snapshot omits request arguments and retains up to 8 KiB of transcript tail within a 128 KiB file limit. Output and errors may contain sensitive data. History eviction removes the corresponding snapshot after the last writer finishes. Reopening the same history clears abandoned temporary writes, skips incompatible files and marks unfinished jobs `unknown` without replaying them. Older snapshots load automatically. Single-step results supply the job outcome. Multi-step results remain in the bounded transcript with their original indices and the aggregate job status.

After saving a new registration, `join` keeps the four newest inactive managed scopes for that Relay, skips locked live scopes and reclaims older managed snapshots, including archived ones. Unmarked directories and unrelated files are left alone. A new pairing cannot load another pairing's history.

A root replacement confirmed at runtime stops the old engine and archives its history as `<namespace>.archived-<uuid>/`. Reopen and register the workspace to use the new root. If archiving fails, reopening retries the archive before loading history. Job history does not persist the device identity.

## Troubleshooting

| Symptom | Next check |
|---|---|
| `run_command` or a `jobs` action missing | Compare requested and effective capabilities at startup. Run `mcptun doctor --dir . --json` in the workspace. After fixing startup isolation, reopen the workspace to recompute capabilities. |
| `tools/list` works but calls fail with `-32002` | The Relay caches the catalog while the Agent is offline. Check `mcptun status` and run the Dashboard's workspace probe. Check job or file state before retrying a write. |
| `tools/call` returns `-32602` | Check `params.name` against a fresh `tools/list`. An unpublished tool is rejected before forwarding. |
| A result has `isError: true` | Read the tool's error text. Check action permissions, file versions, and output budgets. If a persistent session was terminated, start a new one. |

## Security and OAuth

The Agent connects outbound. Only expose the Relay's public listener (`:8787`) through a tunnel. Keep the Dashboard and `/api/admin/*` on their default loopback listener (`127.0.0.1:8788`). The admin plane rejects forwarded requests carrying `CF-Ray`, `CF-Connecting-IP`, `X-Forwarded-For`, or `Forwarded`.

The admin API requires `Authorization: Bearer <ADMIN_TOKEN>`. The Dashboard asks for the admin token on each page load and keeps it in memory. Unless explicitly configured, this separate admin token changes on each Relay launch. The Relay writes it atomically with mode `0600` to `relay-admin.token` in the state directory. A write failure stops startup. Keep terminal logs private.

The Relay requires per-workspace Bearer authentication, including on loopback. The admin listener only accepts IPv4 or IPv6 loopback addresses. MCP and admin requests with an `Origin` must match the corresponding service origin. Native clients can omit this header.

On same-device registration, increasing a capability, adding an extension, widening a tool list or workspace mode set, changing a keyed extension identity, or replacing the root rotates the affected static token and removes that mount from existing grants. Shrinking permissions preserves credentials and retires the old runtime scope. A changed authorization snapshot requires fresh consent on a pending approval page. See the [authorization lifecycle](DECISIONS.md#d04-挂载连接与授权生命周期).

The built-in OAuth server publishes metadata at `/.well-known/oauth-protected-resource/d/{mount_id}/mcp` and `/.well-known/oauth-authorization-server`. It supports PKCE S256, client metadata documents, dynamic registration (`/oauth/register`), Dashboard registration, refresh token rotation, and workspace-scoped grants.

The only supported scope is `mcp:tools`, also used when omitted. Up to 256 approvals may wait for consent for five minutes each. Metadata requests use HTTPS with a public DNS hostname, pin the checked addresses for the connection, and disable redirects and proxies. Each request has a five-second deadline and a 32 KiB body limit.

### Linux Execution Boundary

File tools require Linux `openat2`. They open files relative to the workspace directory handle and reject traversal, external symlinks, direct `.git` writes, and non-regular file reads. Publishing new files requires `renameat2` with `RENAME_NOREPLACE` support. An unsupported filesystem fails the operation. A batch checks preconditions before committing and attempts rollback on failure. Concurrent writers do not get transaction isolation.

Git subprocesses start from the opened repository directory. Git and ignore-file traversal still resolve paths themselves. Keep repository metadata and concurrent local writers trusted. Only mount directories whose contents you intend to share with authorized clients.

The host fixes the mode at startup. Select it with `--mode sandbox` (default) or `--mode full-access` on a direct mount. With `--config`, put `mode = "full-access"` in a local profile and omit `capabilities` and `registry_hosts`. All clients of that mount share the mode. Inspect `workspace` or the Dashboard to see it.

```bash
mcptun up . --mode sandbox --allow-exec --allow-edit
mcptun join https://relay.example ~/projects --collection --allow-exec --allow-edit --review-access --review-dir '~/Documents/Private'
mcptun up . --mode full-access
```

**Full access.** This grants all built-ins. Commands and persistent shells run directly with the Agent user's filesystem and network rights, including other projects, credentials, service state and Git metadata. The launcher clears inherited service variables and supplies HOME and the controlled toolchain path. Jobs still enforce execution budgets. Initial cwd selection and direct file tools retain workspace routing. Use a trusted client and account. Omit sandbox flags, directory requests and registry rules.

**Sandbox.** Bubblewrap isolates networking, protects existing root Git metadata and mounts the selected checkout at its real path. Commands can access project environment files. A failed isolation probe disables sandbox execution and network access. The HOME root and ordinary top-level files are read-only. Initialize missing top-level directories on the host. Existing ordinary directories, including personal documents, automatically allow reading and, with `edit`, modification and deletion.

The [HOME policy](../crates/mcptun-sandbox/src/linux/home.rs) excludes known identity paths, service state, configured credential files, hidden top-level files and other configured mounts. It checks paths, not arbitrary content. Ordinary directories can contain private files or tools used in later host builds. The Agent projects existing children of mixed roots such as `~/.cargo` and `~/.gradle` separately. Existing dependency subdirectories use host storage. New direct entries at a mixed root can be temporary and disappear on exit. Initialize required cache subdirectories on the host for persistence.

**Directory approvals.** Request concrete subdirectories of `~/.config` or `~/.local`, or existing paths restricted with `--review-dir`. Host rules apply to all sandbox mounts in the process. Only `join --review-access` accepts requests. Protected paths and their ancestors are ineligible. Link traversal is rejected. Use up to eight requests at launch. Write access requires `edit`.

```json
{"program":"example","cwd":"app","read_dirs":["~/.config/example"]}
```

```json
{"action":"start","cwd":"app","write_dirs":["~/.local/share/example"]}
```

The Dashboard can deny, allow one execution or automatically grant future launches in this project and its worktrees. Each decision waits up to 60 seconds within the caller's deadline. A write grant can satisfy a read request. An upgrade from read to write requires approval. New automatic grants replace overlapping ones. Grants bind the directory path, device and inode. Revocation affects new launches. Close existing sessions to end their access.

**Wire v10 migration.** Upgrade Relay and Agent together. Existing exec mounts require new client consent. Mode and sandbox review rule changes rotate mount credentials and job scopes. Refresh the client catalog after reconnecting. Old directory grants expire. Existing HTTPS grants remain available. Keep prior state directories for worktree and history recovery.

The [path policy](../crates/mcptun-workspace/src/policy.rs) permits tracked `.envrc` in snapshots and delivery. It excludes `.env` and `.env.*` except example, sample, template and dist variants. External adapters have separate permissions. Persistent shells verify checkout, Git metadata, approved HOME directory and protected file identities before dispatch. Restart a stale shell after correcting the affected path.

### Registry HTTPS

Sandbox mode blocks direct outbound connections by default. [Host Nix daemon](#host-nix-daemon) operations use the daemon’s own network policy. With `--allow-exec --allow-net` or profile capabilities `["read","exec","net"]`, the Agent provides an HTTPS proxy inside each isolated network namespace. Enabling `net` on a registered mount rotates the Bearer token and requires fresh OAuth consent. Deploy wire v10 Agent and Relay together. Older versions gave `net` direct host network access.

Run `mcptun doctor --json` to see `sandbox.available`, `binary`, `network_isolation`, `reason` and `https_registries`. The default hosts are:

- `index.crates.io` and `static.crates.io`
- `registry.npmjs.org` and `registry.yarnpkg.com`
- `pypi.org` and `files.pythonhosted.org`
- `proxy.golang.org` and `sum.golang.org`
- `repo.maven.apache.org`, `repo1.maven.org` and `plugins.gradle.org`

For Dashboard approval, start the Agent with `mcptun join <relay> <path> --allow-exec --allow-net --review-access`. This delegates approval of additional HTTPS destinations to the Relay administrator for net-enabled mounts with default registries. Open the loopback Dashboard and sign in before starting a build. Pending requests show the project, program, job or shell ID and exact destination. The proxy waits up to 60 seconds, subject to the tool and client timeouts. A Gradle Wrapper may time out sooner, even with `--offline` when the distribution is missing. Use a project grant for each approved redirect host before retrying. Re-run a timed-out build after saving the project grant.

- **Allow pending connections** releases the concurrent requests for this execution and hostname.
- **Allow for job** or **Allow for shell** covers reconnects until the job or shell exits. **Deny** blocks retries for that lifetime.
- **Remember for project** also covers other jobs and managed copies of this project under the same mount authorization. The Agent saves grants in `MCPTUN_HOME/network` outside projects. **Revoke** removes the saved grant for future connections. Existing tunnels and separately issued execution approvals finish under their original decisions.
- Every redirected hostname is checked separately. The Relay records acknowledged decisions in its live audit feed. Reloading the Dashboard or reconnecting the Agent retrieves its current snapshot.

With the default registry policy, `up` and Agents running without `--review-access` reject additional HTTPS destinations immediately. Use the Dashboard for interactive decisions or configure the required hosts at startup.

Explicit host lists are strict and skip interactive approval. Use repeated `--registry-host` options with `up` or `join`, or set `registry_hosts` in a host profile. Both forms replace the entire default list for the mount. Supply 1 to 128 exact DNS names. Each redirect must also be allowed. Restart the local service after editing the profile. The following example grants HTTPS to all paths on these three hosts, including GitHub and its release asset service, for a Gradle Wrapper download.

```toml
[profiles.wrapper]
capabilities = ["read", "exec", "net"]
registry_hosts = ["services.gradle.org", "github.com", "release-assets.githubusercontent.com"]
```

For builds add the required repository hosts, such as `repo.maven.apache.org`, to that same list. The helper exports `HTTPS_PROXY`, `https_proxy` and JVM HTTPS proxy properties via `JAVA_TOOL_OPTIONS` for ordinary commands and persistent shells. The proxy requires HTTP CONNECT to port 443 and a matching TLS server name. The Agent resolves approved names through the host resolver. HTTP paths, methods and payloads remain encrypted, so this grant also permits writes supported by those hosts. Direct connections, other hosts, Git remotes and redirects outside the list are unavailable. Each proxy allows 32 concurrent connections with 15 seconds for setup and 10 minutes total per connection. A persistent shell retains its proxy until exit. Package managers store downloads in their own directories under approved host directories.

## Nix Development Environment

Run these commands from the repository root. See the [contributor guide](../CONTRIBUTING.md) for the disk guard, focused tests, and Bubblewrap verification.

```bash
nix develop
./scripts/check.sh
cargo run --locked -p mcptun -- doctor --dir .
cargo build --release --locked -p mcptun
./scripts/trim-target.sh --dry-run  # Preview cleanup; override the default 1024 MiB with MAX_TARGET_MB.
```
