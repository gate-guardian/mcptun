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
        (list_dirs, find_files, read_files, search, change_files,
         run_command, jobs, worktrees)
```

### Standalone Local MCP

```bash
mcptun up . --listen 127.0.0.1:8789
```

Connect to `http://127.0.0.1:8789/mcp` with `Authorization: Bearer <MCP_TOKEN>`. `up` prints a fresh token on each launch. It binds only to loopback and runs the same tools without the Relay, pairing, or Agent job persistence.

### Mounts and Device Management

Use the MCP URL printed by the Agent or shown in `mcptun status`. The Relay may add a suffix to the public mount ID when two devices use the same name. To mount several directories, repeat `--workspace NAME=PATH` on `join`. With this option, only the explicit list is mounted. All entries share the requested flags; the Agent evaluates isolation for each directory separately.

Run `mcptun pair`, `mcptun status --json`, or `mcptun revoke <device_id>` on the Relay host. Pairing tokens are single-use and expire after 10 minutes. The Agent prints a workspace Bearer token when issued. Status queries omit its value. If you lose it, use **Rotate Token** in the Dashboard and update your client with the new value shown once.

### Restart and Recovery

The state directory defaults to `$XDG_STATE_HOME/mcptun` or `$HOME/.local/state/mcptun`. Set `MCPTUN_HOME` to an absolute path to override it. Keep it private, on a local filesystem and outside all mounts. Use the same state directory for the Relay and its admin commands. The Agent can use its own directory on another machine.

- `relay` exclusively opens `relay.sqlite3`. It retains devices, mount mappings, tool catalogs, authorization summaries, unconsumed pairing tokens, OAuth clients and grants, expirations and revocations. Only credential hashes enter the database. Pending approvals, OAuth codes, calls, connections and audit events are transient. Devices start offline and reconnect automatically while their Agents are running.
- On first pairing, `join` saves `agents/<relay-hash>/identity.json` with mode `0600`. This file contains the device credential and private extension signing key. Subsequent launches use the canonical Relay WebSocket endpoint to select the identity. Use the same URL and repeat the intended mount selection. Only one `join` can own that identity at a time. Another `MCPTUN_HOME` creates an independent device. Use a stable Relay URL for long-lived deployments.
- To start a new pairing, explicitly supply a fresh `--pair-token` or `MCPTUN_PAIR_TOKEN` once. Clear the environment variable before restarting. A failed pairing leaves the previous identity intact. Replacing the local identity does not revoke the previous device on the Relay. Revoke it explicitly when retiring it. A revoked device is denied on the Relay immediately. The Agent removes the saved identity on receiving `Revoked`, including after reconnecting from offline.
- `join` reopens the configured roots and recalculates effective permissions. Unchanged mounts recover bounded job snapshots and managed checkouts. Changed root identity, effective capabilities, extension grants or pairing get fresh scopes. Interrupted jobs become `unknown` and are never replayed. Live sessions, request receipts, artifacts and review IDs expire on Agent restart. Look up jobs by `job_id` and review checkouts again before applying changes.

The first persistent release starts with a new database. Pair once after upgrading from a memory-only Relay. Startup rejects damaged, empty, locked or incompatible databases and a different `--no-mcp-auth` mode. Keep a separate state directory for anonymous deployments. The main SQLite database has a 256 MiB limit. Allow additional space for transaction journals. Stop the Relay before moving its state. Restoring an older database can restore older permissions and revoked credentials.

### Local Profiles

Use an explicit TOML file outside all configured workspace roots. `up` requires exactly one `--mount`. `join` accepts repeated `--mount` options and defaults to all configured mounts. Directory arguments, `--workspace`, `--name` and `--allow-*` flags cannot override a profile.

```bash
mcptun up --config ~/.config/mcptun/local.toml --mount review
mcptun join https://relay.example --config ~/.config/mcptun/local.toml --mount dev --mount review
```

The two mounts in this example share files. Each has its own catalog, access credentials, jobs, sessions, receipts and artifacts. Replace the absolute workspace paths with local directories.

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
{"name":"jobs","arguments":{"action":"wait","job_id":"job_42"}}
{"name":"mcp","arguments":{"action":"close","session_id":"mcp_1"}}
```

`list` reads the configured scope without connecting. `search` filters names and descriptions and accepts `next_offset` as the next `offset`. Omit `server` to search across services. Failed services appear in `unavailable`. `describe` returns the upstream `inputSchema`. Discovery on a session server without a session ID uses a temporary instance. Each call checks both the allowlist and the live upstream catalog.

Shared calls serialize on one lazy connection per mount and service. Each `open` creates an independent instance. Concurrent operations on that session return `Busy`. A lost session requires a new `open`. HTTP servers must issue `Mcp-Session-Id` to use `session` mode. HTTP supports JSON and SSE responses to POST, optional Bearer credentials and best-effort session DELETE. The client disables redirects, proxies and automatic request retries. Stdio uses the controlled process launcher. Both transports trust the configured service with its own host permissions and credentials.

Top-level `call` creates a job. Upstream `structuredContent` is nested under `result`. Text, images and audio are delivered inline or through [artifacts](#artifact-retrieval). Use a compact `jobs get` or `wait` without a cursor to retrieve background results. In a job plan, `call` shares the parent job and returns media references under `step_artifacts` keyed by step index. `jobs cancel` requests cancellation and closes the instance. Losing the response after dispatch, including an unconfirmed HTTP stop, can leave `status=unknown`. Check upstream state before retrying.

### Local Subagents

`subagent` delegates work to a trusted local ACP v1 executable over stdio. The example above uses OpenCode. Install and configure the provider on the development machine. Use an absolute executable path if it is outside the controlled `PATH`. The default temporary home is empty. Supply the provider's required environment variables through the preset, or explicitly grant `real_home = true` to use the host account's configuration and credentials.

**The external program runs outside the built-in sandbox.** Its own tools, configuration, credentials and network access determine what it can do. Even a profile with `capabilities = []` may grant a powerful agent. A remote caller selects a named preset and supplies task text. The caller cannot override the command, environment, working directory, model or server list through the tool schema. The gateway passes no MCP servers and declines interactive requests for additional permissions.

Use the `name` and `arguments` below as MCP `tools/call` parameters. Replace the example IDs with those returned for your mount. Generate a fresh `request_key` for each new turn and keep the same key on retries.

```json
{"name":"subagent","arguments":{"action":"list"}}
{"name":"subagent","arguments":{"action":"start","provider":"coder","workspace":"current","task":"Inspect the failing parser test.","request_key":"client:67760420-8773-45ef-a86c-4072cd8c0f9a","wait_ms":0}}
{"name":"jobs","arguments":{"action":"wait","job_id":"job_42","cursor":0,"wake_on":"output","timeout_ms":10000}}
{"name":"jobs","arguments":{"action":"recover","request_key":"client:67760420-8773-45ef-a86c-4072cd8c0f9a"}}
{"name":"subagent","arguments":{"action":"message","agent_id":"agent_7","message":"Add a regression test.","request_key":"client:29f691bb-7f61-4406-9f25-01fbbb2124b5"}}
{"name":"subagent","arguments":{"action":"close","agent_id":"agent_7"}}
```

- `list` returns available providers, capabilities, actions and mount-local sessions. The current ACP adapter supports incremental text, tool activity and cancellation. It reports `resume=false` and `steer=false`. `steer` requires a supporting provider and both the current `agent_id` and `job_id`.
- `start` opens a conversation and creates its first job. The default is `current` unless the preset only allows `worktree`. In `current`, changes appear immediately in the shared directory. With built-in `read`, the initial response includes `git_before` with HEAD and staged, unstaged and untracked entry counts. A truncated result, non-repository, timeout or unavailable status does not block the turn. The summary cannot establish authorship.
- `message` uses the idle conversation and returns a new `job_id`. A busy `message` or `close` reports the active job. Neither `start` nor `message` can run inside a job plan. If the caller disconnects, use `jobs recover` to find both IDs. Resume the event stream with the last delivered `next_cursor`. Agent text is never counted as test evidence.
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
- `worktrees list` reports managed IDs on this mount. Use `worktrees diff` with `read` for a review relative to the original delivery baseline, including selected local changes. Each file has a change kind, before and after SHA-256 and executable flag, a preview and `truncated`. A truncated review includes the complete diff in `artifact`. Binary changes include Base64 data.
- `apply` accepts only distinct reviewed paths. The source must still match the review. The parent must match the baseline or already contain the result (`unchanged`). Additions and modifications require `edit`, deletions require `delete`. Preflight covers the entire batch. The edit transaction rechecks versions, publishes each file atomically and attempts rollback on conflict. Other host processes can still race the transaction. No commit, merge or parent index update occurs.
- Close the conversation before `remove`. With undelivered or ignored files, explicitly set `discard=true` to abandon them. Cancellation, disconnect and stopping the service leave completed checkouts on disk. `worktrees create` remains a separate manual operation inside the main root.

Managed copies and baselines live under `worktrees/` in the [state directory](#restart-and-recovery). `up` uses the canonical config path, mount ID, effective capabilities and root identity. `join` binds ownership to the paired device, Relay, local mount, scope, effective permissions, extension identities and root identity. The same owner can reopen a verified checkout and generate a new review after restart. Restart clears prior `change_id` values. A new pairing cannot access previous copies. Missing or damaged ownership or baseline records require local inspection and prevent automatic delivery and cleanup.

### Cloudflare Quick Tunnel

Enter `nix develop` (bundles `cloudflared`) or ensure `cloudflared` is installed:

```bash
# Terminal 1: Launches Relay + managed cloudflared Quick Tunnel.
# Enables per-workspace MCP Bearer auth by default and prints a pairing command.
mcptun relay --cf-tunnel

# Terminal 2: Replace the example URL and enter the pairing token when prompted.
mcptun join 'https://<random>.trycloudflare.com' . --allow-edit
```

Open the Dashboard at `http://127.0.0.1:8788/` on the Relay host to copy a configuration keyed by the public mount ID, probe workspace readiness, inspect the tool catalog, or rotate/revoke tokens.

### Cloudflare Named Tunnel

Managed via token:

```bash
export CLOUDFLARED_TOKEN="<your-cloudflare-tunnel-token>"
mcptun relay --public-url https://mcp.example.com --cf-tunnel-token "$CLOUDFLARED_TOKEN"
```

Or run `cloudflared` separately with [deploy/cloudflared-config.example.yml](../deploy/cloudflared-config.example.yml) pointing strictly at `http://127.0.0.1:8787`:

```bash
mcptun relay --public-url https://mcp.example.com
```

## MCP Requests

Replace `mcptun` in the URL with your public mount ID. Both local and remote endpoints [support](../crates/mcptun-mcp/src/mcp.rs) `2025-11-25`, `2025-06-18`, and `2025-03-26`. Send the version returned by `initialize` on later requests. An omitted header defaults to `2025-03-26`; an unsupported header returns HTTP 400.

Upgrade the Relay and Agent together. Starting with wire v4, both peers must accept JSON text and binary messages prefixed with 0x01 (raw DEFLATE). Senders try compression for JSON of at least 1024 bytes and use it only when the result is smaller. The 1 MiB limit applies before compression and during decompression. The `Hello` and `Welcome` include the extension authorization summary even when empty. MCP clients keep using the date versions above. A reconnect with an unchanged registration preserves the mount and bearer token without sending the token again in `Welcome`.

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
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_dirs","arguments":{}}}' | jq .
```

## Workspace Permissions

`up` and `join` start read-only. Every authorized client of a mount sees the same tool catalog. The Engine also checks each action at execution time.

| Requested flag | Effect when granted |
|---|---|
| `--allow-edit` | Create, overwrite, edit or move files with `change_files` and create Git worktrees. |
| `--allow-delete` | Delete files with `change_files`. Either edit or delete exposes `change_files`, `worktrees list`, and `jobs recover`. |
| `--allow-exec` | Run commands and use all `jobs` actions when the Linux sandbox meets the requested isolation. |
| `--allow-net` | Allow network access for sandboxed commands. Has no effect without `--allow-exec`. |

Use `tools/list` for the current schemas.

Every mount can read its own artifacts. `jobs get`, `list`, `wait` and `cancel` require `exec` or an extension grant. `recover` additionally allows `edit` or `delete`. Only built-in `exec` permits `start` and `parallel`. Each step still checks its own tool permissions.

To explore a project, call [list_dirs](#directory-browsing) with `{}` and pass selected paths to [read_files](#file-reads) in one batch. Consult project instructions, scripts and CI configuration for the commands to run. For general Git queries, use `run_command` with `exec` or a separately authorized local extension. A read-only mount has no built-in Git query tool.

To reduce output, use `search` with `action: files` or `count`, or supply `known_version` to `read_files` to skip unchanged content. Long transcripts appear only in `content`.

### Directory Browsing

Use `list_dirs` to browse the immediate children of one or more workspace directories. It requires `read`, includes ignored names, and reports symlink types. External targets are marked `symlink_external` without exposing their contents. Omit `paths` for `["."]`. The old tool name `list_dir` and singular `path` argument are rejected.

```json
{"paths":["src","tests","docs"],"max_entries":60}
```

Groups follow input order. Within each directory, entries are sorted by name. The batch shares one `max_entries` limit and one text budget. Each directory gets a header, then one complete entry per round while space remains. Structured `dirs` contains one item per input. Successful items report `path`, `status: "ok"`, `shown` on this page, `total` in the directory at the time of this call, and `truncated` if entries remain. A directory with zero entries shown can still have more entries available. Use the [next page](#discovery-pages) to continue the batch.

An ordinary lookup failure such as a missing directory returns a tool error for a single path. In a batch it returns `status: "error"` and an `error` message for that path. A workspace boundary violation or two paths resolving to the same directory reject the batch. Remove the offending path or duplicate and retry.

### File Discovery

Use `find_files` to search recursively under a shared `path` (default `"."`). It requires `read`. The walk respects `.gitignore`, skips `.git`, and does not follow symlinks encountered during traversal. Omit `globs` to return all eligible files. When supplied, `globs` must be a nonempty array, even for a single pattern. The singular `glob` argument is rejected here.

```json
{"path":"crates","globs":["*.rs","Cargo.toml","!generated/","lib.*"]}
```

Patterns use Gitignore-style syntax relative to `path`. Positive patterns match as a union. A leading `!` excludes matches from the entire batch regardless of order. A directory exclusion prunes its subtree. With only exclusions, the walk starts from all eligible entries. An invalid pattern rejects the batch and identifies its zero-based index. `include_dirs` defaults to true only when `max_depth` is supplied without `globs`.

Each path appears once. In the example, `crates/a/src/lib.rs` ends with `[0,3]`. If that is the only result, the header and structured `glob_counts` show `[1,0,null,1]`. Counts cover returned entries only. Each exclusion occupies a `null` slot. Results omit indices and counts when there is at most one pattern or all patterns are exclusions.

`truncated` indicates that the result or text limit cut the response short. Use the [next page](#discovery-pages) to continue. Traversal and metadata errors are counted separately in `skipped.unreadable`, with up to three workspace-relative samples in `skipped.unreadable_samples`. Both discovery tools can run as Job steps.

### Discovery Pages

When `list_dirs` or `find_files` has more entries, pass the entire top-level `next` object as the next call's arguments to the same tool. The final text line contains the same JSON after `next: `. The last page omits `next`. The 64 KiB text limit includes this line. If no complete entry can fit alongside the continuation, split the batch or narrow the query.

For `list_dirs`, `next.paths` lists only unfinished directories. The next round starts after the last directory that received an entry. Each `after` key matches one of the requested directory paths. Its value marks the last child returned for that directory. A directory that received no entries keeps its previous cursor, or has no cursor if it has yet to receive an entry. In this example the first page delivered only `src/a`, so the next call starts with `tests`.

```json
{"paths":["tests","src"],"max_entries":1,"after":{"src":"a"}}
```

For `find_files`, `after` marks the last delivered path relative to the starting directory. The walk compares path components in traversal order, so `a/` precedes `a/lib.rs`, which precedes `a.txt`. `next` preserves the filters and limits. Counts are per page. Check `skipped` on each page for entries the walk could not access.

```json
{"path":"crates","globs":["*.rs","Cargo.toml"],"max_results":20,"after":"a/src/lib.rs"}
```

Treat cursors as opaque strings. Some names require encoding to preserve their original bytes. Each call checks permissions and reads the live workspace again. The last returned entry may have been deleted. An insertion before a cursor can be missed, and a rename across a cursor can cause the same file to appear under another name. Restart from the first page to recheck the current tree.

### Workspace Search

`search` requires `read`. Supply `patterns` even for a single pattern, such as `{"patterns":["FileVersion"]}`. The singular `pattern` field is rejected. A batch shares one `path` (directory or file), `globs`, `exclude_globs`, `mode`, `case_sensitive` setting and result budget. Use separate calls for different scopes or matching modes.

```json
{"patterns":["FileVersion","ReadFileItem","ToolError"],"path":"crates","globs":["*.rs","*.toml"],"exclude_globs":["tests/","Cargo.lock"]}
```

`mode` defaults to `literal`. A pattern such as `foo.bar()` matches the exact substring, including the dot and parentheses. Set `mode` to `regex` to use Rust regular expressions for the whole batch. Escape backslashes in JSON strings.

```json
{"patterns":["fn\\s+\\w+","struct\\s+\\w+"],"mode":"regex","globs":["*.rs","*.toml"],"exclude_globs":["tests/","Cargo.lock"]}
```

An invalid regex rejects the batch before traversal with `InvalidInput`. The diagnostic identifies the zero-based pattern index, the one-based line and column within that pattern, and the cause. Correct the expression or send literal strings in a separate call. There is no automatic fallback.

Each optional filter accepts 1–32 Gitignore-style patterns. Includes match as a union, exclusions take precedence and prune matching directories. Use `exclude_globs` for exclusions. A leading `!` or `#` is invalid. Omit `globs` to include all eligible files.

Both modes match one line at a time and are case sensitive by default. Set `case_sensitive` to `false` to ignore case. Directory walks respect `.gitignore` even when a glob is supplied. A line matches if any pattern matches it. Repeated or overlapping matches count once per line.

`action` defaults to `text`, which shows matching lines and optionally `context_lines` before and after. `files` lists each matching path once. `count` reports matching line counts per file. `max_results` limits matching lines in `text` and files in the other modes. A `truncated` header means the response is incomplete. Narrow the scope or raise `max_results` within the [limits](#runtime-limits).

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

`read_files` and `change_files` use the same `version`, the first 16 hexadecimal characters of the SHA-256 of the original file bytes. Input is case insensitive and output is lowercase. The Engine scans the whole file even for a single range. Each `ok` result includes the version, delivered `ranges` and `total_lines`. Ranges past EOF contribute no lines.

Send `known_version` to skip content you already have. A match returns `unchanged`, a mismatch returns the current content. Send `version` to require a match. A mismatch returns `Conflict` for a single file or `status: conflict` with `current_version` in a batch. Neither a conflict nor an unchanged file consumes body budget. If both conditions are present, `version` is checked first.

To resume a batch, collect the `next` objects from partially read and `skipped` files and pass them directly as the next call's `files` array. Text responses show the same JSON on a `next: ` line under each affected header. Each object contains the original `path`, all remaining `ranges` up to EOF and the file's `version`. For example, after line 40 above, the remaining ranges are `[[180,210],[500,530]]`. Completed and failed items have no `next`.

Choose a fresh `max_bytes` for each call or use the default. A version change anywhere in the file invalidates the continuation. Read the file again to get a fresh version. The 64-bit check has a collision risk. Full digests are still used for publication, worktree delivery and artifact integrity.

### File Changes

`change_files` replaces `edit_files` and its `changes[].kind` format. Send 1 to 50 operations across the authorized arrays. Omit unused groups. The order is `writes`, `edits`, `moves`, `deletes`, independent of JSON key order. Use each path once. An edit and move may share the original file path, as in this preview for `names.txt` containing `A B\n`.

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

`result` is `preview` or `committed` on success. `files` records each final file's input position, status, paths, versions and line counts where available. `changed` excludes `unchanged` files. The default `diff_mode` is `summary` on commit and `full` on preview. Set either explicitly to override it. Summary skips unified diff rendering and storage. Large full diffs set `diff_truncated` and include the complete diff in `artifacts` for [retrieval](#artifact-retrieval). Without `read` the tool omits diff content and line counts.

`preflight_failed` means no workspace writes. Check `errors`, `omitted`, `omitted_range` and `unchecked`. A publication failure reports `rolled_back` or `rollback_incomplete`. Inspect files marked `rollback_conflict` or `unknown` before retrying. `reverted` means restored, `failed` means publication failed before writing the file, and `untouched` means the item had not started. Per-file publication is atomic. A batch has no isolation from other processes. After a lost response, query `jobs recover` with the original key. If the receipt is `unknown`, inspect the files before resubmitting.

### Job Outcomes

**Upgrade note for 1A.** A failed `run_command` tool step now fails the job. Earlier versions could mark the step successful and run subsequent writes. Serial plans stop on failure by default. `continue_on_error: true` runs the remaining steps but keeps the failure in the final status. Timeout and cancellation always stop the serial plan. Parallel snapshots report each step in input order.

`run_command` accepts `output_mode` on `run` and `session_command`. The default `auto` folds runs of at least ten Cargo progress lines (`Checking`, `Compiling`, `Fresh`), keeping the first and last two lines. `summary` folds runs of four or more and keeps one line at each end. Diagnostics interrupt a run. `raw` disables folding. The original UTF-8 stream for each folded result is available through `jobs.read_artifact`. Streams over 2 MiB and failures to store the original use the regular bounded head and tail. Inline byte limits apply in every mode.

Native `exec` steps and `run_command` with `action: run` accept `allowed_exit_codes`, a nonempty list of integers from 0 to 255. It replaces the default `[0]`. For example, this command treats a search with no matches as a valid result while preserving the actual exit code.

```json
{
  "action": "start",
  "steps": [
    {"kind": "exec", "program": "grep", "args": ["TODO", "README.md"], "allowed_exit_codes": [0, 1]}
  ]
}
```

Timeout and signal termination cannot be accepted through this list. A persistent `session_command` requires a completion record with exit code 0. A lost shell fails the step. A rejected action or failed direct execution sets `isError: true` and keeps diagnostics. A successful `jobs get` or `jobs wait` can return a failed job with `isError: false`. Invalid requests, unknown tools and transport failures return JSON-RPC errors.

With `2025-06-18` and `2025-11-25`, `result.structuredContent` includes `phase` (`rejected`, `accepted`, or `done`) and compact facts such as `job_id`, `status`, `exit_code`, `error_code`, `steps` or `evidence` where applicable. For example, a completed command that exited 1 can return `{"phase":"done","job_id":"job_123","status":"failed","exit_code":1}`. Querying this job returns `phase: done` for the query and `status: failed` for the job. `2025-03-26` omits `structuredContent` and renders resource links as text.

### Test Evidence

Run the project's verification command with `run_command`. For example, this request allows up to ten minutes for a Rust workspace test and immediately returns a job ID.

```json
{"action":"run","program":"cargo","args":["test","--workspace","--locked"],"timeout_ms":600000,"wait_ms":0}
```

`run_command.run` and native `exec` steps recognize `program: "cargo"` with `test` as the first argument, optionally preceded by `+toolchain`. Subsequent arguments pass through unchanged. The Engine reads stdout before transcript truncation and aggregates complete libtest summaries across targets. Shell commands, scripts and other programs report execution only.

`status` describes execution. The direct result's `evidence` and each job step's `evidence` describe observed test results. The text header shows `tests=passed`, `tests=failed` or `tests=inconclusive`. A reported test failure fails the command even when `allowed_exit_codes` includes its exit code. A zero exit with no tests run gives `inconclusive` with `zero_tests_run`. Incomplete or unrecognized reports and nonzero exits cannot establish a pass. The counts only describe that run.

### Artifact Retrieval

Each internal message has a 1 MiB limit, including routing fields, JSON escapes and Base64 expansion. Large reports keep their execution phase, result and key facts inline. Look for `structuredContent.artifacts` or the textual `artifact_id` summary. Each reference includes a name, media type, byte length, SHA-256 and `expires_at_ms` in Unix milliseconds. A `mcptun://artifact/` link identifies a managed object. Use `jobs` to retrieve it with the same mount credentials.

```json
{"action":"read_artifact","artifact_id":"artifact_...","offset":0,"max_bytes":65536}
```

The first text block describes the chunk. Decode the second text block as Base64, then use `next_offset` until `complete` is true. Verify the assembled length and SHA-256 against the reference. A complete PNG or JPEG that fits in one read is an image block. Set `thumbnail` to `true` with offset 0 for a PNG preview up to 320 pixels on its longest side. Previews leave `next_offset` at 0 and do not count toward the original bytes.

Expiry, an unavailable preview or a full store does not change the operation's outcome. `content_unavailable` identifies delivery failures. Check an existing receipt or job before considering another write. Artifacts cannot restore text already dropped by a tool's own transcript limit.

## Runtime Limits

Tool arguments named `timeout_ms` take milliseconds. The table shows durations in human-readable units. The Relay's wait budget and the Engine's execution deadline are independent.

| Scope | Default and limit |
|---|---|
| [Relay](../crates/mcptun-relay/src/state/registry/queue.rs) | 64 pending requests per Agent connection, including calls waiting to send: 8 control, 8 query, 48 ordinary (including probes). Long waits also have a limit of 4 per mount and 8 per device. At capacity, tool calls return `Busy` and admin probes return HTTP 503 immediately. Deadlines include queue time and are 75 s for calls and 5 s for probes. |
| [Agent](../crates/mcptun-agent/src/session.rs) and [wire protocol](../crates/mcptun-protocol/src/wire.rs) | Local classified quotas per device: 8 `Control`, 8 `Query`, 8 `Wait` (4 per mount), 16 `Execute`, plus 2 independent probes per connection. Excess calls return `Busy` immediately. Each encoded message is limited to 1 MiB including JSON escaping. |
| [Internal Git operations](../crates/mcptun-engine/src/workspace/repository.rs) | 30 s per subprocess. Record queries reject output above 256 KiB before parsing. The shared-workspace preflight counts up to 500 paths within 500 ms. |
| [Managed checkouts](../crates/mcptun-engine/src/tools/worktrees/managed.rs) | 16 retained copies per owner, 16,384 files, 4 MiB per file and 64 MiB per snapshot. Up to 256 selected untracked paths. Reviews last up to 1 h, latest 16 per mount. Previews share 32 KiB, up to 8 KiB per file. Complete diff up to 64 MiB. Select 1 to 50 paths per apply. |
| [Upstream MCP](../crates/mcptun-engine/src/upstream.rs) | One shared instance per mount and service, eligible for cleanup after 5 min idle. Up to 8 independent sessions per mount and 32 total instances per device. Discovery timeout 15 s, catalog 64 pages or 4 MiB, response 32 MiB. Call deadline 10 min (100 ms to 6 h). Foreground wait 30 s (0 to 300 s). |
| [Directory browsing](../crates/mcptun-engine/src/tools/list_dirs.rs) | 1 to 20 directories. Shared `max_entries` defaults to 200, range 1 to 500. Text up to 64 KiB including all directory headers. |
| [File discovery](../crates/mcptun-engine/src/tools/find_files.rs) | Omit `globs` or supply 1 to 32 patterns. `max_depth` is unlimited when omitted, otherwise 1 to 20. Shared `max_results` defaults to 200, range 1 to 1,000. Text up to 64 KiB including indices and summaries. |
| [Workspace search](../crates/mcptun-engine/src/tools/search.rs) | 1 to 32 nonempty patterns. 50 results by default, up to 200. Up to 10 context lines on each side in `text`. Files over 4 MiB are skipped. Lines preview up to 400 characters. The 64 KiB text budget includes indices and the summary. |
| [File reads](../crates/mcptun-engine/src/tools/read_files.rs) | 1 to 20 files, up to 10 MiB each. Omit `ranges` or send 1 to 32 pairs per file. Shared read budget 64 KiB by default, up to 200 KiB. |
| [File changes](../crates/mcptun-engine/src/tools/change_files/) | 50 operations per batch. Up to 50 replacements and 65,536 matching spans per edited file. `writes` content up to 400 KiB per entry. File snapshots up to 4 MiB each, 64 MiB total before and after. Preflight shows up to 32 diagnostics within 8 KiB. Inline diff up to 32 KiB per batch, full diff up to 64 MiB. |
| [One-shot commands](../crates/mcptun-engine/src/sandbox/exec.rs) | `run_command.run` and native `exec` steps default to 5 min (100 ms to 10 min), bounded by the parent job deadline. `run_command.run` retains 48 KiB each for stdout and stderr. |
| [Persistent sessions](../crates/mcptun-engine/src/runtime/session.rs) | 8 per workspace, eligible for cleanup after 5 min idle; one active job per session (`close_session` and concurrent commands return `Busy` immediately); 60 s per command (100 ms to 300 s), 64 KiB of output. |
| [Local subagents](../crates/mcptun-engine/src/tools/subagent.rs) | 2 sessions per mount, 4 per device, one active turn per session. Deadline 10 min (100 ms to 6 h) including queue time. Foreground wait 30 s (0 to 300 s). Git preflight up to 500 ms. ACP initialization up to 15 s, cancellation confirmation up to 2 s. Text input up to 128 KiB, ACP lines up to 1 MiB, reply head and tail up to 60 KiB. |
| [Jobs](../crates/mcptun-engine/src/runtime/jobs.rs) | Each mount allows 8 running, 40 total active or queued, 200 finished and 4 shared sandbox execution slots (`exec`, `run_command`). Each job has a 64 KiB transcript budget and a bounded [event ring](../crates/mcptun-runtime/src/events.rs) (64 KiB, 1,024 entries, max 2 KiB per event). |
| `jobs start` | Up to 32 serial steps. Job deadline: 10 min by default (1 s to 6 h), including queue time. |
| `jobs parallel`, `jobs wait`, and `jobs get` | Foreground wait defaults to 30 s (100 ms to 300 s). `run_command` also accepts `wait_ms=0` to return `job_id` immediately. `parallel` accepts up to 64 calls and has a separate 10 min job deadline. Multi-job `wait` watches 1 to 32 jobs with a shared `max_bytes` budget (16 KiB default, up to 64 KiB). |
| [Idempotency receipts](../crates/mcptun-runtime/src/receipts.rs) | In memory per registration (`scope_id`, `request_key` of 1..=128 ASCII graphic characters). Active entries stay pinned. Up to 512 terminal entries are retained for 1 h. Summary and error text share 8 KiB including truncation markers. Direct writes retain up to 64 KiB of structured facts separately (`details_truncated` if unavailable). IDs, status and error codes are retained separately. Restart clears receipts. |
| [Artifacts](../crates/mcptun-runtime/src/artifact.rs) | Each mount retains up to 128 anonymous files totaling 256 MiB for 1 h. Each object is limited to 64 MiB. Each read returns up to 512 KiB of original bytes. Restart clears all artifacts. |
| [Execution scan](../crates/mcptun-engine/src/sandbox/scan.rs) | 50,000 directories, 250,000 entries, depth 128, 1,024 masked files, 5 s per scan. |

For long operations, use `jobs start` or pass `wait_ms` on top-level `run_command`, then query the job ID with `get` or `wait`. Top-level executions include `job=<id>` in their completion header, append `[job=<id>]` while preserving the original error code when an accepted execution fails, or return `# job <id> (<status>)` immediately if the foreground wait budget expires or wait capacity is saturated. Single-target `parallel`, `get`, and `wait` without cursors return the compact `# job <id> (<status>)` snapshot format. Pass `job_ids` or per-target `targets` (with `cursor`, `mode: any|all`, `wake_on: done|change|output`, and shared `max_bytes`), or pass `cursor`/`max_bytes` on `get`/`wait`, for incremental streaming observations (`next_cursor` advances only on delivered events, empty writes are ignored, and ring evictions report `gap`). Queued or running jobs continue in the background when the foreground wait expires. Process groups for managed commands are cleaned up on normal exit as well as on timeout or cancellation. Use `cancel` to request cancellation. A Relay timeout does **not** confirm that work stopped. Already-running synchronous steps and Git worktree operations finish before releasing their job slot.

`max_bytes` covers event payloads across all targets in request order. If a target's first unread event cannot fit, its `next_cursor` stays unchanged and `required_bytes` gives the size of that event. Retry that target with at least that many bytes. `jobs recover` returns `latest_cursor` when the log is available. This is the newest recorded sequence. Resume from your last delivered `next_cursor`, or use 0 on the first read.

Persistent sessions merge command stdout and stderr. A timeout or explicit `jobs cancel` after a command has been sent to the shell kills the session process group and permanently invalidates the `session_id`; an abort or timeout before writing preserves the idle session. Repeated `close_session` calls succeed once idle, or return `Busy` while an active job owns the session. The Agent resets its reconnect delay after 30 seconds of stable service.

Top-level `jobs start`/`parallel`, `mcp call`, `subagent start`/`message`, `run_command` (`run`/`start_session`/`session_command`), `change_files`, and `worktrees` (`create`/`apply`/`remove`) accept an optional `request_key` (rejected inside job steps). Retrying with the same `(scope_id, request_key)` and identical canonical parameters deduplicates concurrent or completed calls and returns the existing job or bounded receipt. Reusing a key with different parameters returns `Conflict`. `jobs recover(request_key)` queries receipt state without creating an execution, reports `history=expired` when job history was evicted before the receipt expired, and returns `unknown` after receipt eviction, TTL expiry, or process restart.

An accepted edit or worktree creation keeps its admission slot and receipt through completion even if the caller disconnects. Retries are matched after workspace identity and permission checks, before resolving the current working directory or executable. Foreground waits, including `wait_ms` on nested command steps, do not affect identity. A retry after queued cancellation or timeout returns the job ID, terminal status and reason even when the transcript is empty.

End the HTTP request to stop observing. The Relay drops unsent requests and sends an internal `Detach` for calls already dispatched. If the notification is lost, the remaining transport budget limits the Agent's observation. Neither this budget nor a disconnected socket cancels accepted work. Use `jobs cancel` to request a stop. Keep `request_key` unique across clients sharing a mount, for example `client-name:<UUID>`.

Ordinary reconnects reuse the same Engine, scope, jobs and receipts. A replacement connection retires the previous connection without a reconnect loop and stops jobs in removed or changed scopes. Authentication rejection stops retries and lets accepted jobs finish. Device revocation stops admission and cancels jobs on receipt, including on reconnect with a revoked credential. Local SIGINT/SIGTERM also requests shutdown. Already accepted writes drain before shutdown or root archival.

`join` writes [job snapshots](../crates/mcptun-engine/src/runtime/jobs/persistence.rs) on admission and completion under `agents/<relay-hash>/scopes/<scope_id>/jobs/<sanitized_workspace_id>-<canonical_path_hash>/` in the state directory. Each snapshot omits the execution plan and retains up to 8 KiB of transcript tail within a 128 KiB file limit. Output and errors may contain sensitive data. History eviction removes the corresponding snapshot after the last writer finishes. Reopening the same history clears abandoned temporary writes, skips incompatible files and marks unfinished jobs `unknown` without replaying them.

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

The admin API requires `Authorization: Bearer <ADMIN_TOKEN>`. The Dashboard asks for the admin token on each page load and keeps it in memory. Unless explicitly configured, this separate admin token changes on each Relay launch. For the default listener, the Relay writes it atomically with mode `0600` to `relay-admin.token` in the state directory. A write failure stops startup. Keep terminal logs private.

The Relay requires per-workspace Bearer authentication by default, including on loopback. `--no-mcp-auth` explicitly grants anonymous access to the published workspace tools. MCP and admin requests with an `Origin` must match the corresponding service origin. Native clients can omit this header.

On same-device registration, increasing a capability, adding an extension, widening a tool list or workspace mode set, changing a keyed extension identity, or replacing the root rotates the affected static token and removes that mount from existing grants. Shrinking permissions preserves credentials and retires the old runtime scope. A changed authorization snapshot requires fresh consent on a pending approval page. See the [authorization lifecycle](DECISIONS.md#d04-挂载连接与授权生命周期).

The built-in OAuth server publishes metadata at `/.well-known/oauth-protected-resource/d/{mount_id}/mcp` and `/.well-known/oauth-authorization-server`. It supports PKCE S256, client metadata documents, dynamic registration (`/oauth/register`), Dashboard registration, refresh token rotation, and workspace-scoped grants.

The only supported scope is `mcp:tools`, also used when omitted. Up to 256 approvals may wait for consent for five minutes each. Metadata requests use HTTPS with a public DNS hostname, pin the checked addresses for the connection, and disable redirects and proxies. Each request has a five-second deadline and a 32 KiB body limit.

### Linux Execution Boundary

File tools require Linux `openat2`. They open files relative to the workspace directory handle and reject traversal, external symlinks, direct `.git` writes, and non-regular file reads. Publishing new files requires `renameat2` with `RENAME_NOREPLACE` support. An unsupported filesystem fails the operation. A batch checks preconditions before committing and attempts rollback on failure. Concurrent writers do not get transaction isolation.

Git subprocesses start from the opened repository directory. Git and ignore-file traversal still resolve paths themselves. Keep repository metadata and concurrent local writers trusted. **Execution masking is not a general file-read policy.** Only mount directories whose contents you intend to share with authorized clients.

- **Bubblewrap** is preferred. It protects `.git`, masks sensitive files with empty files, and isolates TCP and UDP by default.
- **Landlock** requires ABI 3 or later, read-only workspace access, explicitly authorized networking, and a complete scan with no sensitive files. It permits workspace executables and uses a private `0700` scratch directory. The ruleset grants no general read access to `/proc`. Commands share the host network and PID namespace. Signal and abstract Unix socket scoping applies only on ABI 6 or later. Use Bubblewrap for process and network isolation.

If startup isolation is insufficient, `exec` and `net` stay off for this registration. Other granted capabilities remain available.

The execution scan covers `.env`, `.envrc`, and `.env.*`, except `.env.example`, `.env.sample`, `.env.template`, and `.env.dist`. It includes `.git`, `target`, and `node_modules`. Read errors, unmaskable entries, or exhausted scan budgets block execution. Each job step checks once, before dispatch for ordinary tools, during sandbox preparation for new processes, or under the session lock for persistent commands. A persistent Bubblewrap session is terminated before the next command if its masks no longer cover new or replaced sensitive files.

## Nix Development Environment

Run these commands from the repository root. See the [contributor guide](../CONTRIBUTING.md) for the disk guard, focused tests, and dual-backend verification.

```bash
nix develop
./scripts/check.sh
cargo run --locked -p mcptun -- doctor --dir .
cargo build --release --locked -p mcptun
./scripts/trim-target.sh --dry-run  # Preview cleanup; override the default 1024 MiB with MAX_TARGET_MB.
```
