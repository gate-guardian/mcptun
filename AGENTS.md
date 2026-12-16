# AGENTS.md — mcptun

Remote MCP development gateway: a public Relay hosts MCP-over-HTTP endpoints; Agents on dev
machines dial out over WSS and execute workspace-bounded tools inside a sandbox.

## Layout

- `crates/mcptun-protocol` — `Capabilities`, wire v2 protocol types, `ToolDefinition`, `ToolOutcome`,
  `ToolErrorCode`, `ProbeResult`, bounded `encode_frame` (no internal workspace dependencies)
- `crates/mcptun-engine` — `WorkspaceEngine`, explicit `ToolRegistry`, `error::ToolError`, all 11
  typed tools under `tools/` (with `Args`, `Output`, `execute`, `render`), `sandbox/{mod.rs,scan.rs,linux/{mod.rs,bwrap.rs,landlock.rs}}`,
  `exec`, `doctor`, `session`, `jobs`, `identity`, `capbuf`/`cancel`/`boundary` runtime
- `crates/mcptun-mcp` — MCP version negotiation, JSON-RPC surface
- `crates/mcptun-agent` — outbound WS client, dispatch loop, `with_state_dir`/`$MCPTUN_HOME`
- `crates/mcptun-relay` — public server + admin dashboard; `tests/e2e.rs` is the
  full relay+agent integration suite
- `crates/mcptun` — `mcptun` binary (`join`/`up`/`relay`/`doctor`/`pair`/`status`/`revoke`) + `local.rs`

## Commands

```bash
cargo build --workspace          # build
cargo test --workspace           # all tests (relay e2e spawns real relay+agent)
./scripts/check.sh               # fmt + check-deps + clippy + test — run before committing
```

The dev shell (`nix develop` / direnv) provides rustc, cargo, **rustfmt, clippy**, bubblewrap.
Outside the shell there is no fmt/clippy on PATH.

## Conventions

- **Tools are engine capability-gated**: `CapabilityResolution` converges `requested` ->
  `effective` (`read`/`edit`/`delete`/`exec`/`net`, `effective ⊆ requested`,
  `effective.net => effective.exec`). `Mutate` is a registry gate (`edit || delete`), not a wire
  capability. `effective` stays immutable for the registration lifecycle;
  runtime re-verification runs before every one-shot command, queued job step, and
  `session_command` (without auto-restoring startup-disabled `exec`).
- **Errors self-heal**: messages name the exact fix (next_allowed/budget/missing caps/
  how to set `expected_sha256`/re-start stale session). Per-item failures in batch tools carry
  `status` strings; single-item calls escalate to tool-level errors.
- **Boundaries & Linux exec isolation**: `..`, absolute paths, external symlinks, `.git` writes and
  non-regular files rejected at `boundary.rs`. Streaming sensitive-file scanner (`sandbox/scan.rs`)
  walks all readable directories (never skipping `.git`, `target`, or `node_modules`) and fails
  closed on budget exhaustion, read errors, or unmaskable `.env*` entries (`.env.{example,sample,template,dist}`
  exempt). Bubblewrap (Tier 1) enforces `--unshare-net` (TCP+UDP), `.git` ro-lock, and 0-byte empty-file
  masking; Landlock (Tier 2) strictly requires `ABI >= 3`, read-only mode, `--allow-net`, and
  zero sensitive files (otherwise disabling `exec`). Never weaken `.env*` masking, `.git` ro-lock,
  or the no-network default.
- **Async split**: sync tools register via `ToolRegistry::register_sync` (`spawn_blocking`); async
  tools (`run_command`/`jobs`/`checks`) register via `ToolRegistry::register_async`. Job tool-steps
  dispatch through `invoke_tool_step`, sharing the same type-erased `ToolRegistry` (`allow_in_job`).
- **Output budget**: commands and jobs use bounded head+tail buffers. `read_files` returns whole
  numbered lines, with `next_start_line` for continuation or a required byte budget on an oversized line.

## Hygiene

- `cargo fmt` is enforced (`rustfmt.toml`, edition 2024, max_width 100)
- `cargo clippy --all-targets` must be warning-free (workspace lints: `clippy::all`+`perf`)
- CI (`.github/workflows/ci.yml`) = fmt + check-deps + clippy `-D warnings` + test
- License: Apache-2.0 — keep `license` in new crates' `[package]` as `workspace = true`
