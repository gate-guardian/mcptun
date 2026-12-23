# AGENTS.md — mcptun

Remote MCP development gateway: a public Relay hosts MCP-over-HTTP endpoints; Agents on dev
machines dial out over WSS and run tools under a host-selected execution mode.

Use [architecture decisions](docs/DECISIONS.md) for current design and trade-offs, and
[CONTRIBUTING.md](CONTRIBUTING.md) for development, review and acceptance criteria.
Keep the [quick start](README.md) concise and put operational details in the
[technical reference](docs/REFERENCE.md). See the [archive](docs/archive/README.md) for historical designs.

## Compatibility before the first stable release

Prioritize simplicity, maintainability and efficient tool use. Make breaking changes directly
and update callers, tests and documentation in the same change.

- **Internal protocol**: Support one wire version. Bump `PROTOCOL_VERSION` for breaking wire
  changes and reject mismatches with instructions to upgrade Relay and Agent together.
- **Tool interfaces**: When redesigning a tool, remove obsolete parameters, aliases and
  redundant implementations.
- **Configuration**: Keep one canonical format. Replace superseded keys and parsers and
  document how to update existing configurations.
- **External MCP**: Follow the MCP specification and negotiate supported client protocol
  versions independently of the internal wire version.
- **Persistent data**: Provide an explicit migration path for changes affecting stored
  authorizations or user work. Preserve revocations and undelivered changes.

## Tool design

- Keep each tool focused and predictable. Improve defaults, diagnostics and internal
  behavior before adding options. Require recurring real-world use cases for API growth.
- Compose existing tools for uncommon workflows and mechanical transformations.
- Preserve deterministic edits, version checks and atomic publication. Minimize repeated
  input, redundant output and unnecessary round trips.
- Use native project environments. Package managers and build tools own their caches
  and artifacts. Remove superseded code and configuration when simplifying a feature.

## Layout

- `crates/mcptun-protocol` — `Capabilities`, wire v10 protocol types, `ToolDefinition`, `ToolOutcome`,
  `ExtensionGrants`, `ToolErrorCode`, `ProbeResult`, bounded `encode_frame` (no internal workspace dependencies)
- `crates/mcptun-runtime` owns classified quotas, execution contexts, cancellation, session leases,
  managed processes, bounded output, reports, receipts and temporary outputs. Its `jobs/` and
  `jobs.rs` own admission, state transitions, observation, pagination and snapshot recovery.
  Its only internal dependency is protocol.
- `crates/mcptun-workspace` owns project discovery, routing, root identity, path policy, reads,
  search, change preflight, transaction publication, Git and managed checkout delivery.
- `crates/mcptun-sandbox` owns Bubblewrap, HOME directory bindings, Git protection and
  registry proxy enforcement. Workspace and Sandbox each have zero internal dependencies,
  including in tests.
- `crates/mcptun-engine` owns mount authorization and lifetime, resource leases and adapter wiring.
  `execution/` binds workspaces, native project environments, HOME, commands and persistent shells.
  `jobs/` binds history scopes. `registry.rs` dispatches nine built-ins and optional `mcp` and
  `subagent` adapters under `tools/`. `upstream.rs` manages MCP instances and `harness.rs`
  manages conversations. `isolation.rs` maps grants to policy. `doctor.rs` assembles diagnostics.
- `crates/mcptun-mcp` — MCP version negotiation, JSON-RPC surface
- `crates/mcptun-agent` assembles local profiles for `join` and `up`, signs extension identities, runs ACP in `harness/` and upstream MCP in `mcp.rs` and `mcp/`,
  and owns outbound WS connections, dispatch and per-Relay identity and scope selection in `device.rs`.
- `crates/mcptun-relay` — public server + admin dashboard, SQLite authorization storage in
  `state/store.rs`, with Relay and Agent scenarios in `tests/e2e/`
- `crates/mcptun` — `mcptun` binary (`join`/`up`/`relay`/`doctor`/`pair`/`status`/`revoke`) + `local.rs`

## Commands

```bash
cargo build --workspace --locked # build
cargo test --workspace --locked  # all tests (relay e2e spawns real relay+agent)
./scripts/check.sh               # fmt + check-deps + clippy + test — run before committing
```

The dev shell (`nix develop` / direnv) provides rustc, cargo, rustfmt, clippy, jq, direnv and Bubblewrap.

## Tests

- Keep private invariants, typed outputs and rendering checks beside their implementation in
  `#[cfg(test)] mod tests`. Move large suites into `<module>/tests.rs` and group by behavior.
- Test registry policy and TLS handshake matching in the sandbox crate. Verify the CLI helper
  with a real isolated command and a persistent shell when changing network setup.
- `crates/mcptun-engine/tests/engine/main.rs` exercises public API contracts, including the
  text and errors returned by `Mount::call()`.
- `crates/mcptun-relay/tests/e2e/main.rs` exercises HTTP and WebSocket workflows. Use the
  real Agent for normal workflows and `support::agent::MockAgent` for controlled wire replies
  or reconnects. Keep setup local to the scenario or in the suite's `support` module.
- Add scenarios to the existing test binaries. Each test owns its workspace and listeners.
  Keep steps together when a later assertion depends on an earlier state change.
- For [focused tests](CONTRIBUTING.md#4-测试放置与运行) and [sandbox acceptance](CONTRIBUTING.md#5-提交与验收),
  follow the contributor guide. In sandbox mode verify that a failed Bubblewrap probe disables both `exec` and `net`.

## Test design

- Test behavior and invariants at the lowest practical layer.
- Keep real process, filesystem and transport tests for integration boundaries that require them.
- Prefer deterministic synchronization over fixed sleeps.
- Test time-based policies with explicit time inputs where possible.
- Assert typed results for domain behavior and reserve exact text comparisons for rendering and public output contracts.
- Keep dependent state transitions together. Split independent invariants into focused tests.
- Verify the intended failure reason when multiple failures share the same error code.
- Reuse existing fixtures and remove redundant coverage.
- Require measurable coverage benefits before adding test dependencies.

## Architecture boundaries

- Keep MCP action dispatch, authorization and result rendering in Engine. Pass domain requests
  into Workspace and Runtime. Neither may depend on Mount, a tool handler or the other crate.
- Each resource has one owner for admission, invalidation and release. Job runners must release
  their guard before waiting for invalidation teardown. Bind command and shell launches through
  `ExecutionBinding` and consume a fresh verified workspace in each `SandboxPlan`.
- Keep registry destinations host-only. Apply the exact allowlist on every HTTPS CONNECT,
  including redirects. Validate changes against `scripts/check-deps.sh` and its regression suite.

## Project boundaries

- Route every built-in filesystem operation through the selected workspace. In a collection,
  the parent serves only as a virtual directory. Never use it as a command or Git fallback.
  Use `.worktrees/<id>` for managed checkouts. Keep project selection request-local.
- Require zero mcptun-specific project files. Store membership outside the mount.
  Host execution permission trusts the selected checkout's environment, including later edits.
  Discover metadata only. At launch run root .envrc through direnv, otherwise flake.nix through
  nix develop, inside the chosen execution mode. Keep direnv trust local to that launch.
  Use the checkout's own files. Existing shells retain their environment until restarted.
  Bind only the host-selected untrusted Nix socket. Keep the Store read-only and the database private.
  Host Nix builds and downloads follow daemon policy independently of `net`. Sibling dependency mounts are deferred.

## Conventions

- **Tools are engine capability-gated**: `CapabilityResolution` converges `requested` ->
  `effective` (`read`/`edit`/`delete`/`exec`/`net`, `effective ⊆ requested`,
  `effective.net => effective.exec`). `Mutate` is a registry gate (`edit || delete`), not a wire
  capability. `effective` stays immutable for the registration lifecycle;
  runtime re-verification runs after admission for each one-shot command and under the
  session lock for each `shell exec` (without auto-restoring startup-disabled `exec`).
- **Extension grants** are separate from built-in capabilities. Only allowlists, modes and
  keyed fingerprints cross the wire. `read_files` and `search` can access explicit
  `mcptun://output/` URIs on the current mount. Require `read` for every workspace source.
  Commands, MCP calls and subagent turns create independent jobs. Clients coordinate
  dependencies and parallel calls. Local extensions run outside the built-in sandbox. A worktree separates file changes
  for review. It shares Git metadata and does not isolate processes. Never stage the parent
  index or discard undelivered changes without explicit consent.
- **Errors self-heal**: messages name the exact fix (next_allowed/budget/missing caps/
  how to set `version`/re-start stale session). `change_files` preflights the whole batch
  before publishing. Preserve the original group and index, rollback status and full snapshot
  verification in the [shared publisher](crates/mcptun-workspace/src/publication.rs).
  Batch reads keep per-item failures. Single-item read failures escalate to tool errors.
- **Boundaries & Linux exec isolation**: `..`, absolute paths, external symlinks, `.git` writes and
  non-regular file reads rejected at `crates/mcptun-workspace/src/boundary.rs`. Use the
  [execution policy](docs/REFERENCE.md#linux-execution-boundary). Execution trusts the
  entire selected checkout including environment files. Keep checks bounded to declared
  paths. In sandbox mode require Bubblewrap, protect existing root `.git` and isolate TCP and UDP.
  If the probe fails, preserve file grants and disable execution and networking.
  `net` grants registry HTTPS via the per-process proxy. With default
  registries the host can explicitly delegate additional HTTPS destination
  review to the Relay admin via `join --review-access`. Explicit host lists are strict.
- **Async split**: sync tools register via `ToolRegistry::register_sync` (`spawn_blocking`); async
  tools use `register_async` or `register_async_ctx` for execution-aware handlers.
  Jobs manage one execution each. Use targets on `jobs.observe` to observe several.
- **Output budget**: commands and jobs use bounded head+tail buffers. `read_files` groups inclusive
  `ranges` per file, shares bytes fairly across files and redistributes unused space. Deliver whole
  numbered lines. Partial and skipped reads return a reusable `next` file entry with the original
  path, remaining ranges and the same 16-hex `version` used by `change_files`. Check `version`
  before `known_version`. Report the required budget on an oversized line.

- **Execution state**: Select `sandbox` (default) or `full-access` only on the host.
  Sandbox projects ordinary HOME directories under a read-only root. Respect edit,
  exclusions and reviewed directory grants. Split mixed roots so credentials stay hidden
  even after host replacement. Full access explicitly runs commands as the Agent user
  with host files and network. Bind mode and rules to authorization and job identity.
  Never fall back from sandbox to full access. Package managers
  own dependency storage. Keep tunnel credentials and lifecycle in the systemd connector unit.
  Relay serves HTTP and advertises its configured public URL. Require workspace authentication
  on every MCP method and bind the admin listener only to loopback.

## Hygiene

- `cargo fmt` is enforced (`rustfmt.toml`, edition 2024, max_width 100)
- `cargo clippy --all-targets` must be warning-free (workspace lints: `clippy::all`+`perf`)
- CI (`.github/workflows/ci.yml`) = fmt + check-deps + clippy `-D warnings` + test
- License: Apache-2.0 — keep `license` in new crates' `[package]` as `workspace = true`
