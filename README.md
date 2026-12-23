# mcptun

mcptun is a self-hosted MCP gateway for Linux. One Rust binary lets an MCP client work with a local directory or reach a remote workspace through an outbound Agent connection.

Workspaces start read-only. Enabling execution trusts the selected checkout’s [project environment](docs/REFERENCE.md#project-environments), including future edits to its .envrc and Nix hooks. In the default `sandbox` mode, `--allow-exec` runs commands through Bubblewrap with access to the checkout and ordinary HOME directories. Adding `--allow-edit` makes those directories writable, including personal documents. The HOME root stays read-only. A configured [Nix daemon](docs/REFERENCE.md#host-nix-daemon) can build and download dependencies even without `--allow-net`.

Use `--mode full-access` only for clients trusted with the entire Agent account. It grants all built-in capabilities, host filesystem access and unrestricted networking. See [execution modes and directory approvals](docs/REFERENCE.md#linux-execution-boundary).

[Local profiles](docs/REFERENCE.md#local-profiles) let `up` and `join` publish the same directory with separate permissions and job histories. Authorize selected [local MCP tools](docs/REFERENCE.md#local-mcp-servers) or delegate to a [local ACP agent](docs/REFERENCE.md#local-subagents) in the shared directory or a [reviewable Git worktree](docs/REFERENCE.md#worktree-delivery). External programs run outside the built-in sandbox.

## Quick Start

mcptun requires Linux. Sandboxed execution needs Bubblewrap (`bwrap`); without it file tools still work but commands and networking stay disabled. Build from the repository root with a Rust toolchain, or enter `nix develop` first (the dev shell provides both):

```bash
cargo build --release --locked -p mcptun
export PATH="$PWD/target/release:$PATH"
```

### Local Workspace

From the directory you want to share, run:

```bash
mcptun up .
```

Connect your MCP client to `http://127.0.0.1:8789/mcp` with the Bearer token printed by `up`. Each launch generates a new token. No Relay or pairing is needed.

### Relay and Agent

To try both roles on one machine, start the Relay in one terminal:

```bash
mcptun relay
```

In a second terminal with `mcptun` on your `PATH`, run this from the workspace. On first use, enter the pairing token printed by the Relay.

```bash
mcptun join http://127.0.0.1:8787 .
```

Every Relay MCP request requires authentication. Use the MCP URL and workspace Bearer token printed by the Agent. The token is shown once. Run the same `join` command after a restart to reuse the [saved device identity](docs/REFERENCE.md#restart-and-recovery).

Sign in to the [local dashboard](http://127.0.0.1:8788/) with the separate admin token from the file reported by the Relay. For separate machines, follow the [HTTPS tunnel setup](docs/REFERENCE.md#external-https).

## Documentation

- [Technical reference](docs/REFERENCE.md): deployment, MCP requests, [permissions](docs/REFERENCE.md#workspace-permissions), [runtime limits](docs/REFERENCE.md#runtime-limits), and [troubleshooting](docs/REFERENCE.md#troubleshooting).
- [Architecture decisions](docs/DECISIONS.md): current design choices and their rationale.
- [Contributing](CONTRIBUTING.md): development, testing, and review standards.
- [Design archive](docs/archive/README.md) for earlier proposals and migration records.

## License

Apache-2.0. See [LICENSE](LICENSE).
