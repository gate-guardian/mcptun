use clap::Args;
use mcptun_agent::LocalWorkspaceSpec;
use mcptun_protocol::Capabilities;
use std::path::PathBuf;

#[derive(Debug, Args)]
pub(super) struct DirectMount {
    pub dir: Option<PathBuf>,
    /// sandbox (default) or full-access (unrestricted Agent account files and network).
    #[arg(long, conflicts_with = "config")]
    pub mode: Option<mcptun_engine::ExecutionMode>,
    /// Require approval for a HOME subtree, e.g. '~/Documents/Private'. Repeatable.
    #[arg(long)]
    pub review_dir: Vec<String>,
    /// Share only locally approved first-level projects.
    #[arg(long, conflicts_with = "config")]
    pub collection: bool,
    #[arg(long)]
    pub allow_edit: bool,
    #[arg(long)]
    pub allow_delete: bool,
    /// Run sandbox commands and project hooks with ordinary HOME access.
    /// A configured MCPTUN_NIX_SOCKET allows daemon builds and downloads even without --allow-net.
    #[arg(long)]
    pub allow_exec: bool,
    /// Allow HTTPS to supported package registries through an isolated proxy (requires exec)
    #[arg(long)]
    pub allow_net: bool,
    /// Replace the default registry list with exact HTTPS hosts. Repeat for each host.
    #[arg(long,requires_all=["allow_net","allow_exec"],conflicts_with="config")]
    pub registry_host: Vec<String>,
}

impl DirectMount {
    pub(super) fn build(
        self,
        id: String,
        name: String,
        root: PathBuf,
    ) -> anyhow::Result<LocalWorkspaceSpec> {
        let Self {
            allow_edit,
            allow_delete,
            allow_exec,
            allow_net,
            registry_host,
            collection,
            ..
        } = self;
        if allow_net && !allow_exec {
            eprintln!(
                "\x1b[1;33mwarning:\x1b[0m --allow-net has no effect without --allow-exec; ignoring"
            );
        }
        let mode = self.mode.unwrap_or_default();
        let caps = if mode == mcptun_engine::ExecutionMode::FullAccess {
            anyhow::ensure!(
                !allow_edit
                    && !allow_delete
                    && !allow_exec
                    && !allow_net
                    && registry_host.is_empty(),
                "--mode full-access grants all capabilities; remove --allow-* and --registry-host"
            );
            Capabilities::full_access()
        } else {
            Capabilities {
                mode,
                read: true,
                edit: allow_edit,
                delete: allow_delete,
                exec: allow_exec,
                net: allow_exec && allow_net,
            }
        };
        let mut spec = LocalWorkspaceSpec::new(id, name, root, caps);
        if !registry_host.is_empty() {
            spec.registry_hosts = Some(registry_host);
        }
        if collection {
            super::collection::load(&mut spec)?;
        }
        Ok(spec)
    }
}
