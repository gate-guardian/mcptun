//! Discovery is metadata-only. Project code runs in the admitted child.
use crate::ToolError;
use mcptun_workspace::{WorkspaceError, WorkspaceHandle};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub(crate) enum Environment {
    System,
    Direnv,
    Nix,
}

impl Environment {
    pub fn resolve(workspace: &WorkspaceHandle) -> Result<Self, ToolError> {
        let root = &workspace.root;
        for (file, kind) in [(".envrc", Self::Direnv), ("flake.nix", Self::Nix)] {
            match root.metadata(&root.root().join(file)) {
                Ok(meta) if meta.is_file() => return Ok(kind),
                Ok(_) => {
                    return Err(ToolError::InvalidInput(format!(
                        "{file} must be a regular file"
                    )));
                }
                Err(WorkspaceError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(crate::workspace::tool_error(e)),
            }
        }
        Ok(Self::System)
    }

    pub fn wrap(
        self,
        root: &Path,
        program: &str,
        argv: &[String],
        session: bool,
    ) -> Result<Vec<String>, ToolError> {
        let root = root
            .to_str()
            .ok_or_else(|| ToolError::InvalidInput("project path must be UTF-8".into()))?;
        let mut args = vec![
            "-ec".into(),
            include_str!("environment.sh").into(),
            "mcptun".into(),
            root.into(),
            if self == Self::Direnv {
                "direnv"
            } else {
                "nix"
            }
            .into(),
            if session { "session" } else { "command" }.into(),
            program.into(),
        ];
        args.extend_from_slice(argv);
        Ok(args)
    }

    pub fn launch_environment(
        self,
        home: mcptun_sandbox::HomeView,
        nix_socket: Option<PathBuf>,
    ) -> mcptun_sandbox::LaunchEnvironment {
        let mut env = mcptun_sandbox::LaunchEnvironment {
            home,
            nix_socket,
            variables: vec![
                ("PATH", mcptun_runtime::process::build_sanitized_path()),
                ("GIT_OPTIONAL_LOCKS", "0".into()),
                ("GIT_CONFIG_GLOBAL", "/dev/null".into()),
                ("GIT_CONFIG_NOSYSTEM", "1".into()),
            ],
        };
        if self == Self::Direnv {
            env.variables
                .push(("direnv_layout_dir", "/tmp/direnv-layout".into()));
        }
        if let Some(path) = build_sanitized_pkg_config_path() {
            env.variables.push(("PKG_CONFIG_PATH", path));
        }
        env
    }
}

pub async fn invalidated(workspace: &WorkspaceHandle) -> ToolError {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        if let Err(error) = workspace.verify() {
            return crate::workspace::tool_error(error);
        }
    }
}

fn build_sanitized_pkg_config_path() -> Option<OsString> {
    let host = std::env::var_os("PKG_CONFIG_PATH")?;
    let dirs: Vec<PathBuf> = std::env::split_paths(&host)
        .filter(|entry| {
            let s = entry.to_string_lossy();
            (s.starts_with("/nix/store/") || s.starts_with("/usr/") || s.starts_with("/lib/"))
                && entry.exists()
        })
        .collect();
    if dirs.is_empty() {
        None
    } else {
        std::env::join_paths(dirs).ok()
    }
}
