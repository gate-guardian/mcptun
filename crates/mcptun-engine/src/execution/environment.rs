//! Only the local CLI evaluates immutable, explicitly approved inputs. Remote calls
//! can consume a matching export but have no way to prepare or approve one.
use crate::ToolError;
use mcptun_workspace::{WorkspaceHandle, WorkspaceRoot};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAX_INPUT: u64 = 2 * 1024 * 1024;
fn invalid(reason: &str) -> ToolError {
    ToolError::InvalidInput(format!("devShell: {reason}"))
}
fn system() -> String {
    format!("{}-linux", std::env::consts::ARCH)
}
fn state(root: &WorkspaceRoot) -> Result<PathBuf, ToolError> {
    let home = mcptun_runtime::state_home()?;
    if home.starts_with(root.root()) {
        return Err(invalid("set MCPTUN_HOME outside the project"));
    }
    Ok(home.join("environments").join(root.root_fingerprint()))
}
fn inputs(root: &WorkspaceRoot, extra: &[String]) -> Result<BTreeMap<String, Vec<u8>>, ToolError> {
    let mut files = BTreeMap::new();
    let mut remaining = MAX_INPUT;
    for name in ["flake.nix", "flake.lock"]
        .into_iter()
        .chain(extra.iter().map(String::as_str))
    {
        let relative = mcptun_workspace::validate_relative_components(name)
            .map_err(crate::workspace::tool_error)?;
        if relative != Path::new(name) || !(name == "flake.lock" || name.ends_with(".nix")) {
            return Err(invalid("use relative .nix inputs"));
        }
        let mut bytes = Vec::new();
        root.open_file(&root.root().join(relative))
            .map_err(|_| {
                invalid(&format!(
                    "missing or unreadable {name}; provide a locked flake"
                ))
            })?
            .take(remaining + 1)
            .read_to_end(&mut bytes)?;
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or_else(|| invalid("inputs exceed 2 MiB"))?;
        files.insert(name.into(), bytes);
    }
    Ok(files)
}
fn digest(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut hash = Sha256::new();
    hash.update(format!("devShells.{}.default:store-paths-v1", system()));
    for (name, data) in files {
        hash.update(Sha256::digest(name));
        hash.update(Sha256::digest(data));
    }
    hex::encode(hash.finalize())
}

pub struct DevShellPlan {
    root: WorkspaceRoot,
    extra: Vec<String>,
    files: BTreeMap<String, Vec<u8>>,
}
impl DevShellPlan {
    pub fn preview(path: &Path, extra: &[String]) -> Result<Self, ToolError> {
        let root = WorkspaceRoot::open(path).map_err(crate::workspace::tool_error)?;
        let files = inputs(&root, extra)?;
        let lock: Value = serde_json::from_slice(&files["flake.lock"])
            .map_err(|_| invalid("invalid flake.lock"))?;
        let nodes = lock["nodes"]
            .as_object()
            .ok_or_else(|| invalid("missing locked inputs"))?;
        for (key, node) in nodes {
            if Some(key.as_str()) == lock["root"].as_str() {
                continue;
            }
            let locked = &node["locked"];
            if locked["narHash"].as_str().is_none()
                || locked["type"] == "path"
                || locked["url"]
                    .as_str()
                    .is_some_and(|url| url.starts_with("file:"))
            {
                return Err(invalid("use pinned, non-local inputs"));
            }
        }
        Ok(Self {
            root,
            extra: extra.to_vec(),
            files,
        })
    }
    pub fn fingerprint(&self) -> String {
        format!("{}:{}", self.root.root_fingerprint(), digest(&self.files))
    }
    pub fn batch_id(plans: &[Self]) -> String {
        let mut hash = Sha256::new();
        for plan in plans {
            hash.update(plan.fingerprint())
        }
        hex::encode(hash.finalize())
    }
    pub fn revoke(path: &Path) -> Result<(), ToolError> {
        let dir = state(&WorkspaceRoot::open(path).map_err(crate::workspace::tool_error)?)?;
        if dir.try_exists()? {
            let _lock = lock(&dir)?;
            if dir.join("active").try_exists()? {
                fs::remove_file(dir.join("active"))?;
            }
            collect(&dir, None)?;
        }
        Ok(())
    }
    pub fn prepare(&self) -> Result<bool, ToolError> {
        self.root
            .verify_root()
            .map_err(crate::workspace::tool_error)?;
        let dir = state(&self.root)?;
        fs::create_dir_all(&dir)?;
        let _lock = lock(&dir)?;
        let key = digest(&self.files);
        if let Ok(snapshot) = load_export(&dir)
            && snapshot.key == key
            && snapshot.extra == self.extra
            && self.files == inputs(&self.root, &self.extra)?
        {
            collect(&dir, Some(&snapshot.generation))?;
            return Ok(snapshot.hook);
        }
        let temp = tempfile::tempdir_in(&dir)?;
        for (name, bytes) in &self.files {
            let path = temp.path().join(name);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(path, bytes)?;
        }
        let profile = tempfile::Builder::new()
            .prefix("")
            .rand_bytes(32)
            .tempdir_in(&dir)?;
        let generation = profile
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let result = std::process::Command::new("nix")
            .current_dir(temp.path())
            .args([
                "print-dev-env",
                "--offline",
                "--no-update-lock-file",
                "--no-write-lock-file",
                "--json",
                "--option",
                "accept-flake-config",
                "false",
                "--profile",
            ])
            .arg(profile.path().join("shell"))
            .arg(format!("path:.#devShells.{}.default", system()))
            .output()?;
        if !result.status.success() {
            return Err(invalid(&format!(
                "offline evaluation failed; cache dependencies and include imported .nix files with --input. {}",
                String::from_utf8_lossy(&result.stderr[..result.stderr.len().min(2048)])
            )));
        }
        let data: Value =
            serde_json::from_slice(&result.stdout).map_err(|_| invalid("invalid Nix export"))?;
        let vars = &data["variables"];
        let paths = |name: &str| {
            std::env::split_paths(vars[name]["value"].as_str().unwrap_or_default())
                .filter(|p| store_dir(p))
                .collect::<Vec<_>>()
        };
        let hook = vars["shellHook"]["value"]
            .as_str()
            .is_some_and(|v| !v.trim().is_empty());
        let export = Export {
            key,
            extra: self.extra.clone(),
            generation,
            path: paths("PATH"),
            pkg: paths("PKG_CONFIG_PATH"),
            hook,
        };
        if export.path.is_empty() {
            return Err(invalid("no store directories in PATH"));
        }
        self.root
            .verify_root()
            .map_err(crate::workspace::tool_error)?;
        if self.files != inputs(&self.root, &self.extra)? {
            return Err(invalid("inputs changed; review again"));
        }
        let mut file = tempfile::NamedTempFile::new_in(&dir)?;
        file.write_all(&serde_json::to_vec(&export).map_err(|_| invalid("invalid export"))?)?;
        file.as_file().sync_all()?;
        file.persist(dir.join("active")).map_err(|e| e.error)?;
        let _ = profile.keep();
        collect(&dir, Some(&export.generation))?;
        Ok(hook)
    }
}
fn lock(dir: &Path) -> Result<File, ToolError> {
    let file = File::create(dir.join("lock"))?;
    file.lock()?;
    Ok(file)
}
fn collect(dir: &Path, keep: Option<&str>) -> Result<(), ToolError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && name.len() == 32
            && name.bytes().all(|b| b.is_ascii_alphanumeric())
            && Some(name) != keep
            && entry.file_type()?.is_dir()
        {
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}
fn store_dir(p: &Path) -> bool {
    p.starts_with("/nix/store")
        && p.canonicalize()
            .is_ok_and(|p| p.starts_with("/nix/store") && p.is_dir())
}
#[derive(Serialize, Deserialize)]
struct Export {
    key: String,
    extra: Vec<String>,
    generation: String,
    path: Vec<PathBuf>,
    pkg: Vec<PathBuf>,
    hook: bool,
}
#[derive(Clone, Default)]
pub(crate) struct Environment(Option<std::sync::Arc<(PathBuf, Export)>>);
fn load_export(dir: &Path) -> Result<Export, ToolError> {
    let active = dir.join("active");
    let bytes = fs::read(&active).map_err(|_| {
        ToolError::PermissionDenied(
            "devShell pending approval; run mcptun env <project> on the Agent host".into(),
        )
    })?;
    let export: Export = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("invalid cached export; repeat mcptun env <project>"))?;
    if !dir.join(&export.generation).join("shell").exists()
        || !export.path.iter().chain(&export.pkg).all(|p| store_dir(p))
    {
        return Err(invalid("expired store paths; repeat mcptun env <project>"));
    }
    Ok(export)
}
impl Environment {
    pub fn resolve(workspace: &WorkspaceHandle) -> Result<Environment, ToolError> {
        let root = &workspace.root;
        if !root.root().join("flake.nix").try_exists()? {
            return Ok(Environment::default());
        }
        if !root.root().join("flake.lock").try_exists()? {
            return Err(invalid("missing flake.lock; lock inputs locally"));
        }
        let dir = state(workspace.approval_root())?;
        let active = dir.join("active");
        let export = load_export(&dir)?;
        if export.key != digest(&inputs(root, &export.extra)?) {
            return Err(ToolError::Conflict(
                "devShell inputs changed; review with mcptun env <project>".into(),
            ));
        }
        Ok(Environment(Some(std::sync::Arc::new((active, export)))))
    }
    pub async fn invalidated(&self, workspace: &WorkspaceHandle) -> ToolError {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if let Err(error) = workspace
                .verify()
                .map_err(crate::workspace::tool_error)
                .and_then(|()| self.verify())
            {
                return error;
            }
        }
    }

    pub fn status(&self) -> Value {
        match &self.0 {
            None => json!({"kind":"system"}),
            Some(snapshot) => {
                json!({"kind":"nix","status":"ready","digest":snapshot.1.key,"shell_hook_skipped":snapshot.1.hook})
            }
        }
    }
    pub fn verify(&self) -> Result<(), ToolError> {
        if let Some(snapshot) = &self.0
            && !fs::read(&snapshot.0)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Export>(&bytes).ok())
                .is_some_and(|live| live.generation == snapshot.1.generation)
        {
            return Err(ToolError::Conflict(
                "devShell approval changed; restart the job or session".into(),
            ));
        }
        Ok(())
    }
    pub fn path(&self) -> OsString {
        let fallback = mcptun_runtime::process::build_sanitized_path();
        let Some(snapshot) = &self.0 else {
            return fallback;
        };
        std::env::join_paths(
            snapshot
                .1
                .path
                .iter()
                .cloned()
                .chain(std::env::split_paths(&fallback)),
        )
        .unwrap_or(fallback)
    }
    pub fn pkg(&self) -> Option<OsString> {
        self.0
            .as_ref()
            .and_then(|s| std::env::join_paths(&s.1.pkg).ok())
            .filter(|v| !v.is_empty())
    }
}

impl Environment {
    pub fn launch_environment(
        &self,
        home: mcptun_sandbox::HomeView,
    ) -> mcptun_sandbox::LaunchEnvironment {
        let mut env = mcptun_sandbox::LaunchEnvironment {
            home,
            variables: vec![
                ("PATH", self.path()),
                ("GIT_OPTIONAL_LOCKS", "0".into()),
                ("GIT_CONFIG_GLOBAL", "/dev/null".into()),
                ("GIT_CONFIG_NOSYSTEM", "1".into()),
            ],
        };
        if let Some(path) = self.pkg().or_else(build_sanitized_pkg_config_path) {
            env.variables.push(("PKG_CONFIG_PATH", path));
        }
        env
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approval_binds_project_lock_and_imports_without_running_nix() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("flake.nix"), "import ./shell.nix").unwrap();
        let extra = [String::from("shell.nix")];
        let preview = || DevShellPlan::preview(root, &extra);
        assert!(preview().is_err());
        fs::write(
            root.join("flake.lock"),
            r#"{"nodes":{"root":{}},"root":"root"}"#,
        )
        .unwrap();
        fs::write(root.join("shell.nix"), "{}").unwrap();
        let first = preview().unwrap().fingerprint();
        fs::write(root.join("shell.nix"), "{ } ").unwrap();
        let second = preview().unwrap().fingerprint();
        assert_ne!(first, second);
        fs::write(
            root.join("flake.lock"),
            r#"{"nodes":{"root":{}},"root":"root","version":7}"#,
        )
        .unwrap();
        assert_ne!(second, preview().unwrap().fingerprint());
        assert!(DevShellPlan::preview(root, &["../escape.nix".into()]).is_err());
        fs::write(root.join("flake.lock"),r#"{"nodes":{"root":{},"local":{"locked":{"type":"path","narHash":"hash"}}},"root":"root"}"#).unwrap();
        assert!(preview().is_err());
    }
}
