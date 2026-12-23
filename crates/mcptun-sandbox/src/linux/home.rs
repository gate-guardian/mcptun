//! Project the account HOME onto a read-only root. Bind ordinary directories
//! directly and split ancestors of protected paths into individually pinned entries.
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::SandboxError;
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use rustix::io::{FdFlags, fcntl_setfd};

const PRIVATE_ROOTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".gcloud",
    ".terraform.d",
    ".kde",
    ".thunderbird",
    ".var",
    ".dbus",
    ".keychain",
    ".vscode",
    ".vscode-server",
    ".bitcoin",
    ".ethereum",
    ".ollama",
    ".gem/credentials",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".cargo/config",
    ".cargo/config.toml",
    ".gradle/gradle.properties",
    ".m2/settings.xml",
    ".m2/settings-security.xml",
    ".bashrc",
    ".profile",
    ".zshrc",
    ".bash_profile",
    ".zprofile",
    ".zshenv",
    ".gitconfig",
    ".config/gh",
    ".config/gcloud",
    ".config/cloudflared",
    ".config/mcptun",
    ".local/state/mcptun",
    ".local/share/keyrings",
    ".local/share/mcptun",
    ".local/state/mcptun-gemini",
    ".local/share/mcptun-gemini",
    ".config/systemd",
    ".config/git",
    ".config/op",
    ".config/direnv",
    ".config/fish",
    ".config/nix",
    ".config/Code",
    ".config/chromium",
    ".config/google-chrome",
    ".config/autostart",
    ".local/bin",
    ".local/share/systemd",
    ".local/share/direnv",
    ".kube",
    ".azure",
    ".docker",
    ".codex",
    ".claude",
    ".gemini",
    ".mcptun",
    ".pki",
    ".mozilla",
    ".password-store",
    ".cloudflared",
    ".git",
    ".nix-profile",
    ".nix-defexpr",
    ".authinfo",
    ".secrets",
    ".vault",
    ".op",
    ".1password",
    ".direnv",
    "projects",
];

// Never expose these files in a split development root or as direct HOME entries.
const MIXED_ROOTS: &[&str] = &[".cargo", ".gradle", ".m2", ".ivy2", ".npm"];

const PRIVATE_FILES: &[&str] = &[
    "credentials",
    "credentials.toml",
    "credentials.json",
    "config.toml",
    "auth.json",
    "tokens.json",
    "gradle.properties",
    "settings.xml",
    "settings-security.xml",
    ".npmrc",
    ".netrc",
    ".git-credentials",
    ".gitconfig",
    ".pypirc",
    ".env",
    ".envrc",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory {
    pub name: String,
    pub writable: bool,
    pub device: u64,
    pub inode: u64,
}

#[derive(Debug)]
struct Binding {
    path: PathBuf,
    file: File,
    writable: bool,
}

#[derive(Debug)]
pub struct HomeView {
    root: PathBuf,
    bindings: Vec<Binding>,
    grants: Vec<Directory>,
    scratch: Vec<PathBuf>,
}

fn denied() -> SandboxError {
    SandboxError::Denied("use existing, disjoint ~/ directories; links, private state, credentials and project roots are excluded".into())
}

fn pin(path: &Path) -> std::io::Result<File> {
    Ok(openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?
    .into())
}

pub fn review_path(name: &str) -> Result<PathBuf, SandboxError> {
    let relative = name.strip_prefix("~/").ok_or_else(denied)?;
    if name.len() > 512
        || relative.split('/').any(|part| {
            part.is_empty()
                || matches!(part, "." | ".." | ".git")
                || part.contains(['\\', ':'])
                || part.chars().any(char::is_control)
        })
    {
        return Err(denied());
    }
    Ok(relative.into())
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

impl HomeView {
    pub fn resolve(
        mount: &Path,
        mut excluded: Vec<PathBuf>,
        review_dirs: &[PathBuf],
        writable: bool,
        reads: &[String],
        writes: &[String],
        saved: &[Directory],
    ) -> Result<Self, SandboxError> {
        let root = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(denied)?;
        if !root.is_absolute()
            || root.parent().is_none()
            || root.canonicalize()? != root
            || super::READ_ONLY_SYSTEM_DIRS
                .iter()
                .chain(["/proc", "/dev", "/sys"].iter())
                .any(|dir| root.starts_with(dir))
            || reads.len() + writes.len() > 8
            || (!writable && !writes.is_empty())
        {
            return Err(denied());
        }
        excluded.push(mount.to_owned());
        if let Some(parent) = mount
            .parent()
            .filter(|p| p.starts_with(&root) && *p != root)
        {
            excluded.push(parent.to_owned());
        }
        if let Some(state) = std::env::var_os("MCPTUN_HOME") {
            excluded.push(state.into());
        }
        excluded.extend(PRIVATE_ROOTS.iter().map(|p| root.join(p)));
        let canonical = excluded
            .iter()
            .filter_map(|p| p.canonicalize().ok())
            .collect::<Vec<_>>();
        excluded.extend(canonical);
        if excluded.iter().any(|p| root.starts_with(p)) {
            return Err(denied());
        }
        let mut limited = vec![root.join(".config"), root.join(".local")];
        limited.extend(review_dirs.iter().map(|p| root.join(p)));
        let aliases = limited
            .iter()
            .filter_map(|path| path.canonicalize().ok())
            .collect::<Vec<_>>();
        limited.extend(aliases);
        let mut view = Self {
            root: root.clone(),
            bindings: vec![],
            grants: vec![],
            scratch: vec![],
        };
        let mut pending = vec![root.clone()];
        // Traverse only ancestors of explicit rules. Never follow a symlink or
        // bind a parent whose protected child could be replaced on the host.
        while let Some(parent) = pending.pop() {
            for entry in fs::read_dir(&parent)? {
                let entry = entry?;
                let path = entry.path();
                if limited.iter().chain(&excluded).any(|p| path.starts_with(p)) {
                    continue;
                }
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if PRIVATE_FILES.contains(&name.as_str())
                    || name == ".git"
                    || name.starts_with(".env.")
                {
                    continue;
                }
                let kind = entry.file_type()?;
                let dev_root = parent == root && MIXED_ROOTS.contains(&name.as_str());
                let split = limited
                    .iter()
                    .chain(&excluded)
                    .any(|p| p.starts_with(&path));
                if kind.is_dir() && (dev_root || split) {
                    // New direct entries (e.g. lock files) belong to this launch.
                    // Existing cache subdirectories keep their original host paths.
                    if dev_root && writable && !limited.iter().any(|p| p.starts_with(&path)) {
                        view.scratch.push(path.clone());
                    }
                    pending.push(path);
                    continue;
                }
                if !kind.is_dir() && (!kind.is_file() || name.starts_with('.') && parent == root) {
                    continue;
                }
                let Ok(file) = pin(&path) else { continue };
                let meta = file.metadata()?;
                if !meta.is_dir() && !(meta.is_file() && meta.nlink() == 1) {
                    continue;
                }
                view.bindings.push(Binding {
                    path,
                    file,
                    writable: writable && (meta.is_dir() || parent != root),
                });
            }
        }
        let mut requested = std::collections::BTreeMap::new();
        for (name, write) in writes
            .iter()
            .map(|n| (n, true))
            .chain(reads.iter().map(|n| (n, false)))
        {
            requested.entry(name).or_insert(write);
        }
        let select = |name: &str,
                      write: bool|
         -> Result<Option<(Binding, Directory)>, SandboxError> {
            let relative = review_path(name)?;
            let path = root.join(&relative);
            let restricted = limited.iter().any(|p| path.starts_with(p));
            if excluded
                .iter()
                .any(|p| path.starts_with(p) || (restricted && p.starts_with(&path)))
                || relative == Path::new(".config")
                || relative == Path::new(".local")
                || (limited.contains(&path) && MIXED_ROOTS.iter().any(|p| relative == Path::new(p)))
                || relative
                    .components()
                    .any(|c| PRIVATE_FILES.contains(&c.as_os_str().to_string_lossy().as_ref()))
            {
                return Err(denied());
            }
            let file = pin(&path).map_err(|_| denied())?;
            let meta = file.metadata()?;
            if !meta.is_dir() {
                return Err(denied());
            }
            if !restricted {
                if limited.iter().any(|p| p.starts_with(&path)) {
                    return Err(denied());
                }
                return Ok(None);
            }
            let grant = Directory {
                name: name.into(),
                writable: write,
                device: meta.dev(),
                inode: meta.ino(),
            };
            Ok(Some((
                Binding {
                    path,
                    file,
                    writable: write,
                },
                grant,
            )))
        };
        for (name, write) in requested {
            if let Some((binding, grant)) = select(name, write)? {
                if view
                    .grants
                    .iter()
                    .any(|g| overlaps(Path::new(&g.name), Path::new(name)))
                {
                    return Err(denied());
                }
                view.bindings.push(binding);
                view.grants.push(grant);
            }
        }
        for prior in saved {
            if prior.writable && !writable {
                continue;
            }
            if view
                .grants
                .iter()
                .any(|g| overlaps(Path::new(&g.name), Path::new(&prior.name)))
            {
                continue;
            }
            if let Ok(Some((binding, grant))) = select(&prior.name, prior.writable)
                && &grant == prior
            {
                view.bindings.push(binding);
                view.grants.push(grant);
            }
        }
        Ok(view)
    }

    pub fn grants(&self) -> &[Directory] {
        &self.grants
    }

    pub(super) fn mount(
        self,
        cmd: &mut Command,
        ws: &Path,
    ) -> Result<(PathBuf, HomeGrants), SandboxError> {
        if self.root.starts_with(ws)
            || ["/dev", "/proc", "/sys"]
                .iter()
                .chain(super::READ_ONLY_SYSTEM_DIRS)
                .any(|dir| overlaps(ws, Path::new(dir)))
        {
            return Err(denied());
        }
        cmd.arg("--tmpfs").arg(&self.root);
        for path in self.scratch {
            cmd.arg("--tmpfs").arg(path);
        }
        let mut sources = Vec::new();
        for binding in self.bindings {
            if overlaps(&binding.path, ws) {
                return Err(denied());
            }
            cmd.arg(if binding.writable {
                "--bind-fd"
            } else {
                "--ro-bind-fd"
            })
            .arg(binding.file.as_raw_fd().to_string())
            .arg(binding.path);
            sources.push(binding.file);
        }
        inherit_sources(cmd, sources);
        let grants = HomeGrants(self.grants);
        grants.verify()?;
        Ok((self.root, grants))
    }
}

#[derive(Clone, Debug, Default)]
pub struct HomeGrants(Vec<Directory>);
impl HomeGrants {
    pub fn verify(&self) -> Result<(), SandboxError> {
        if self.0.is_empty() {
            return Ok(());
        }
        let root = PathBuf::from(std::env::var_os("HOME").ok_or_else(denied)?);
        for grant in &self.0 {
            let meta = pin(&root.join(review_path(&grant.name)?))?.metadata()?;
            if (meta.dev(), meta.ino()) != (grant.device, grant.inode) {
                return Err(denied());
            }
        }
        Ok(())
    }
}

pub(super) fn inherit_sources(cmd: &mut Command, sources: Vec<File>) {
    // SAFETY: only fcntl runs after fork, on owned pre-opened descriptors.
    // Bubblewrap consumes each fd before executing the requested program.
    unsafe {
        cmd.pre_exec(move || {
            for file in &sources {
                fcntl_setfd(file, FdFlags::empty()).map_err(std::io::Error::from)?;
            }
            Ok(())
        });
    }
}
