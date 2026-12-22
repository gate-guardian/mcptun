//! Pin approved HOME directories without walking their contents.
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::SandboxError;
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};

const PRIVATE_ROOTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".config",
    ".local",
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

// Only direct children of a grant. The user authorizes the entire subtree.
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
    ".pypirc",
    ".env",
    ".envrc",
];

type Identity = (u64, u64);

#[derive(Debug)]
pub struct HomeView {
    root: PathBuf,
    excluded: Vec<PathBuf>,
    writes: Vec<Binding>,
}

#[derive(Debug)]
struct Binding {
    path: PathBuf,
    file: File,
    id: Identity,
}

fn denied() -> SandboxError {
    SandboxError::Denied("request up to eight existing, disjoint HOME directories such as ~/build-data in write_dirs; mounts, links, private state and credentials are excluded".into())
}

fn pin(path: &Path) -> std::io::Result<File> {
    let fd = openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    Ok(fd.into())
}

fn identity(meta: &fs::Metadata) -> Identity {
    (meta.dev(), meta.ino())
}

impl HomeView {
    pub fn resolve(
        mount: &Path,
        mut excluded: Vec<PathBuf>,
        requested: &[String],
        saved: &[(String, u64, u64)],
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
        let canonical = excluded
            .iter()
            .filter_map(|p| p.canonicalize().ok())
            .collect::<Vec<_>>();
        excluded.extend(canonical);
        if excluded.iter().any(|p| root.starts_with(p)) || requested.len() > 8 {
            return Err(denied());
        }
        let mut view = Self {
            root,
            excluded,
            writes: Vec::new(),
        };
        for name in requested {
            let binding = view.open(name)?;
            view.writes.push(binding);
        }
        for (name, dev, ino) in saved {
            // A moved or replaced grant is never followed or silently reapproved.
            if !requested.contains(name)
                && let Ok(binding) = view.open(name)
                && binding.id == (*dev, *ino)
            {
                view.writes.push(binding);
            }
        }
        Ok(view)
    }

    fn open(&self, name: &str) -> Result<Binding, SandboxError> {
        let relative = name.strip_prefix("~/").ok_or_else(denied)?;
        let mut parts = relative.split('/');
        let first = parts.next().ok_or_else(denied)?;
        if name.len() > 512
            || relative == ".cache"
            || PRIVATE_ROOTS.contains(&first)
            || relative.split('/').any(|part| {
                part.is_empty()
                    || matches!(part, "." | ".." | ".git")
                    || PRIVATE_FILES.contains(&part)
                    || part.contains(['\\', ':'])
                    || part.chars().any(char::is_control)
            })
            || parts.any(|part| part.starts_with('.'))
        {
            return Err(denied());
        }
        let path = self.root.join(relative);
        if self
            .excluded
            .iter()
            .chain(self.writes.iter().map(|w| &w.path))
            .any(|p| path.starts_with(p) || p.starts_with(&path))
        {
            return Err(denied());
        }
        let file = pin(&path).map_err(|_| denied())?;
        let meta = file.metadata()?;
        if !meta.is_dir()
            || !matches!(fs::symlink_metadata(path.join(".git")), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(denied());
        }
        Ok(Binding {
            path,
            file,
            id: identity(&meta),
        })
    }

    pub fn requests(&self) -> impl Iterator<Item = (String, u64, u64)> + '_ {
        self.writes.iter().map(|b| {
            (
                format!("~/{}", b.path.strip_prefix(&self.root).unwrap().display()),
                b.id.0,
                b.id.1,
            )
        })
    }

    pub(super) fn mount(
        self,
        cmd: &mut Command,
        ws: &Path,
    ) -> Result<(PathBuf, HomeMasks), SandboxError> {
        let root = self.root;
        if root.starts_with(ws)
            || ["/dev", "/proc", "/sys"]
                .iter()
                .chain(super::READ_ONLY_SYSTEM_DIRS)
                .any(|dir| ws.starts_with(dir) || Path::new(dir).starts_with(ws))
        {
            return Err(denied());
        }
        cmd.arg("--tmpfs").arg(&root);
        let mut sources = Vec::new();
        let mut masks = HomeMasks::default();
        for binding in self.writes {
            if binding.path.starts_with(ws) || ws.starts_with(&binding.path) {
                return Err(denied());
            }
            cmd.arg("--bind-fd")
                .arg(binding.file.as_raw_fd().to_string())
                .arg(&binding.path);
            sources.push(binding.file);
            masks.roots.push((binding.path, binding.id));
        }
        inherit_sources(cmd, sources);
        masks.files = masks.protected_files()?;
        Ok((root, masks))
    }
}

#[derive(Clone, Debug, Default)]
pub struct HomeMasks {
    roots: Vec<(PathBuf, Identity)>,
    pub(super) files: Vec<(PathBuf, Identity)>,
}

impl HomeMasks {
    fn protected_files(&self) -> Result<Vec<(PathBuf, Identity)>, SandboxError> {
        let mut files = Vec::new();
        for (root, id) in &self.roots {
            if identity(&pin(root)?.metadata()?) != *id {
                return Err(denied());
            }
            for name in PRIVATE_FILES {
                let path = root.join(name);
                match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_file() && meta.nlink() == 1 => {
                        files.push((path, identity(&meta)))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    _ => return Err(denied()),
                }
            }
        }
        Ok(files)
    }

    pub fn verify(&self) -> Result<(), SandboxError> {
        if self.protected_files()? != self.files {
            return Err(SandboxError::Denied(
                "protected HOME entries changed; restart the shell".into(),
            ));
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
                if libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}
