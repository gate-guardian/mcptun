use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionMode {
    #[default]
    Sandbox,
    FullAccess,
}

impl std::str::FromStr for ExecutionMode {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "sandbox" => Ok(Self::Sandbox),
            "full-access" => Ok(Self::FullAccess),
            _ => Err("expected sandbox or full-access"),
        }
    }
}

/// Workspace capability flags.
///
/// The Agent computes the effective capability set bounded by both the user's
/// local request ceiling and the host sandbox environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    #[serde(default = "default_true")]
    pub read: bool,
    #[serde(default)]
    pub edit: bool,
    #[serde(default)]
    pub delete: bool,
    #[serde(default)]
    pub exec: bool,
    #[serde(default)]
    /// Registry proxy in sandbox mode, host networking in full-access mode.
    pub net: bool,
    #[serde(default)]
    pub mode: ExecutionMode,
}

const fn default_true() -> bool {
    true
}

impl Default for Capabilities {
    fn default() -> Self {
        Self {
            read: true,
            edit: false,
            delete: false,
            exec: false,
            net: false,
            mode: ExecutionMode::Sandbox,
        }
    }
}

impl Capabilities {
    /// Returns `true` if any capability bit transitions from `false` in `previous`
    /// to `true` in `self`.
    #[must_use]
    pub fn expands(&self, previous: &Self) -> bool {
        self.mode != previous.mode
            || (self.read && !previous.read)
            || (self.edit && !previous.edit)
            || (self.delete && !previous.delete)
            || (self.exec && !previous.exec)
            || (self.net && !previous.net)
    }

    #[must_use]
    pub fn full_access() -> Self {
        Self {
            read: true,
            edit: true,
            delete: true,
            exec: true,
            net: true,
            mode: ExecutionMode::FullAccess,
        }
    }

    pub fn is_full_access(&self) -> bool {
        self.mode == ExecutionMode::FullAccess
    }

    #[must_use]
    pub fn read_only() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn read_write() -> Self {
        Self {
            edit: true,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn read_edit_delete() -> Self {
        Self {
            delete: true,
            ..Self::read_write()
        }
    }

    #[must_use]
    pub fn read_exec() -> Self {
        Self {
            exec: true,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn read_edit_exec() -> Self {
        Self {
            exec: true,
            ..Self::read_write()
        }
    }

    #[must_use]
    pub fn mode_label(&self) -> String {
        if self.is_full_access() {
            return "full-access (host files and network)".into();
        }
        if !self.read && !self.edit && !self.delete && !self.exec && !self.net {
            return "none".to_string();
        }
        if self.read && !self.edit && !self.delete && !self.exec && !self.net {
            return "read-only".to_string();
        }
        let mut parts = Vec::with_capacity(5);
        if self.read {
            parts.push("read");
        }
        if self.edit {
            parts.push("edit");
        }
        if self.delete {
            parts.push("delete");
        }
        if self.exec {
            parts.push("exec");
        }
        if self.net {
            parts.push("registry-https");
        }
        parts.join("+")
    }
}

#[cfg(test)]
mod tests {
    use super::Capabilities;

    #[test]
    fn expands_detects_any_false_to_true_transition() {
        let ro = Capabilities::read_only();
        let rw = Capabilities::read_write();
        let rwx = Capabilities::read_edit_exec();
        let rx_net = Capabilities {
            read: true,
            edit: false,
            delete: false,
            exec: true,
            net: true,
            mode: Default::default(),
        };

        assert!(!ro.expands(&ro));
        assert!(!ro.expands(&rw));
        assert!(rw.expands(&ro));
        assert!(Capabilities::read_exec().expands(&ro));
        assert!(rwx.expands(&rw));
        assert!(rx_net.expands(&rwx)); // net false -> true despite edit true -> false
    }
}
