use serde::{Deserialize, Serialize};

/// Workspace capability flags.
///
/// The Agent's local configuration acts as a hard upper bound; the Relay
/// may further restrict capabilities per grant, but can never escalate them.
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
    pub net: bool,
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
        }
    }
}

impl Capabilities {
    /// Returns the intersection of the Agent's local ceiling and a remote grant.
    #[must_use]
    pub fn intersect(local_ceiling: Self, remote_grant: Self) -> Self {
        Self {
            read: local_ceiling.read && remote_grant.read,
            edit: local_ceiling.edit && remote_grant.edit,
            delete: local_ceiling.delete && remote_grant.delete,
            exec: local_ceiling.exec && remote_grant.exec,
            net: local_ceiling.net && remote_grant.net,
        }
    }

    #[must_use]
    pub fn read_only() -> Self {
        Self {
            read: true,
            edit: false,
            delete: false,
            exec: false,
            net: false,
        }
    }

    #[must_use]
    pub fn read_write() -> Self {
        Self {
            read: true,
            edit: true,
            delete: false,
            exec: false,
            net: false,
        }
    }

    #[must_use]
    pub fn read_edit_delete() -> Self {
        Self {
            read: true,
            edit: true,
            delete: true,
            exec: false,
            net: false,
        }
    }

    #[must_use]
    pub fn read_exec() -> Self {
        Self {
            read: true,
            edit: false,
            delete: false,
            exec: true,
            net: false,
        }
    }

    #[must_use]
    pub fn read_edit_exec() -> Self {
        Self {
            read: true,
            edit: true,
            delete: false,
            exec: true,
            net: false,
        }
    }

    #[must_use]
    pub fn mode_label(&self) -> String {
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
            parts.push("net");
        }
        parts.join("+")
    }
}
