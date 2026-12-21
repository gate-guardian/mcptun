//! Only the authorization ceiling and keyed identity cross the device boundary.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    Current,
    Worktree,
}

impl WorkspaceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Worktree => "worktree",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceGrant {
    pub fingerprint: String,
    pub tools: BTreeSet<String>,
}

impl ServiceGrant {
    pub fn allows(&self, tool: &str) -> bool {
        self.tools.contains("*") || self.tools.contains(tool)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresetGrant {
    pub fingerprint: String,
    pub workspaces: BTreeSet<WorkspaceMode>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionGrants {
    pub mcp: BTreeMap<String, ServiceGrant>,
    pub agents: BTreeMap<String, PresetGrant>,
}

pub fn valid_identifier(id: &str) -> bool {
    !matches!(id, "" | "__all__" | "." | "..")
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl ExtensionGrants {
    pub fn is_empty(&self) -> bool {
        self.mcp.is_empty() && self.agents.is_empty()
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        let fingerprint = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        for (name, service) in &self.mcp {
            if !valid_identifier(name)
                || !fingerprint(&service.fingerprint)
                || service.tools.is_empty()
                || (service.tools.contains("*") && service.tools.len() != 1)
                || service
                    .tools
                    .iter()
                    .any(|tool| tool != "*" && !valid_identifier(tool))
            {
                return Err(
                    "invalid MCP service identity or tool allowlist (use names or a single '*')",
                );
            }
        }
        for (name, preset) in &self.agents {
            if !valid_identifier(name)
                || !fingerprint(&preset.fingerprint)
                || preset.workspaces.is_empty()
            {
                return Err("invalid agent preset identity or empty workspace mode set");
            }
        }
        Ok(())
    }

    pub fn expands(&self, previous: &Self) -> bool {
        self.mcp.iter().any(|(name, new)| {
            previous.mcp.get(name).is_none_or(|old| {
                old.fingerprint != new.fingerprint || new.tools.iter().any(|tool| !old.allows(tool))
            })
        }) || self.agents.iter().any(|(name, new)| {
            previous.agents.get(name).is_none_or(|old| {
                old.fingerprint != new.fingerprint || !new.workspaces.is_subset(&old.workspaces)
            })
        })
    }
}
