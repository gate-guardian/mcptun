use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Public optimistic concurrency token. Publication still verifies the full digest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct FileVersion(#[schemars(regex(pattern = "^[0-9a-fA-F]{16}$"))] pub String);

impl FileVersion {
    const BYTES: usize = 8;

    pub fn from_digest(sha256: &[u8]) -> Self {
        Self(hex::encode(&sha256[..Self::BYTES]))
    }

    pub fn from_hex(sha256: &str) -> Self {
        Self(sha256[..Self::BYTES * 2].to_owned())
    }

    // Validate during preflight so change_files can report multiple bad inputs together.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.0.len() != Self::BYTES * 2 || !self.0.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("use the 16 hexadecimal characters from read_files version");
        }
        Ok(())
    }

    pub fn matches(&self, current: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&current.0)
    }
}

impl std::fmt::Display for FileVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
