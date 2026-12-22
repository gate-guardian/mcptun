//! A path component has a single classification, with operation-specific visibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileClass {
    Regular,
    GitMetadata,
    Secret,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Read,
    Search,
    Edit,
    Delete,
    Snapshot,
    Deliver,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}
pub struct PathPolicy;
impl PathPolicy {
    pub fn classify(name: &str) -> FileClass {
        match name {
            ".git" => FileClass::GitMetadata,
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist" => FileClass::Regular,
            ".env" => FileClass::Secret,
            _ if name.starts_with(".env.") => FileClass::Secret,
            _ => FileClass::Regular,
        }
    }
    pub fn decide(name: &str, operation: Operation) -> Decision {
        use FileClass::*;
        use Operation::*;
        match (Self::classify(name), operation) {
            (GitMetadata, Edit | Delete | Search | Snapshot | Deliver)
            | (Secret, Snapshot | Deliver) => Decision::Deny,
            _ => Decision::Allow,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn environment_config_can_be_versioned() {
        assert_eq!(
            PathPolicy::decide(".envrc", Operation::Snapshot),
            Decision::Allow
        );
        assert_eq!(
            PathPolicy::decide(".envrc", Operation::Deliver),
            Decision::Allow
        );
        assert_eq!(
            PathPolicy::decide(".env", Operation::Deliver),
            Decision::Deny
        );
    }
}
