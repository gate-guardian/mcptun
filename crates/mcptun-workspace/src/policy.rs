//! A path component has a single classification, with operation-specific visibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileClass {
    Regular,
    GitMetadata,
    EnvironmentConfig,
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
    ExecuteView,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    Mask,
}
pub struct PathPolicy;
impl PathPolicy {
    pub fn classify(name: &str) -> FileClass {
        match name {
            ".git" => FileClass::GitMetadata,
            ".envrc" => FileClass::EnvironmentConfig,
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
            (Secret | EnvironmentConfig, ExecuteView) => Decision::Mask,
            _ => Decision::Allow,
        }
    }
}
pub fn mask_for_execution(name: &str) -> bool {
    PathPolicy::decide(name, Operation::ExecuteView) == Decision::Mask
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn template_exceptions_and_sensitive_names_match_spec() {
        for safe in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            "app.env",
            "config.json",
        ] {
            assert!(!mask_for_execution(safe), "{safe} must be allowed");
        }
        for sens in [".env", ".envrc", ".env.local", ".env.prod", ".env.test"] {
            assert!(mask_for_execution(sens), "{sens} must be sensitive");
        }
    }

    #[test]
    fn environment_config_can_be_versioned_but_stays_masked() {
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
        assert!(mask_for_execution(".envrc"));
    }
}
