mod boundary;
mod identity;
pub(crate) mod repository;

pub(crate) use boundary::{ResolvedWriteTarget, validate_relative_components};
pub(crate) use identity::WorkspaceRoot;
