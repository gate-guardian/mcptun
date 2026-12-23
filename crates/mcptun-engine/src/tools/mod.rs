pub(crate) mod change_files;
mod discovery;
pub(crate) mod find_files;
pub(crate) mod jobs;
pub(crate) mod mcp;
pub(crate) mod read_files;
pub(crate) mod run_command;
pub(crate) mod search;
mod shell;
pub(crate) mod subagent;
mod workspace;
pub(crate) mod worktrees;

use crate::registry::ToolRegistry;

fn authorize_sources<'a>(
    engine: &crate::Mount,
    mut paths: impl Iterator<Item = &'a str>,
) -> Result<(), crate::ToolError> {
    engine.check_root_live()?;
    if !engine.capabilities().read
        && !paths.all(|path| path.starts_with(mcptun_workspace::OUTPUT_PREFIX))
    {
        return Err(crate::ToolError::PermissionDenied(
            "workspace paths require read; use only output URIs on this mount".into(),
        ));
    }
    Ok(())
}

pub(crate) fn register_builtin_tools(registry: &mut ToolRegistry) {
    read_files::register(registry);
    search::register(registry);
    find_files::register(registry);
    change_files::register(registry);
    run_command::register(registry);
    shell::register(registry);
    jobs::register(registry);
    worktrees::register(registry);
    workspace::register(registry);
}

#[cfg(test)]
mod tests;
