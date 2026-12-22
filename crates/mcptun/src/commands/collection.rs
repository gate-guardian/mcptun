use anyhow::{Context, ensure};
use mcptun_agent::{LocalWorkspaceSpec, check_state_location, state_home};
use mcptun_engine::Collection;
use mcptun_protocol::Capabilities;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    dir: PathBuf,
    /// Approve exactly the digest shown by the preview.
    #[arg(long)]
    approve: Option<String>,
}

fn location(spec: &LocalWorkspaceSpec) -> anyhow::Result<PathBuf> {
    let home = state_home()?;
    check_state_location(&home, std::slice::from_ref(spec))?;
    Ok(home
        .join("collections")
        .join(Collection::storage_key(&spec.path)?))
}
pub fn run(args: Args) -> anyhow::Result<()> {
    let spec = LocalWorkspaceSpec::new(
        "preview".into(),
        "preview".into(),
        args.dir,
        Capabilities::read_only(),
    );
    let path = location(&spec)?;
    let snapshot = Collection::discover(&spec.path)?;
    let digest = snapshot.digest();
    println!(
        "{}",
        serde_json::to_string_pretty(&snapshot.names().collect::<Vec<_>>())?
    );
    if let Some(expected) = args.approve {
        ensure!(
            digest == expected,
            "membership changed, review the new snapshot first"
        );
        super::write_secret_file(&path, &serde_json::to_string(&snapshot)?)?;
        println!("Approved {digest}. Restart the Agent to publish this scope.");
    } else {
        println!("To approve this snapshot, repeat with --approve {digest}");
    }
    Ok(())
}
pub fn load(spec: &mut LocalWorkspaceSpec) -> anyhow::Result<()> {
    let bytes = std::fs::read(location(spec)?)
        .with_context(|| format!("review and approve with mcptun collection {:?}", spec.path))?;
    spec.collection = Some(serde_json::from_slice(&bytes)?);
    Ok(())
}
