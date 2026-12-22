use anyhow::{Context, ensure};
use mcptun_agent::{LocalWorkspaceSpec, check_state_location, state_home};
use mcptun_engine::DevShellPlan;
use mcptun_protocol::Capabilities;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    #[arg(required = true)]
    dirs: Vec<PathBuf>,
    /// Additional imported .nix files relative to each project root.
    #[arg(long)]
    input: Vec<String>,
    /// Prepare exactly the batch shown in the preview.
    #[arg(long)]
    approve: Option<String>,
    #[arg(long,conflicts_with_all=["approve","input"])]
    revoke: bool,
}
pub fn run(args: Args) -> anyhow::Result<()> {
    let home = state_home()?;
    let mut plans = Vec::new();
    for dir in &args.dirs {
        let spec = LocalWorkspaceSpec::new(
            "env".into(),
            "env".into(),
            dir.clone(),
            Capabilities::read_only(),
        );
        check_state_location(&home, &[spec])?;
        if args.revoke {
            DevShellPlan::revoke(dir)?;
            continue;
        }
        let plan = DevShellPlan::preview(dir, &args.input)
            .with_context(|| format!("reviewing {dir:?}"))?;
        println!("{dir:?} {}", plan.fingerprint());
        plans.push(plan);
    }
    if args.revoke {
        return Ok(());
    }
    let id = DevShellPlan::batch_id(&plans);
    if let Some(expected) = args.approve {
        ensure!(id == expected, "inputs changed; review the snapshot again");
        for (plan, dir) in plans.iter().zip(args.dirs) {
            let hook = plan
                .prepare()
                .with_context(|| format!("preparing {dir:?}"))?;
            println!("{dir:?} ready (store PATH and PKG_CONFIG_PATH, shellHook skipped={hook})");
        }
    } else {
        println!(
            "Review flake.nix, flake.lock and {:?}, then repeat with --approve {id}",
            args.input
        );
    }
    Ok(())
}
