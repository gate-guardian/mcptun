use std::path::PathBuf;

use clap::Args;
use mcptun_engine::run_doctor;

#[derive(Debug, Args)]
pub struct DoctorArgs {
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
    #[arg(long)]
    pub json: bool,
}

pub async fn run(args: DoctorArgs) -> anyhow::Result<()> {
    let report = run_doctor(Some(&args.dir));
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("\x1b[1;36mmcptun doctor\x1b[0m");
    println!(
        "  Platform      : {}/{} {}",
        report.os,
        report.arch,
        if report.is_wsl2 { "(WSL2)" } else { "" }
    );
    println!(
        "  Kernel        : {}",
        report.kernel_release.as_deref().unwrap_or("unknown")
    );
    let ll_color = if report.landlock_abi.is_some() {
        "\x1b[32m"
    } else {
        "\x1b[33m"
    };
    println!(
        "  Landlock LSM  : {ll_color}{}\x1b[0m",
        report.landlock_status
    );
    for cap in &report.landlock_capabilities {
        println!("    - {cap}");
    }
    println!("  Sandbox       : {}", report.sandbox.summary());
    if let Some(u) = &report.unprivileged_userns_clone {
        println!("  userns_clone  : {u}");
    }
    if let Some(aa) = &report.apparmor_restrict_userns {
        println!("  apparmor_userns: {aa}");
    }
    if let Some(ws) = &report.workspace_check {
        if ws.readable {
            println!(
                "  Workspace     : \x1b[32mOK\x1b[0m ({})",
                ws.canonical_path.as_deref().unwrap_or(&ws.input_path)
            );
            if let Some(scan) = &ws.sensitive_scan {
                let extra = scan
                    .detail
                    .as_deref()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default();
                println!(
                    "  Sensitive scan: {} (files={}, dirs={}, entries={}){}",
                    scan.status,
                    scan.sensitive_file_count,
                    scan.dirs_visited,
                    scan.entries_visited,
                    extra
                );
            }
            for scenario in &ws.capability_resolutions {
                let res = &scenario.resolution;
                println!(
                    "    - {} -> effective={} (requested={})",
                    scenario.label,
                    res.effective.mode_label(),
                    res.requested.mode_label()
                );
                for restriction in &res.restrictions {
                    println!("      * {restriction}");
                }
            }
        } else {
            println!(
                "  Workspace     : \x1b[31mFAIL\x1b[0m ({})",
                ws.error.as_deref().unwrap_or("unreadable")
            );
        }
    }
    if let Some(rec) = &report.recommendation {
        println!("  Recommendation: {rec}");
    }
    Ok(())
}
