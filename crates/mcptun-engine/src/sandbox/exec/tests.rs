use std::fs;

use mcptun_protocol::Capabilities;
use serde_json::json;

use super::{ExecArgs, ExecOutput, prepare_command, run_prepared, validate_exec_args};
use crate::sandbox::scan::SensitiveScanBudget;
use crate::test_support::{TempDir, landlock_backend};
use crate::workspace::WorkspaceRoot;
use crate::{SandboxBackend, ToolError};

#[test]
fn exit_policy_replaces_the_default_and_never_overrides_termination() {
    use super::{AllowedExitCodes, ChildWait, Outcome};

    let allowed: AllowedExitCodes = serde_json::from_value(json!([1, 255])).unwrap();
    assert!(matches!(
        ChildWait::Exited(Some(0)).outcome(&allowed),
        Outcome::Error {
            exit_code: Some(0),
            ..
        }
    ));
    assert_eq!(
        ChildWait::Exited(Some(255)).outcome(&allowed),
        Outcome::Ok {
            exit_code: Some(255)
        }
    );
    assert_eq!(ChildWait::Exited(None).outcome(&allowed), Outcome::Signaled);
    assert_eq!(ChildWait::TimedOut.outcome(&allowed), Outcome::Timeout);
    assert_eq!(ChildWait::Cancelled.outcome(&allowed), Outcome::Cancelled);
    for invalid in [json!([]), json!([-1]), json!([256]), json!(["1"])] {
        assert!(serde_json::from_value::<AllowedExitCodes>(invalid).is_err());
    }
}

fn workspace() -> (TempDir, WorkspaceRoot) {
    let ws = TempDir::new("exec-landlock");
    fs::write(ws.0.join("inside.txt"), "inside-ok\n").unwrap();
    fs::write(ws.0.join(".env.example"), "PUBLIC_SAMPLE=1\n").unwrap();
    let root = WorkspaceRoot::open(&ws.0).unwrap();
    (ws, root)
}

fn read_with_network() -> Capabilities {
    Capabilities {
        net: true,
        ..Capabilities::read_exec()
    }
}

async fn exec_command(
    root: &WorkspaceRoot,
    caps: &Capabilities,
    backend: &SandboxBackend,
    args: ExecArgs,
) -> Result<ExecOutput, ToolError> {
    let validated = validate_exec_args(root, args)?;
    let masked = crate::sandbox::watch::SensitiveScanCache::new()
        .verify_and_scan(
            *caps,
            backend,
            root.root(),
            SensitiveScanBudget::default(),
            None,
        )
        .await?;
    let prepared = prepare_command(
        backend,
        root,
        caps,
        masked,
        &validated.program,
        &validated.args,
        &validated.cwd,
    )?;
    run_prepared(
        prepared,
        validated.timeout,
        None,
        &validated.allowed_exit_codes,
    )
    .await
}

#[tokio::test]
async fn landlock_rejects_unsupported_modes_before_spawn() {
    let Some(ll_backend) = landlock_backend() else {
        return;
    };
    let (_ws, root) = workspace();
    let no_net_denied = exec_command(
        &root,
        &Capabilities::read_exec(),
        &ll_backend,
        serde_json::from_value::<ExecArgs>(json!({ "program": "cat", "args": ["inside.txt"] }))
            .unwrap(),
    )
    .await;
    assert!(
        matches!(no_net_denied, Err(ToolError::PermissionDenied(ref m)) if m.contains("UDP")),
        "{no_net_denied:?}"
    );

    let rw_net = Capabilities {
        net: true,
        ..Capabilities::read_edit_exec()
    };
    let writable_denied = exec_command(
        &root,
        &rw_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(json!({ "program": "cat", "args": ["inside.txt"] }))
            .unwrap(),
    )
    .await;
    assert!(
        matches!(writable_denied, Err(ToolError::PermissionDenied(ref m)) if m.contains("WritableExecUnsupported")),
        "{writable_denied:?}"
    );
}

#[tokio::test]
async fn landlock_rejects_abi_without_truncate_protection() {
    let (_ws, root) = workspace();
    let abi2_backend = SandboxBackend::Landlock {
        abi: 2,
        scoped_ipc: false,
    };
    let abi2_denied = exec_command(
        &root,
        &read_with_network(),
        &abi2_backend,
        serde_json::from_value::<ExecArgs>(json!({ "program": "cat", "args": ["inside.txt"] }))
            .unwrap(),
    )
    .await;
    assert!(
        matches!(abi2_denied, Err(ToolError::PermissionDenied(ref m)) if m.contains("FS_TRUNCATE")),
        "{abi2_denied:?}"
    );
}

#[tokio::test]
async fn landlock_runs_workspace_executables_with_private_scratch_and_no_proc_reads() {
    use std::os::unix::fs::PermissionsExt;

    let Some(backend) = landlock_backend() else {
        return;
    };
    let (ws, root) = workspace();
    let binary = ws.0.join("tool");
    fs::write(
        &binary,
        "#!/bin/sh\nstat -c %a \"$TMPDIR\"\nif cat /proc/version 2>/dev/null; then exit 1; fi\n",
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let output = exec_command(
        &root,
        &read_with_network(),
        &backend,
        serde_json::from_value(json!({"program": "./tool"})).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(output.outcome.exit_code(), Some(0), "{output:?}");
    assert_eq!(output.stdout, "700\n");
}

#[tokio::test]
async fn landlock_confines_reads_and_blocks_writes_and_truncation() {
    let Some(ll_backend) = landlock_backend() else {
        return;
    };
    let (ws, root) = workspace();
    let outside = TempDir::new("exec-landlock-outside");
    fs::write(outside.0.join("secret.txt"), "outside-secret\n").unwrap();
    let req_ro_net = read_with_network();
    let ok = exec_command(
        &root,
        &req_ro_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(json!({ "program": "cat", "args": ["inside.txt"] }))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(ok.backend, "landlock");
    assert_eq!(ok.outcome.exit_code(), Some(0));
    assert_eq!(ok.stdout, "inside-ok\n");

    // Blocks writes AND truncates inside workspace, and reads outside workspace.
    let write_blocked = exec_command(
        &root,
        &req_ro_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(
            json!({ "program": "sh", "args": ["-c", "echo bad > pwn.txt"] }),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_ne!(write_blocked.outcome.exit_code(), Some(0));
    assert!(!ws.0.join("pwn.txt").exists());

    let trunc_blocked = exec_command(
        &root,
        &req_ro_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(
            json!({ "program": "truncate", "args": ["-s", "0", "inside.txt"] }),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_ne!(trunc_blocked.outcome.exit_code(), Some(0));
    assert_eq!(
        fs::read_to_string(ws.0.join("inside.txt")).unwrap(),
        "inside-ok\n"
    );

    let outside_blocked = exec_command(
        &root,
        &req_ro_net,
        &ll_backend,
        serde_json::from_value::<ExecArgs>(json!({
            "program": "cat",
            "args": [outside.0.join("secret.txt").to_string_lossy().into_owned()]
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    assert_ne!(outside_blocked.outcome.exit_code(), Some(0));
}

#[tokio::test]
async fn landlock_rejects_sensitive_files_under_dependencies() {
    let Some(ll_backend) = landlock_backend() else {
        return;
    };
    let (ws, root) = workspace();
    fs::create_dir_all(ws.0.join("node_modules/pkg")).unwrap();
    fs::write(ws.0.join("node_modules/pkg/.env"), "TOKEN=123\n").unwrap();
    let env_denied = exec_command(
        &root,
        &read_with_network(),
        &ll_backend,
        serde_json::from_value::<ExecArgs>(json!({ "program": "cat", "args": ["inside.txt"] }))
            .unwrap(),
    )
    .await;
    assert!(
        matches!(
            env_denied,
            Err(ToolError::PermissionDenied(ref m))
                if m.contains("SensitiveFileMaskingUnavailable")
                    && m.contains("node_modules/pkg/.env")
        ),
        "{env_denied:?}"
    );
}

#[tokio::test]
async fn landlock_reports_the_command_timeout() {
    let Some(ll_backend) = landlock_backend() else {
        return;
    };
    let (_ws, root) = workspace();
    let to_res = exec_command(
        &root,
        &read_with_network(),
        &ll_backend,
        serde_json::from_value::<ExecArgs>(
            json!({ "program": "sleep", "args": ["10"], "timeout_ms": 250 }),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(to_res.outcome, super::Outcome::Timeout);
}

#[tokio::test]
async fn landlock_normal_exit_reaps_background_descendants_and_pipe_holders() {
    let Some(ll_backend) = landlock_backend() else {
        return;
    };
    let (_ws, root) = workspace();
    let req_ro_net = read_with_network();
    for script in [
        "sleep 30 & echo BG=$!",
        "sleep 30 </dev/null >/dev/null 2>&1 & echo BG=$!",
    ] {
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            exec_command(
                &root,
                &req_ro_net,
                &ll_backend,
                serde_json::from_value::<ExecArgs>(
                    json!({ "program": "sh", "args": ["-c", script] }),
                )
                .unwrap(),
            ),
        )
        .await
        .expect("exec_command stalled on descendant holding pipes")
        .unwrap();
        assert_eq!(out.outcome, super::Outcome::Ok { exit_code: Some(0) });
        let bg_pid: libc::pid_t = out
            .stdout
            .trim()
            .strip_prefix("BG=")
            .expect("missing BG pid")
            .parse()
            .unwrap();

        let mut dead = false;
        for _ in 0..50 {
            if unsafe { libc::kill(bg_pid, 0) } != 0 {
                dead = true;
                break;
            }
            if let Ok(stat) = fs::read_to_string(format!("/proc/{bg_pid}/stat"))
                && let Some(rest) = stat.rsplit_once(") ")
                && rest.1.starts_with('Z')
            {
                dead = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        if !dead {
            unsafe {
                libc::kill(bg_pid, libc::SIGKILL);
            }
        }
        assert!(
            dead,
            "Landlock background descendant {bg_pid} survived normal parent exit ({script})"
        );
    }
}
