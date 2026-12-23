use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use super::*;

fn test_spec(program: &str, args: Vec<&str>, cwd: PathBuf) -> ProcessSpec {
    ProcessSpec {
        program: OsString::from(program),
        args: args.into_iter().map(OsString::from).collect(),
        cwd,
        home: HomePolicy::Isolated,
        extra_env: BTreeMap::new(),
        stdin: StdioMode::Null,
        stdout: StdioMode::Piped,
        stderr: StdioMode::Piped,
        process_group: true,
    }
}

#[tokio::test]
async fn managed_process_isolates_environment_and_redacts_secrets() {
    let ws = tempfile::tempdir().unwrap();
    let secret_file = ws.path().join("api.key");
    fs::write(&secret_file, "super-secret-file-value\n").unwrap();

    let mut spec = test_spec(
        "sh",
        vec![
            "-c",
            "printf 'HOME=%s\\nTMP=%s\\nLANG=%s\\nEXTRA=%s\\nSEC=%s\\nHOST=%s\\n' \"$HOME\" \"$TMPDIR\" \"$LANG\" \"$EXPLICIT_VAR\" \"$API_KEY\" \"${CARGO_MANIFEST_DIR:-unset}\"",
        ],
        ws.path().to_owned(),
    );
    spec.extra_env
        .insert("EXPLICIT_VAR".into(), OsString::from("visible-value"));
    let secret = resolve_secret(&SecretSource::File(secret_file)).unwrap();
    spec.extra_env.insert("API_KEY".into(), secret.into());

    let debug_text = format!("{spec:?}");
    assert!(
        !debug_text.contains("super-secret-file-value"),
        "{debug_text}"
    );
    assert!(!debug_text.contains("api.key"), "{debug_text}");

    let child = spawn_managed(&spec).unwrap();
    let out = child.wait_with_output().await.unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("LANG=C.UTF-8"), "{stdout}");
    assert!(stdout.contains("EXTRA=visible-value"), "{stdout}");
    assert!(stdout.contains("SEC=super-secret-file-value"), "{stdout}");
    assert!(stdout.contains("HOST=unset"), "{stdout}");
    assert!(!stdout.contains("HOME=\n"), "{stdout}");
    assert!(stdout.contains("mcptun-proc-"), "{stdout}");
}

#[test]
fn rejects_mcptun_credential_references() {
    for var in [
        "MCPTUN_DEVICE_TOKEN",
        "mcptun_pair_token",
        "MCPTUN_ADMIN_TOKEN",
        "MCPTUN_MCP_TOKEN",
        "CLOUDFLARED_TOKEN",
    ] {
        let err = validate_not_mcptun_credential(&SecretSource::EnvVar(var.into())).unwrap_err();
        assert!(
            matches!(err, ToolError::PermissionDenied(_)),
            "{var}: {err}"
        );
    }

    let admin_file = PathBuf::from("/tmp/somewhere/relay-admin.token");
    assert!(matches!(
        validate_not_mcptun_credential(&SecretSource::File(admin_file)),
        Err(ToolError::PermissionDenied(_))
    ));

    #[cfg(unix)]
    {
        let ws = tempfile::tempdir().unwrap();
        let real_admin = ws.path().join("relay-admin.token");
        fs::write(&real_admin, "secret").unwrap();
        let link = ws.path().join("harmless.txt");
        std::os::unix::fs::symlink(&real_admin, &link).unwrap();
        assert!(matches!(
            validate_not_mcptun_credential(&SecretSource::File(link)),
            Err(ToolError::PermissionDenied(_))
        ));
    }

    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let state_secret = PathBuf::from(home).join(".local/state/mcptun/device.json");
        assert!(matches!(
            validate_not_mcptun_credential(&SecretSource::File(state_secret)),
            Err(ToolError::PermissionDenied(_))
        ));
    }
}

#[tokio::test]
async fn spawn_from_ephemeral_thread_survives_thread_exit_and_reaps_process_group() {
    let ws = tempfile::tempdir().unwrap();
    let spec = test_spec("sh", vec!["-c", "sleep 30"], ws.path().to_owned());
    let handle = tokio::runtime::Handle::current();
    let mut child = std::thread::spawn(move || {
        let _guard = handle.enter();
        spawn_managed(&spec).unwrap()
    })
    .join()
    .unwrap();

    let pid = child.id().expect("child pid") as libc::pid_t;
    // Let the ephemeral creator thread fully exit and confirm the process survives.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        unsafe { libc::kill(pid, 0) },
        0,
        "child died when ephemeral thread exited"
    );

    child.terminate_and_reap().await;
    assert_ne!(
        unsafe { libc::kill(pid, 0) },
        0,
        "child survived terminate_and_reap"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_child_dies_when_parent_crashes() {
    const ENV_PID_FILE: &str = "MCPTUN_CRASH_TEST_PID_FILE";
    if let Some(pid_file) = std::env::var_os(ENV_PID_FILE) {
        let cwd = std::env::current_dir().unwrap();
        let spec = test_spec("sleep", vec!["60"], cwd);
        let mut child = spawn_managed(&spec).unwrap();
        let pid = child.id().expect("grandchild pid");
        fs::write(pid_file, pid.to_string()).unwrap();
        // Wait until killed by SIGKILL from outer test.
        let _ = child.wait().await;
        return;
    }

    let ws = tempfile::tempdir().unwrap();
    let pid_file = ws.path().join("grandchild.pid");
    let exe = std::env::current_exe().unwrap();
    let mut parent = std::process::Command::new(exe)
        .args([
            "--exact",
            "process::tests::managed_child_dies_when_parent_crashes",
            "--nocapture",
        ])
        .env(ENV_PID_FILE, &pid_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let mut grandchild_pid: Option<libc::pid_t> = None;
    for _ in 0..100 {
        if let Ok(raw) = fs::read_to_string(&pid_file)
            && let Ok(pid) = raw.trim().parse::<libc::pid_t>()
        {
            grandchild_pid = Some(pid);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let gpid = grandchild_pid.expect("helper process never wrote grandchild pid");
    assert_eq!(unsafe { libc::kill(gpid, 0) }, 0);

    // Simulate abrupt parent crash via SIGKILL.
    unsafe {
        libc::kill(parent.id() as libc::pid_t, libc::SIGKILL);
    }
    let _ = parent.wait();

    let mut dead = false;
    for _ in 0..100 {
        if unsafe { libc::kill(gpid, 0) } != 0 {
            dead = true;
            break;
        }
        // Also treat zombie ('Z') awaiting subreaper wait as terminated.
        if let Ok(stat) = fs::read_to_string(format!("/proc/{gpid}/stat"))
            && let Some(rest) = stat.rsplit_once(") ")
            && rest.1.starts_with('Z')
        {
            dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    if !dead {
        unsafe {
            libc::kill(gpid, libc::SIGKILL);
        }
    }
    assert!(dead, "grandchild {gpid} survived parent SIGKILL");
}

#[cfg(unix)]
async fn assert_pid_reaped(pid: libc::pid_t) {
    let mut dead = false;
    for _ in 0..50 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            dead = true;
            break;
        }
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
            && let Some(rest) = stat.rsplit_once(") ")
            && rest.1.starts_with('Z')
        {
            dead = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !dead {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    assert!(dead, "background descendant {pid} survived normal exit");
}

#[cfg(unix)]
#[tokio::test]
async fn managed_child_normal_exit_reaps_background_descendants_including_pipe_holders() {
    let ws = tempfile::tempdir().unwrap();
    for script in [
        "sleep 30 & echo BG=$!",
        "sleep 30 </dev/null >/dev/null 2>&1 & echo BG=$!",
    ] {
        let spec = test_spec("sh", vec!["-c", script], ws.path().to_owned());
        let child = spawn_managed(&spec).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(2), child.wait_with_output())
            .await
            .expect("wait_with_output stalled on pipe-holding descendant")
            .unwrap();
        assert!(out.status.success(), "{script}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let bg_pid: libc::pid_t = stdout
            .trim()
            .strip_prefix("BG=")
            .expect("missing BG pid")
            .parse()
            .unwrap();
        assert_pid_reaped(bg_pid).await;
    }

    let pid_file = ws.path().join("bg.pid");
    let cmd = format!(
        "sleep 30 </dev/null >/dev/null 2>&1 & printf '%s\\n' \"$!\" > \"{}\"",
        pid_file.display()
    );
    let spec = test_spec("sh", vec!["-c", &cmd], ws.path().to_owned());
    let mut child = spawn_managed(&spec).unwrap();
    let status = tokio::time::timeout(Duration::from_secs(2), child.wait())
        .await
        .expect("wait timed out")
        .unwrap();
    assert!(status.success());
    let bg_pid: libc::pid_t = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_pid_reaped(bg_pid).await;
}
