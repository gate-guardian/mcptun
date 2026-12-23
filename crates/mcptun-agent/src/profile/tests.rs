use super::*;
use mcptun_protocol::{ToolErrorCode, ToolOutcome};
use mcptun_runtime::process::spawn_managed;
use serde_json::json;

fn fixture() -> (tempfile::TempDir, PathBuf, String) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("work");
    fs::create_dir(&root).unwrap();
    let secret = tmp.path().join("api.key");
    fs::write(&secret, "test-secret-v1\n").unwrap();
    let path = tmp.path().join("mounts.toml");
    let text = format!(
        r#"
        [profiles.dev]
        capabilities = ["read", "edit"]
        agents = ["coder"]
        mcp = ["issues", "browser"]
        [profiles.external]
        capabilities = []
        mcp = ["issues"]
        [profiles.review]
        [mounts.dev]
        name = "Development"
        path = {root:?}
        profile = "dev"
        [mounts.external]
        path = {root:?}
        profile = "external"
        [mounts.review]
        path = {root:?}
        profile = "review"
        [mcp.issues]
        lifecycle = "shared"
        command = "env"
        env = {{ BUILD = "dev", EDITOR = "vim" }}
        secrets = {{ API_KEY = {{file = {secret:?}}} }}
        tools = ["get_issue", "list_issues"]
        [mcp.browser]
        lifecycle = "session"
        url = "http://LOCALHOST:80/mcp"
        bearer = {{file = {secret:?}}}
        tools = ["*"]
        [agents.coder]
        adapter = "acp"
        command = "env"
        workspaces = ["current", "worktree"]
        "#
    );
    fs::write(&path, &text).unwrap();
    (tmp, path, text)
}

#[test]
fn identity_tracks_effective_launch_and_secrets_independently_of_grant_sets() {
    let (tmp, path, text) = fixture();
    let builder = MountBuilder::default();
    let original = load_mounts(&path, &[]).unwrap();
    let initial = builder.grants(&original[0]).unwrap();
    assert_eq!(
        initial.mcp["issues"],
        builder.grants(&original[1]).unwrap().mcp["issues"]
    );
    assert!(initial.mcp["browser"].allows("future_tool"));
    assert!(!initial.mcp["issues"].allows("future_tool"));
    assert_ne!(
        MountBuilder::default().grants(&original[0]).unwrap(),
        initial
    );
    let reload = |input: &str| {
        fs::write(&path, input).unwrap();
        builder
            .grants(&load_mounts(&path, &["dev".into()]).unwrap()[0])
            .unwrap()
    };
    let equivalent = text
        .replace("Development", "Renamed")
        .replace("LOCALHOST:80", "localhost")
        .replace(
            "BUILD = \"dev\", EDITOR = \"vim\"",
            "EDITOR = \"vim\", BUILD = \"dev\"",
        );
    assert_eq!(initial, reload(&equivalent));
    let narrowed = reload(
        &text
            .replace(", \"list_issues\"", "")
            .replace(", \"worktree\"", ""),
    );
    assert!(!narrowed.expands(&initial));
    assert!(initial.expands(&narrowed));
    for changed in [
        text.replace("LOCALHOST:80", "localhost:8080"),
        text.replace("shared", "session"),
        text.replace("\"vim\"", "\"other\""),
        text.replace(
            "command = \"env\"",
            "command = \"env\"\nargs = [\"--version\"]",
        ),
        text.replace("adapter = \"acp\"", "adapter = \"acp\"\nreal_home = true"),
    ] {
        assert!(reload(&changed).expands(&initial));
    }
    fs::write(tmp.path().join("api.key"), "test-secret-v2").unwrap();
    assert_eq!(initial, builder.grants(&original[0]).unwrap());
    let rotated = reload(&text);
    assert!(rotated.expands(&initial));
    assert_ne!(rotated.mcp["issues"], initial.mcp["issues"]);
    assert_ne!(rotated.mcp["browser"], initial.mcp["browser"]);
    assert_eq!(rotated.agents, initial.agents);
    let wire = serde_json::to_string(&rotated).unwrap();
    for local in ["test-secret", "api.key", "localhost", "EDITOR", "API_KEY"] {
        assert!(!wire.contains(local));
    }
}

#[tokio::test]
async fn jobs_and_persistent_shells_belong_to_one_mount_even_with_identical_permissions() {
    let (tmp, path, _) = fixture();
    let root = tmp.path().join("work");
    fs::write(
        &path,
        format!(
            r#"
        [profiles.shell]
        capabilities = ["read", "exec"]
        [mounts.first]
        path = {root:?}
        profile = "shell"
        [mounts.second]
        path = {root:?}
        profile = "shell"
    "#
        ),
    )
    .unwrap();
    let specs = load_mounts(&path, &[]).unwrap();
    let builder = MountBuilder::default();
    let first = Arc::new(builder.open(&specs[0]).unwrap());
    let second = Arc::new(builder.open(&specs[1]).unwrap());
    if !first.capabilities().exec {
        if matches!(
            std::env::var("MCPTUN_REQUIRE_SANDBOX")
                .ok()
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("1" | "true")
        ) {
            panic!("sandbox required by MCPTUN_REQUIRE_SANDBOX (profile shell isolation)");
        }
        eprintln!("skipping profile shell isolation (no execution backend)");
        return;
    }
    assert!(second.capabilities().exec);
    let started = first.call("shell", json!({"action":"start"})).await;
    let ToolOutcome::Report { structured, .. } = started else {
        panic!("{started:?}")
    };
    let id = structured["session_id"].as_str().unwrap();
    let command = json!({"action":"exec","session_id":id,"command":"printf hello"});
    let ran = first.call("shell", command.clone()).await;
    let ToolOutcome::Report {
        structured,
        is_error: false,
        ..
    } = ran
    else {
        panic!("{ran:?}")
    };
    let job = json!({"action":"observe","targets":[{"job_id":structured["job_id"]}]});
    assert!(
        first
            .call("jobs", job.clone())
            .await
            .first_text()
            .unwrap()
            .contains("hello")
    );
    for (tool, args, detail) in [
        ("jobs", job, "unknown job"),
        ("shell", command, "unknown session"),
    ] {
        let denied = second.call(tool, args).await;
        assert!(
            matches!(denied, ToolOutcome::Rejected {
            status:ToolErrorCode::InvalidInput, ref message
        } if message.contains(detail)),
            "{denied:?}"
        );
    }
    first.stop();
    first.drain().await;
}

#[tokio::test]
async fn independent_mounts_expose_only_authorized_actions_and_isolate_process_environments() {
    let (tmp, path, _) = fixture();
    let specs = load_mounts(&path, &[]).unwrap();
    let builder = MountBuilder::default();
    let dev = builder.open(&specs[0]).unwrap();
    let external = Arc::new(builder.open(&specs[1]).unwrap());
    let review = builder.open(&specs[2]).unwrap();
    assert_eq!(review.capabilities(), Capabilities::read_only());
    assert_eq!(dev.root_path(), external.root_path());
    assert_ne!(dev.scope_id(), external.scope_id());
    assert_eq!(external.capabilities().mode_label(), "none");
    let tools = external.tools();
    assert_eq!(
        tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
        ["read_files", "search", "jobs", "mcp"]
    );
    assert!(dev.tools().iter().any(|t| t.name == "change_files"));
    assert!(dev.tools().iter().any(|t| t.name == "subagent"));
    assert!(!review.tools().iter().any(|t| t.name == "subagent"));
    assert!(!dev.tools().iter().any(|t| t.name == "run_command"));
    for action in [
        json!({"action":"start","steps":[]}),
        json!({"action":"parallel","calls":[]}),
    ] {
        assert!(matches!(
            external.call("jobs", action).await,
            ToolOutcome::Rejected {
                status: ToolErrorCode::InvalidInput,
                ..
            }
        ));
    }
    for action in [
        json!({"action":"list"}),
        json!({"action":"recover","request_key":"k"}),
    ] {
        assert!(matches!(
            external.call("jobs", action).await,
            ToolOutcome::Report {
                is_error: false,
                ..
            }
        ));
    }
    let run = |command: &Command| {
        let spec = command.process(tmp.path());
        assert!(!format!("{spec:?}").contains("test-secret"));
        spawn_managed(&spec).unwrap().wait_with_output()
    };
    let Target::Stdio(command) = &specs[0].services["issues"].target else {
        panic!()
    };
    let issues = run(command).await.unwrap();
    let coder = run(&specs[0].presets["coder"].command).await.unwrap();
    assert!(
        String::from_utf8(issues.stdout)
            .unwrap()
            .contains("API_KEY=test-secret-v1")
    );
    assert!(
        !String::from_utf8(coder.stdout)
            .unwrap()
            .contains("test-secret")
    );
}

#[test]
fn invalid_configuration_is_rejected_without_echoing_local_values() {
    let (tmp, path, text) = fixture();
    for (index, invalid) in [
        text.replace("capabilities = []", "capabilities = [\"net\"]"),
        text.replace("capabilities = []", "capabilities = [\"root\"]"),
        text.replace("profile = \"dev\"", "profile = \"missing\""),
        text.replace("mcp = [\"issues\"]", "mcp = [\"missing\"]"),
        text.replace("[\"*\"]", "[\"*\", \"foo\"]"),
        text.replace("[\"current\", \"worktree\"]", "[]"),
        text.replace("adapter = \"acp\"", "adapter = \"unknown\""),
        text.replace(
            "adapter = \"acp\"",
            "adapter = \"acp\"\nextra = \"private-test-value\"",
        ),
        text.replace("http://", "http://user:private-test-value@"),
        text.replace("http://", "file://"),
        text.replace(
            "lifecycle = \"session\"",
            "lifecycle = \"session\"\ncommand = \"env\"",
        ),
        text.replace("API_KEY", "MCPTUN_PAIR_TOKEN"),
        text.replace("BUILD =", "PATH ="),
        text.replace("api.key", "work/secret"),
        text.replace("api.key", "relay-admin.token"),
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(tmp.path().join("work/secret"), "private-test-value").unwrap();
        fs::write(tmp.path().join("relay-admin.token"), "private-test-value").unwrap();
        fs::write(&path, invalid).unwrap();
        let result = load_mounts(&path, &[]).and_then(|specs| {
            for spec in specs {
                MountBuilder::default().open(&spec)?;
            }
            Ok(())
        });
        let Err(err) = result else {
            panic!("invalid configuration case {index} was accepted")
        };
        assert!(!format!("{err:#}").contains("private-test-value"));
    }
    let inside = tmp.path().join("work/mounts.toml");
    fs::write(&inside, &text).unwrap();
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&inside, &path).unwrap();
    assert!(load_mounts(&path, &[]).is_err());
    fs::remove_file(&path).unwrap();
    fs::write(&path, text).unwrap();
    fs::remove_file(tmp.path().join("api.key")).unwrap();
    assert!(load_mounts(&path, &[]).is_err());
    assert_eq!(load_mounts(&path, &["review".into()]).unwrap().len(), 1);
    assert!(load_mounts(&path, &["unknown".into()]).is_err());
    assert!(load_mounts(&path, &["review".into(), "review".into()]).is_err());
}

#[test]
fn registry_overrides_are_mount_local_and_require_a_network_grant() {
    let (_tmp, path, text) = fixture();
    let open = |grant: &str, host: &str| {
        let profile = format!(
            r#"[profiles.review]
        capabilities = [{grant}]
        registry_hosts = ["{host}"]"#
        );
        fs::write(&path, text.replace("[profiles.review]", &profile)).unwrap();
        let specs = load_mounts(&path, &["review".into()]).unwrap();
        MountBuilder::default().open(&specs[0])
    };
    assert!(open(r#""exec""#, "services.gradle.org").is_err());
    assert!(open(r#""exec","net""#, "*.gradle.org").is_err());
    assert!(open(r#""exec","net""#, "services.gradle.org").is_ok());
}

#[test]
fn full_access_requires_explicit_unrestricted_profile() {
    let (_tmp, path, text) = fixture();
    let profile = text.replace(
        "[profiles.review]",
        "[profiles.review]\nmode = \"full-access\"",
    );
    fs::write(&path, &profile).unwrap();
    let mut spec = load_mounts(&path, &["review".into()]).unwrap().remove(0);
    let engine = MountBuilder::default().open(&spec).unwrap();
    assert_eq!(engine.capabilities(), Capabilities::full_access());
    spec.review_access = true;
    assert!(MountBuilder::default().open(&spec).is_err());
    fs::write(
        &path,
        profile.replace(
            "[profiles.review]",
            "[profiles.review]\ncapabilities = [\"read\"]",
        ),
    )
    .unwrap();
    assert!(load_mounts(&path, &["review".into()]).is_err());
}
