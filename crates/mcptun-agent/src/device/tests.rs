use super::*;
use mcptun_protocol::Capabilities;

fn config(root: &Path) -> AgentConfig {
    AgentConfig {
        relay_url: "https://relay.example".into(),
        device_name: "fixture".into(),
        device_token: None,
        pair_token: None,
        workspaces: (0..7)
            .map(|index| {
                LocalWorkspaceSpec::new(
                    format!("app{index}"),
                    "project".into(),
                    root.to_owned(),
                    Capabilities::read_only(),
                )
            })
            .collect(),
    }
}

fn engines(device: &Device, config: &AgentConfig) -> HashMap<String, Arc<WorkspaceEngine>> {
    let builder = device.builder();
    config
        .workspaces
        .iter()
        .map(|spec| {
            let engine = device
                .attach_history(&spec.id, builder.open(spec).unwrap())
                .unwrap();
            (spec.id.clone(), Arc::new(engine))
        })
        .collect()
}

#[test]
fn stable_binding_survives_rotation_and_keeps_every_active_mount() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    let home = tmp.path().join("state");
    let mut config = config(&root);
    let mut device = Device::open(&home, &config).unwrap();
    assert!(Device::open(&home, &config).is_err());
    let first = engines(&device, &config);
    device.accept("dev", Some("first"), &first).unwrap();
    let scopes: HashMap<_, _> = first
        .iter()
        .map(|(id, e)| {
            let scope = e.scope_id().to_owned();
            let dir = device.dir.join("scopes").join(&scope);
            fs::write(dir.join("retained"), id).unwrap();
            (id.clone(), scope)
        })
        .collect();
    drop(first);
    drop(device);

    config.relay_url = "wss://RELAY.example:443/".into();
    let mut device = Device::open(&home, &config).unwrap();
    assert_eq!(device.token().as_deref(), Some("first"));
    let resumed = engines(&device, &config);
    assert!(device.accept("other", None, &resumed).is_err());
    device.accept("dev", Some("rotated"), &resumed).unwrap();
    for (id, mount) in &resumed {
        assert_eq!(mount.scope_id(), scopes[id]);
        assert!(
            device
                .dir
                .join("scopes")
                .join(mount.scope_id())
                .join(".mcptun-history")
                .exists()
        );
    }
    drop(resumed);
    drop(device);

    config.workspaces[0].capabilities.edit = true;
    let device = Device::open(&home, &config).unwrap();
    assert_eq!(device.token().as_deref(), Some("rotated"));
    let changed = engines(&device, &config);
    assert_ne!(changed["app0"].scope_id(), scopes["app0"]);
    assert_eq!(changed["app1"].scope_id(), scopes["app1"]);
    drop(changed);
    drop(device);
    config.relay_url = "https://another.example".into();
    assert!(Device::open(&home, &config).unwrap().token().is_none());
}

#[test]
fn identity_is_private_replacement_requires_welcome_and_damaged_state_is_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("state");
    let root = tmp.path().join("work");
    fs::create_dir(&root).unwrap();
    let mut config = config(&root);
    config.workspaces.truncate(1);
    assert!(Device::open(&root.join("inside"), &config).is_err());
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&root, &link).unwrap();
    assert!(Device::open(&link.join("state"), &config).is_err());
    let mut device = Device::open(&home, &config).unwrap();
    let mounts = engines(&device, &config);
    let path = device.dir.join("identity.json");
    assert!(device.accept("id", None, &mounts).is_err());
    assert!(!path.exists());
    device.accept("id", Some("token"), &mounts).unwrap();
    let original = fs::read(&path).unwrap();
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    drop(mounts);
    drop(device);
    config.pair_token = Some("replacement".into());
    let next = Device::open(&home, &config).unwrap();
    assert!(next.token().is_none());
    next.forget_revoked().unwrap();
    drop(next);
    assert_eq!(fs::read(&path).unwrap(), original);
    config.pair_token = None;
    fs::write(&path, "broken").unwrap();
    assert!(Device::open(&home, &config).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "broken");
}
