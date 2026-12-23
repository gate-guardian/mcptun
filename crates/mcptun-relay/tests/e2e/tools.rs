use std::fs;

use serde_json::json;

use super::runtime::invoke;
use super::support::{
    assert_tool_ok, call_tool, extract_version_from_text, mcp_url, mounted_relay, tool_text,
};

#[tokio::test]
async fn read_only_mount_lists_reads_and_searches_over_relay() {
    let rig = mounted_relay().await;
    let url = mcp_url(&rig.public_base, "ro");
    let guide = "run the project tests\n";
    fs::write(rig.ro_dir.0.join("AGENTS.md"), guide).unwrap();
    fs::write(rig.ro_dir.0.join("CLAUDE.md"), "local notes\n").unwrap();
    fs::write(rig.ro_dir.0.join("Cargo.toml"), "[workspace]\n").unwrap();

    let listing = invoke(&rig.client, &url, &rig.ro_token, "find_files", json!({})).await;
    assert_tool_ok(&listing);
    let text = tool_text(&listing);
    assert!(text.contains(&format!("file\t{}\tAGENTS.md", guide.len())));
    assert!(text.contains("file\t28\treadme.md"));
    assert!(text.contains("CLAUDE.md") && text.contains("Cargo.toml"));
    let response = listing.to_string();
    for body in ["run the project tests", "local notes", "ReadOnly Repo"] {
        assert!(!response.contains(body));
    }

    let selected = json!({"files":[{"path":"AGENTS.md"},{"path":"readme.md"}]});
    let read = invoke(&rig.client, &url, &rig.ro_token, "read_files", selected).await;
    assert_tool_ok(&read);
    let body = tool_text(&read);
    assert!(body.contains("1: run the project tests") && body.contains("1: # ReadOnly Repo"));
    assert!(!body.contains("local notes"));
    assert_eq!(
        read["result"]["structuredContent"]["files"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let search = invoke(
        &rig.client,
        &url,
        &rig.ro_token,
        "search",
        json!({"patterns": ["project tests"]}),
    )
    .await;
    assert_tool_ok(&search);
    assert!(tool_text(&search).contains("AGENTS.md:1: run the project tests"));
}

#[tokio::test]
async fn read_write_mount_reads_edits_moves_and_denies_delete() {
    let rig = mounted_relay().await;
    let rw_read = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "read_files",
        json!({ "files": [{ "path": "app.rs" }] }),
    )
    .await;
    assert!(rw_read["result"].get("structuredContent").is_none());
    let rw_read_text = tool_text(&rw_read);
    assert!(rw_read_text.contains("# app.rs (lines 1-1/1, version: "));
    assert!(rw_read_text.contains("1: fn port() -> u16 { 3000 }"));
    let version = extract_version_from_text(rw_read_text);

    let rw_edit_ok = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "change_files",
        json!({
            "edits": [{
                "path": "app.rs",
                "version": version,
                "replacements": [{ "old_string": "3000", "new_string": "4000" }]
            }]
        }),
    )
    .await;
    assert_tool_ok(&rw_edit_ok);
    assert!(rw_edit_ok["result"].get("structuredContent").is_none());
    assert!(tool_text(&rw_edit_ok).contains("## edited app.rs"));
    assert_eq!(
        fs::read_to_string(rig.rw_dir.0.join("app.rs")).unwrap(),
        "fn port() -> u16 { 4000 }\n"
    );
    let updated = extract_version_from_text(tool_text(&rw_edit_ok));
    assert_ne!(updated, version);

    let cached = invoke(
        &rig.client,
        &mcp_url(&rig.public_base, "rw"),
        &rig.rw_token,
        "read_files",
        json!({"files":[{"path":"app.rs","known_version":updated}]}),
    )
    .await;
    assert_tool_ok(&cached);
    assert_eq!(
        cached["result"]["structuredContent"]["files"][0],
        json!({"path":"app.rs","status":"unchanged","version":updated})
    );

    let rw_write_and_move = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "change_files",
        json!({
            "writes": [{ "path": "src/util.rs", "content": "pub fn alpha() {}\n" }]
        }),
    )
    .await;
    assert_tool_ok(&rw_write_and_move);

    let rw_move = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "change_files",
        json!({
            "moves": [{ "from": "src/util.rs", "to": "src/helpers.rs" }]
        }),
    )
    .await;
    assert_tool_ok(&rw_move);
    assert!(rig.rw_dir.0.join("src/helpers.rs").exists());

    // delete requires the delete capability, which "rw" lacks
    let rw_del_denied = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "change_files",
        json!({
            "deletes": [{ "path": "src/helpers.rs", "version": updated }]
        }),
    )
    .await;
    assert_eq!(rw_del_denied["result"]["isError"], true);
}
