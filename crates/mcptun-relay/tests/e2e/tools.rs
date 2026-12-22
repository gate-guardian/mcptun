use std::fs;

use serde_json::json;

use super::runtime::invoke;
use super::support::{
    assert_tool_ok, call_tool, extract_version_from_text, mcp_url, mounted_relay, tool_text,
};

#[tokio::test]
async fn root_listing_and_selected_document_reads_only_require_read() {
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
}

#[tokio::test]
async fn read_files_resumes_disjoint_ranges_with_one_version_on_a_read_only_mount() {
    let rig = mounted_relay().await;
    let path = rig.ro_dir.0.join("parts");
    fs::write(&path, "a\nb\nomitted\nd\ne\nomitted\ng\n").unwrap();
    let url = mcp_url(&rig.public_base, "ro");
    let read = |args| invoke(&rig.client, &url, &rig.ro_token, "read_files", args);
    let page = read(json!({
        "files":[{"path":"parts","ranges":[[7,7],[1,2],[4,5]]}],
        "max_bytes":15
    }))
    .await;
    assert_tool_ok(&page);
    let text = tool_text(&page);
    assert!(text.ends_with("\n1: a\n2: b\n--\n4: d"), "{text}");
    let files = page["result"]["structuredContent"]["files"]
        .as_array()
        .unwrap();
    assert_eq!(files.len(), 1);
    let file = &files[0];
    assert_eq!(file["ranges"], json!([[1, 2], [4, 4]]));
    assert_eq!(file["total_lines"], 7);
    assert_eq!(file["version"], extract_version_from_text(text));
    assert_eq!(file["version"], "0913eaf26eff8d10");
    assert!(!text.contains("sha256"));
    let next = &file["next"];
    assert_eq!(
        next,
        &json!({"path":"parts","ranges":[[5,5],[7,7]],"version":file["version"]})
    );
    let from_text: serde_json::Value =
        serde_json::from_str(text.lines().nth(1).unwrap().strip_prefix("next: ").unwrap()).unwrap();
    assert_eq!(&from_text, next);
    let resume = json!({"files":[next]});
    let tail = read(resume.clone()).await;
    assert_tool_ok(&tail);
    let rest = &tail["result"]["structuredContent"]["files"][0];
    assert_eq!(rest["version"], file["version"]);
    assert_eq!(rest["ranges"], json!([[5, 5], [7, 7]]));
    assert!(rest.get("next").is_none());
    assert!(tool_text(&tail).ends_with("\n5: e\n--\n7: g"));

    // A change outside the requested ranges still invalidates the whole-file version.
    fs::write(path, "a\nb\nchanged\nd\ne\nomitted\ng\n").unwrap();
    let stale = read(resume).await;
    assert_eq!(stale["result"]["isError"], true, "{stale}");
    assert!(tool_text(&stale).contains("does not match"));
}

#[tokio::test]
async fn discovery_browses_ignored_names_but_filters_globs_on_a_read_only_mount() {
    let rig = mounted_relay().await;
    let dir = rig.ro_dir.0.join("project");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir(dir.join("docs")).unwrap();
    fs::write(dir.join(".gitignore"), "generated.rs\n").unwrap();
    fs::write(dir.join("src/generated.rs"), "ignored").unwrap();
    fs::write(dir.join("src/lib.rs"), "ok").unwrap();
    fs::write(dir.join("docs/intro.md"), "intro").unwrap();
    let url = mcp_url(&rig.public_base, "ro");
    let list = invoke(
        &rig.client,
        &url,
        &rig.ro_token,
        "find_files",
        json!({"paths":["project/src","project/docs"],"limit":2}),
    )
    .await;
    assert_tool_ok(&list);
    let next = &list["result"]["structuredContent"]["next"];
    assert_eq!(
        next,
        &json!({
            "paths":["project/src"],"limit":2,"after":{"project/src":"generated.rs"}
        })
    );
    assert_eq!(
        tool_text(&list),
        format!(
            "# project/src (1/2 entries, truncated)\nfile\t7\tproject/src/generated.rs\n# project/docs (1/1 entries)\nfile\t5\tproject/docs/intro.md\nnext: {next}"
        )
    );
    let tail = invoke(&rig.client, &url, &rig.ro_token, "find_files", next.clone()).await;
    assert_tool_ok(&tail);
    assert_eq!(
        tool_text(&tail),
        "# project/src (1/2 entries)\nfile\t2\tproject/src/lib.rs"
    );
    assert!(tail["result"]["structuredContent"].get("next").is_none());
    assert_eq!(
        list["result"]["structuredContent"]["dirs"],
        json!([
            {"path":"project/src","status":"ok","shown":1,"total":2,"truncated":true},
            {"path":"project/docs","status":"ok","shown":1,"total":1,"truncated":false}
        ])
    );
    let found = invoke(
        &rig.client,
        &url,
        &rig.ro_token,
        "find_files",
        json!({"paths":["project"],"globs":["*.rs","!docs/","lib.*","generated.rs"]}),
    )
    .await;
    assert_tool_ok(&found);
    let facts = &found["result"]["structuredContent"];
    assert_eq!(facts["truncated"], false);
    assert_eq!(facts["glob_counts"], json!([1, null, 1, 0]));
    assert_eq!(
        tool_text(&found),
        concat!(
            "# project (1 entries)\n# shown entries by glob: [1,null,1,0]",
            "\nfile\t2\tproject/src/lib.rs\t[0,2]"
        )
    );
}

#[tokio::test]
async fn discovery_resumes_filtered_paths_from_the_text_next_on_a_read_only_mount() {
    let rig = mounted_relay().await;
    let dir = rig.ro_dir.0.join("project");
    fs::create_dir_all(dir.join("src")).unwrap();
    for path in ["a.rs", "b.rs", "src/lib.rs", "src/main.rs"] {
        fs::write(dir.join(path), "x").unwrap();
    }
    let url = mcp_url(&rig.public_base, "ro");
    let find = |args| invoke(&rig.client, &url, &rig.ro_token, "find_files", args);
    let args = json!({"paths":["project"],"globs":["*.rs","!b.rs","lib.*"],
        "max_depth":2,"limit":2});
    let page = find(args.clone()).await;
    assert_tool_ok(&page);
    let text = tool_text(&page);
    let (body, line) = text.rsplit_once("\nnext: ").unwrap();
    assert!(body.ends_with("\nfile\t1\tproject/a.rs\t[0]\nfile\t1\tproject/src/lib.rs\t[0,2]"));
    let next: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(next, page["result"]["structuredContent"]["next"]);
    let mut expected = args;
    expected["after"] = json!({"project":"src/lib.rs"});
    assert_eq!(next, expected);
    let tail = find(next).await;
    assert_tool_ok(&tail);
    let facts = &tail["result"]["structuredContent"];
    assert_eq!(facts["glob_counts"], json!([1, null, 0]));
    assert_eq!(facts["truncated"], false);
    assert!(facts.get("next").is_none());
    assert!(tool_text(&tail).ends_with("\nfile\t1\tproject/src/main.rs\t[0]"));
}

#[tokio::test]
async fn search_attributes_overlaps_and_late_matches_on_a_read_only_mount() {
    let rig = mounted_relay().await;
    fs::write(rig.ro_dir.0.join("symbols"), "FileVersion\nToolError\n").unwrap();
    let url = mcp_url(&rig.public_base, "ro");
    let search = |action: &str| {
        invoke(
            &rig.client,
            &url,
            &rig.ro_token,
            "search",
            json!({
                "paths":["symbols"], "patterns":["FileVersion","Version","ToolError","missing"],
                "output":action
            }),
        )
    };
    for (action, unit, rows) in [
        (
            "text",
            "lines",
            "symbols:1 [0,1]: FileVersion\nsymbols:2 [2]: ToolError",
        ),
        ("files", "files", "symbols [0,1,2]"),
        ("count", "lines", "symbols: 2 [0=1,1=1,2=1]"),
    ] {
        let reply = search(action).await;
        assert_tool_ok(&reply);
        let text = tool_text(&reply);
        let summary = &reply["result"]["structuredContent"];
        assert_eq!(summary["pattern_unit"], unit);
        assert_eq!(summary["pattern_counts"], json!([1, 1, 1, 0]));
        assert_eq!(summary["truncated"], false);
        assert!(summary.get("skipped").is_none());
        assert!(
            text.ends_with(&format!("\n# shown {unit} by pattern: [1,1,1,0]\n{rows}")),
            "{text}"
        );
    }
}

#[tokio::test]
async fn search_requires_explicit_regex_and_reports_the_invalid_pattern() {
    let rig = mounted_relay().await;
    fs::write(rig.ro_dir.0.join("code"), "fn alpha()\nfn   beta()\n").unwrap();
    let url = mcp_url(&rig.public_base, "ro");
    let search = |args| invoke(&rig.client, &url, &rig.ro_token, "search", args);
    let mut args = json!({"patterns":[r"fn\s+\w+", "alpha()"], "paths":["code"]});
    let literal = search(args.clone()).await;
    assert_tool_ok(&literal);
    assert_eq!(
        literal["result"]["structuredContent"]["pattern_counts"],
        json!([0, 1])
    );
    args["mode"] = json!("regex");
    let regex = search(args.clone()).await;
    assert_tool_ok(&regex);
    assert_eq!(
        regex["result"]["structuredContent"]["pattern_counts"],
        json!([2, 1])
    );
    args["patterns"][1] = json!("abc[");
    let rejected = search(args).await;
    assert_eq!(rejected["result"]["isError"], true, "{rejected}");
    let message = tool_text(&rejected);
    assert!(
        message.contains("patterns[1] at line 1, column 4"),
        "{message}"
    );
    assert!(!message.contains("fn alpha"), "{message}");
}

#[tokio::test]
async fn search_distinguishes_skips_from_truncation_on_a_read_only_mount() {
    let rig = mounted_relay().await;
    let dir = rig.ro_dir.0.join("coverage");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("a"), b"missing\0").unwrap();
    fs::File::create(dir.join("b"))
        .unwrap()
        .set_len(4 * 1024 * 1024 + 1)
        .unwrap();
    fs::write(dir.join("c"), "hit\nhit\n").unwrap();
    fs::write(dir.join("d"), b"missing\0").unwrap();
    let url = mcp_url(&rig.public_base, "ro");
    for (pattern, truncated, binary, header) in [
        (
            "missing",
            false,
            2,
            "# search (0 matches, 1 files searched)",
        ),
        (
            "hit",
            true,
            1,
            "# search (1 matches, 1 files searched, truncated)",
        ),
    ] {
        let reply = invoke(
            &rig.client,
            &url,
            &rig.ro_token,
            "search",
            json!({"paths":["coverage"], "patterns":[pattern], "limit":1}),
        )
        .await;
        assert_tool_ok(&reply);
        let summary = &reply["result"]["structuredContent"];
        assert_eq!(summary["truncated"], truncated);
        assert_eq!(
            summary["skipped"],
            json!({"binary":binary,"oversized":1,"unreadable":0})
        );
        let mut expected = format!("{header}\n# skipped: {binary} binary, 1 oversized");
        if truncated {
            let next = &summary["next"];
            expected.push_str(&format!("\ncoverage/c:1: hit\nnext: {next}"));
            let tail = invoke(&rig.client, &url, &rig.ro_token, "search", next.clone()).await;
            assert_tool_ok(&tail);
            assert!(tool_text(&tail).ends_with("coverage/c:2: hit"));
            assert_eq!(tail["result"]["structuredContent"]["truncated"], false);
        }
        assert_eq!(tool_text(&reply), expected);
    }
}

#[tokio::test]
async fn read_and_edit_uses_compact_text_and_versions() {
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
    assert_eq!(
        tool_text(&cached),
        format!("# app.rs (unchanged, version: {updated})")
    );
}

#[tokio::test]
async fn edited_files_are_discoverable_and_movable_but_not_deletable() {
    let rig = mounted_relay().await;
    let rw_write_new = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "change_files",
        json!({
            "writes": [{
                "path": "src/util.rs",
                "content": "pub fn a() {}\npub fn b() {}\n"
            }]
        }),
    )
    .await;
    assert_tool_ok(&rw_write_new);
    let util_version = extract_version_from_text(tool_text(&rw_write_new));

    let rw_multi_edit = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "change_files",
        json!({
            "edits": [{
                "path": "src/util.rs",
                "version": util_version,
                "replacements": [
                    { "old_string": "fn a()", "new_string": "fn alpha()" },
                    { "old_string": "fn b()", "new_string": "fn beta()" }
                ]
            }]
        }),
    )
    .await;
    assert_tool_ok(&rw_multi_edit);
    assert_eq!(
        fs::read_to_string(rig.rw_dir.0.join("src/util.rs")).unwrap(),
        "pub fn alpha() {}\npub fn beta() {}\n"
    );

    let rw_find = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "find_files",
        json!({ "globs": ["*.rs"] }),
    )
    .await;
    assert_tool_ok(&rw_find);
    let find_text = tool_text(&rw_find);
    assert!(find_text.contains("# . (2 entries)"));
    assert!(find_text.contains("app.rs"));
    assert!(find_text.contains("src/util.rs"));

    let rw_search_ctx = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "search",
        json!({ "patterns": ["fn alpha"], "context_lines": 1 }),
    )
    .await;
    assert_tool_ok(&rw_search_ctx);
    let ctx_text = tool_text(&rw_search_ctx);
    assert!(ctx_text.contains("src/util.rs:1: pub fn alpha() {}"));
    assert!(ctx_text.contains("src/util.rs-2- pub fn beta() {}"));

    let rw_search_files = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "search",
        json!({ "patterns": ["fn alpha", "fn beta"], "output": "files" }),
    )
    .await;
    assert_tool_ok(&rw_search_files);
    let sf_text = tool_text(&rw_search_files);
    assert!(sf_text.contains("# search (1 files matched"));
    assert!(sf_text.ends_with("\n# shown files by pattern: [1,1]\nsrc/util.rs [0,1]"));
    assert_eq!(sf_text.matches("src/util.rs").count(), 1);

    let rw_batch_read = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "read_files",
        json!({
            "files": [
                { "path": "app.rs" },
                { "path": "src/util.rs" }
            ]
        }),
    )
    .await;
    assert_tool_ok(&rw_batch_read);
    let batch_text = tool_text(&rw_batch_read);
    assert!(batch_text.contains("# read_files (2 files"));
    assert!(batch_text.contains("## app.rs (lines 1-1"));
    assert!(batch_text.contains("## src/util.rs (lines 1-2"));

    let rw_move = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "change_files",
        json!({
            "moves": [{
                "from": "src/util.rs",
                "to": "src/helpers.rs"
            }]
        }),
    )
    .await;
    assert_tool_ok(&rw_move);
    assert!(rig.rw_dir.0.join("src/helpers.rs").exists());

    // delete kind requires the delete capability, which "rw" lacks
    let rwd_del_version = {
        let r = call_tool(
            &rig.client,
            &rig.public_base,
            "rw",
            &rig.rw_token,
            "read_files",
            json!({ "files": [{ "path": "src/helpers.rs" }] }),
        )
        .await;
        extract_version_from_text(tool_text(&r))
    };
    let rw_del_denied = call_tool(
        &rig.client,
        &rig.public_base,
        "rw",
        &rig.rw_token,
        "change_files",
        json!({
            "deletes": [{
                "path": "src/helpers.rs",
                "version": rwd_del_version
            }]
        }),
    )
    .await;
    assert_eq!(rw_del_denied["result"]["isError"], true);
}
