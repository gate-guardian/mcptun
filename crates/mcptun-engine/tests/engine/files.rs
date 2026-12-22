use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::Arc;

use mcptun_engine::Mount;
use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::{Value, json};

use super::support::{TempDir, call_err, call_ok, read_version};

async fn discovery_page(engine: &Arc<Mount>, args: Value) -> (String, Option<Value>) {
    let result = engine.call("find_files", args).await;
    let ToolOutcome::Report {
        ref structured,
        is_error: false,
        ..
    } = result
    else {
        panic!("unexpected find_files outcome: {result:?}");
    };
    let text = result.first_text().unwrap();
    assert!(text.len() <= 64 * 1024);
    let (body, next) = match text.rsplit_once("\nnext: ") {
        Some((body, next)) => (body, Some(serde_json::from_str(next).unwrap())),
        None => (text, None),
    };
    assert_eq!(structured.get("next"), next.as_ref());
    assert_eq!(structured["truncated"], next.is_some());
    (body.to_owned(), next)
}

#[tokio::test]
async fn boundary_blocks_traversal_absolute_and_external_symlinks() {
    let ws = TempDir::new("ws");
    let outside = TempDir::new("outside");
    fs::write(outside.0.join("secret.txt"), "top-secret").unwrap();
    fs::write(ws.0.join("hello.txt"), "line1\nline2\n").unwrap();
    symlink(outside.0.join("secret.txt"), ws.0.join("escape_link.txt")).unwrap();
    symlink(ws.0.join("hello.txt"), ws.0.join("internal_link.txt")).unwrap();

    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());

    for path in ["../outside/secret.txt", "/etc/passwd", "escape_link.txt"] {
        call_err(
            &engine,
            "read_files",
            json!({"files":[{"path":path}]}),
            ToolErrorCode::PermissionDenied,
        )
        .await;
    }

    let int = call_ok(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "internal_link.txt" }] }),
    )
    .await;
    assert!(int.contains("1: line1"), "text={int}");
}

#[tokio::test]
async fn list_read_and_search_respect_limits_and_gitignore() {
    let ws = TempDir::new("search");
    fs::write(ws.0.join(".gitignore"), "ignored.log\n").unwrap();
    fs::write(ws.0.join("ignored.log"), "needle_token\n").unwrap();
    fs::write(ws.0.join("binary.bin"), b"\x00\x01needle_token\x02").unwrap();
    fs::create_dir_all(ws.0.join("src")).unwrap();
    fs::write(
        ws.0.join("src/main.rs"),
        "fn main() {\n    println!(\"needle_token\");\n}\n",
    )
    .unwrap();

    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());

    let list = call_ok(&engine, "find_files", json!({})).await;
    assert!(list.contains("dir\t-\tsrc/"), "list={list}");
    assert!(list.contains("file\t"), "list={list}");
    assert!(list.contains("\t.gitignore"), "list={list}");

    let read = call_ok(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "src/main.rs", "ranges": [[2, 2]] }] }),
    )
    .await;
    assert!(
        read.contains("2:     println!(\"needle_token\");"),
        "read={read}"
    );

    let search = call_ok(
        &engine,
        "search",
        json!({ "patterns": ["needle_token", "fn main"] }),
    )
    .await;
    assert!(search.contains("src/main.rs:1 [1]:"), "search={search}");
    assert!(search.contains("src/main.rs:2 [0]:"), "search={search}");
    assert!(!search.contains("ignored.log"), "search={search}");
    assert!(!search.contains("binary.bin"), "search={search}");
}

#[tokio::test]
async fn find_files_shares_entries_in_input_order_and_keeps_item_errors() {
    let ws = TempDir::new("list-batch");
    for dir in ["src", "docs", "empty"] {
        fs::create_dir(ws.0.join(dir)).unwrap();
    }
    for path in ["src/c", "src/a", "src/b", "docs/intro"] {
        fs::write(ws.0.join(path), "x").unwrap();
    }
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    let result = engine
        .call(
            "find_files",
            json!({
                "paths":["src","missing","docs","empty"], "limit":3
            }),
        )
        .await;
    let ToolOutcome::Report {
        ref structured,
        is_error: false,
        ..
    } = result
    else {
        panic!("unexpected find_files outcome: {result:?}");
    };
    let dirs = &structured["dirs"];
    assert_eq!(
        dirs[0],
        json!({"path":"src","status":"ok","shown":2,"total":3,"truncated":true})
    );
    assert_eq!(dirs[1]["path"], "missing");
    assert_eq!(dirs[1]["status"], "error");
    assert!(dirs[1]["error"].as_str().unwrap().contains("missing"));
    assert_eq!(
        dirs[2],
        json!({"path":"docs","status":"ok","shown":1,"total":1,"truncated":false})
    );
    assert_eq!(
        dirs[3],
        json!({"path":"empty","status":"ok","shown":0,"total":0,"truncated":false})
    );
    let text = result.first_text().unwrap();
    assert!(
        text.starts_with(
            "# src (2/3 entries, truncated)\nfile\t1\tsrc/a\nfile\t1\tsrc/b\n# missing (error)"
        ),
        "{text}"
    );
    let next = json!({"paths":["src"],"after":{"src":"b"},"limit":3});
    assert_eq!(structured["next"], next);
    assert!(
        text.ends_with(&format!(
            "\n# docs (1/1 entries)\nfile\t1\tdocs/intro\n# empty (0/0 entries)\nnext: {next}"
        )),
        "{text}"
    );
    assert_eq!(
        call_ok(&engine, "find_files", next).await,
        "# src (1/3 entries)\nfile\t1\tsrc/c"
    );

    let page = call_ok(
        &engine,
        "find_files",
        json!({"paths":["docs","src"],"limit":1}),
    )
    .await;
    assert_eq!(
        page,
        format!(
            "# docs (1/1 entries)\nfile\t1\tdocs/intro\n# src (0/3 entries, truncated)\nnext: {}",
            json!({"paths":["src"],"limit":1})
        )
    );
    call_err(
        &engine,
        "find_files",
        json!({"paths":["missing"]}),
        ToolErrorCode::InvalidInput,
    )
    .await;
}

#[tokio::test]
async fn find_files_continues_the_round_when_the_page_is_smaller_than_the_batch() {
    let ws = TempDir::new("list-round");
    for dir in ["src", "tests", "docs"] {
        fs::create_dir(ws.0.join(dir)).unwrap();
        for name in ["a", "b"] {
            fs::write(ws.0.join(dir).join(name), "").unwrap();
        }
    }
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    let mut next = Some(json!({"paths":["src","tests","docs"],"limit":1}));
    for name in ["a", "b"] {
        for dir in ["src", "tests", "docs"] {
            let (body, resume) = discovery_page(&engine, next.unwrap()).await;
            assert_eq!(body.matches("file\t").count(), 1);
            assert!(body.starts_with(&format!("# {dir} (1/2 entries")), "{body}");
            assert_eq!(
                body.lines().nth(1).unwrap(),
                format!("file\t0\t{dir}/{name}")
            );
            if dir == "tests" && name == "a" {
                assert_eq!(
                    resume,
                    Some(json!({
                        "paths":["docs","src","tests"],"limit":1,"after":{"src":"a","tests":"a"}
                    }))
                );
            }
            next = resume;
        }
    }
    assert!(next.is_none());
}

#[tokio::test]
async fn find_files_resumes_in_component_order_including_children_of_a_directory_cursor() {
    let ws = TempDir::new("find-order");
    for dir in ["tree/a/deeper", "tree/a0", "tree/skip"] {
        fs::create_dir_all(ws.0.join(dir)).unwrap();
    }
    for path in [
        "a/lib.rs",
        "a/deeper/hidden.rs",
        "a.txt",
        "a0/z.rs",
        "skip/ignore.rs",
    ] {
        fs::write(ws.0.join("tree").join(path), "x").unwrap();
    }
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    let mut query = json!({"paths":["tree"],"globs":["*","!skip/","*.rs"],
        "max_depth":2,"limit":1});
    let mut next = Some(query.clone());
    for (key, row) in [
        ("a", "dir\t-\ttree/a/\t[0]"),
        ("a/deeper", "dir\t-\ttree/a/deeper/\t[0]"),
        ("a/lib.rs", "file\t1\ttree/a/lib.rs\t[0,2]"),
        ("a.txt", "file\t1\ttree/a.txt\t[0]"),
        ("a0", "dir\t-\ttree/a0/\t[0]"),
        ("a0/z.rs", "file\t1\ttree/a0/z.rs\t[0,2]"),
    ] {
        let (body, resume) = discovery_page(&engine, next.unwrap()).await;
        assert_eq!(body.lines().last().unwrap(), row);
        assert_eq!(body.lines().count(), 3);
        let counts = if key.ends_with(".rs") {
            "[1,null,1]"
        } else {
            "[1,null,0]"
        };
        assert!(
            body.contains(&format!("# shown entries by glob: {counts}")),
            "{body}"
        );
        if key != "a0/z.rs" {
            query["after"] = json!({"tree":key});
            assert_eq!(resume.as_ref(), Some(&query));
        }
        next = resume;
    }
    assert!(next.is_none());
}

#[tokio::test]
async fn discovery_resumes_from_a_deleted_key_on_a_fresh_engine() {
    for args in [json!({"limit":1}), json!({"max_depth":2,"limit":1})] {
        let ws = TempDir::new("discovery-live");
        for name in ["b", "d"] {
            fs::write(ws.0.join(name), "x").unwrap();
        }
        let open = || Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
        let (body, next) = discovery_page(&open(), args).await;
        assert!(body.ends_with("\nfile\t1\tb"));
        fs::remove_file(ws.0.join("b")).unwrap();
        for name in ["a", "c"] {
            fs::write(ws.0.join(name), "x").unwrap();
        }
        let engine = open();
        let (body, next) = discovery_page(&engine, next.unwrap()).await;
        assert!(body.ends_with("\nfile\t1\tc"), "{body}");
        let (body, next) = discovery_page(&engine, next.unwrap()).await;
        assert!(body.ends_with("\nfile\t1\td"), "{body}");
        assert!(next.is_none());
    }
}

#[tokio::test]
async fn discovery_preserves_raw_name_order_across_escaped_and_non_utf8_keys() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let ws = TempDir::new("discovery-bytes");
    for (i, name) in [
        b"a\"b".as_slice(),
        b"b\nnext: {}",
        b"~name",
        b"\xfe",
        b"\xff",
    ]
    .iter()
    .enumerate()
    {
        fs::write(ws.0.join(OsStr::from_bytes(name)), vec![b'x'; i]).unwrap();
    }
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    for args in [json!({"limit":1}), json!({"max_depth":2,"limit":1})] {
        let mut next = Some(args);
        for i in 0..5 {
            let (body, resume) = discovery_page(&engine, next.unwrap()).await;
            assert!(body.contains(&format!("\nfile\t{i}\t")), "{body}");
            assert_eq!(body.lines().count(), 2, "{body}");
            next = resume;
        }
        assert!(next.is_none());
    }
}

#[tokio::test]
async fn discovery_reports_how_to_shrink_a_continuation_that_cannot_fit() {
    let ws = TempDir::new("discovery-continuation-limit");
    fs::write(ws.0.join("a"), "").unwrap();
    fs::write(ws.0.join("b"), "").unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    for (args, hint) in [
        (
            json!({"paths":["./".repeat(11_000)],"limit":1}),
            "split paths",
        ),
        (
            json!({"globs":[format!("*{}", " ".repeat(65_536))],"limit":1}),
            "split globs",
        ),
    ] {
        let message = call_err(&engine, "find_files", args, ToolErrorCode::InvalidInput).await;
        assert!(
            message.contains("64 KiB") && message.contains(hint),
            "{message}"
        );
    }
}

#[tokio::test]
async fn discovery_rejects_invalid_batches_legacy_fields_and_escapes() {
    let ws = TempDir::new("discovery-input");
    let outside = TempDir::new("discovery-outside");
    fs::create_dir(ws.0.join("src")).unwrap();
    symlink("src", ws.0.join("alias")).unwrap();
    symlink(&outside.0, ws.0.join("outside")).unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    call_err(&engine, "list_dirs", json!({}), ToolErrorCode::InvalidInput).await;
    for (args, field) in [
        (json!({"path":"src"}), "path"),
        (json!({"paths":[]}), "paths"),
        (json!({"paths":["src",""]}), "paths[1]"),
        (json!({"paths":["src","alias"]}), "duplicates paths[0]"),
        (json!({"paths":vec![".";21]}), "paths"),
        (json!({"paths":["src"],"after":{"other":"foo"}}), "after"),
        (json!({"paths":["src"],"after":{"src":"a/b"}}), "after"),
        (json!({"after":{".":".."}}), "after"),
        (json!({"after":{".":""}}), "after"),
        (json!({"include_dirs":true}), "include_dirs"),
        (json!({"max_entries":1}), "max_entries"),
        (json!({"max_results":1}), "max_results"),
        (json!({"glob":"*.rs"}), "glob"),
        (json!({"globs":null}), "globs"),
        (json!({"globs":[]}), "globs"),
        (json!({"globs":"*.rs"}), "globs"),
        (json!({"globs":vec!["*";33]}), "globs"),
        (json!({"globs":["*.rs",""]}), "globs[1]"),
        (json!({"globs":["*.rs","["]}), "globs[1]"),
        (json!({"globs":["*.rs","!["]}), "globs[1]"),
        (json!({"globs":["*.rs","!"]}), "globs[1]"),
        (json!({"after":"../file"}), "after"),
        (json!({"after":{".":"~?"}}), "after"),
        (json!({"max_depth":0}), "max_depth"),
        (json!({"max_depth":21}), "max_depth"),
        (json!({"limit":0}), "limit"),
        (json!({"limit":1001}), "limit"),
    ] {
        let message = call_err(&engine, "find_files", args, ToolErrorCode::InvalidInput).await;
        assert!(message.contains(field), "{message}");
    }
    for path in ["outside", "..", "/"] {
        call_err(
            &engine,
            "find_files",
            json!({"paths":["src",path]}),
            ToolErrorCode::PermissionDenied,
        )
        .await;
        call_err(
            &engine,
            "find_files",
            json!({"paths":[path],"max_depth":2}),
            ToolErrorCode::PermissionDenied,
        )
        .await;
    }
}

#[tokio::test]
async fn discovery_accepts_full_batches_and_counts_only_returned_paths() {
    let ws = TempDir::new("discovery-limits");
    let paths: Vec<_> = (0..20).map(|i| format!("dir{i:02}")).collect();
    for dir in &paths {
        fs::create_dir(ws.0.join(dir)).unwrap();
        fs::write(ws.0.join(dir).join("test.rs"), "ok").unwrap();
    }
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    let listing = call_ok(&engine, "find_files", json!({"paths":paths, "limit":500})).await;
    for path in &paths {
        assert!(listing.contains(&format!("file\t2\t{path}/test.rs")));
    }
    let mut globs = vec!["missing"; 32];
    globs[0] = "!dir00/";
    globs[1] = "*.rs";
    globs[31] = "test.*";
    let result = engine
        .call("find_files", json!({"globs":globs,"limit":1}))
        .await;
    let ToolOutcome::Report {
        ref structured,
        is_error: false,
        ..
    } = result
    else {
        panic!("unexpected find_files outcome: {result:?}");
    };
    assert_eq!(structured["truncated"], true);
    let counts = structured["glob_counts"].as_array().unwrap();
    assert_eq!(counts.len(), 32);
    assert!(counts[0].is_null());
    assert_eq!(counts[1], 1);
    assert_eq!(counts[31], 1);
    assert!(counts[2..31].iter().all(|v| v == 0));
    let text = result.first_text().unwrap();
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("file\t"))
            .count(),
        1
    );
    assert!(
        text.contains("\nfile\t2\tdir01/test.rs\t[1,31]\nnext: "),
        "{text}"
    );
    assert_eq!(structured["next"]["after"]["."], "dir01/test.rs");
}

#[tokio::test]
async fn search_requires_one_to_32_nonempty_patterns_in_one_scope() {
    let ws = TempDir::new("search-batch");
    fs::write(ws.0.join("src.rs"), "last\n").unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    for (args, field) in [
        (json!({"pattern": "last"}), "pattern"),
        (json!({"patterns": ["last"], "pattern": "first"}), "pattern"),
        (json!({"patterns": "last"}), "patterns"),
        (json!({"patterns": []}), "patterns"),
        (json!({"patterns": ["last"], "mode": "auto"}), "mode"),
        (json!({"patterns": ["last"], "mode": null}), "mode"),
        (json!({"patterns": ["ok", ""]}), "patterns[1]"),
        (
            json!({"patterns": [{"pattern": "last", "path": "."}]}),
            "patterns[0]",
        ),
        (json!({"patterns": vec!["x"; 33]}), "patterns"),
    ] {
        let message = call_err(&engine, "search", args, ToolErrorCode::InvalidInput).await;
        assert!(message.contains(field), "{message}");
    }
    let mut patterns = vec!["absent"; 31];
    patterns.push("last");
    let result = call_ok(&engine, "search", json!({"patterns": patterns})).await;
    assert!(result.ends_with("\nsrc.rs:1 [31]: last"), "{result}");
    for (glob, expected) in [("*.txt", 0), ("*.rs", 1)] {
        let text = call_ok(
            &engine,
            "search",
            json!({"patterns": ["last"], "paths": ["src.rs"], "globs": [glob]}),
        )
        .await;
        assert!(
            text.contains(&format!("{expected} files searched")),
            "{text}"
        );
    }
}

#[tokio::test]
async fn search_filters_multiple_extensions_and_prunes_exclusions() {
    let ws = TempDir::new("search-globs");
    fs::create_dir(ws.0.join("tests")).unwrap();
    for name in [
        "main.rs",
        "Cargo.toml",
        "tests/example.rs",
        "skip.rs",
        "notes.txt",
    ] {
        fs::write(ws.0.join(name), "hello").unwrap();
    }
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    let text = call_ok(
        &engine,
        "search",
        json!({"patterns":["hello"], "globs":["*.rs","*.toml","!tests/","!skip.rs"]}),
    )
    .await;
    assert!(
        text.contains("2 files searched")
            && text.contains("main.rs")
            && text.contains("Cargo.toml"),
        "{text}"
    );
    let text = call_ok(
        &engine,
        "search",
        json!({"patterns":["hello"],"globs":["!*.rs"]}),
    )
    .await;
    assert!(text.contains("2 files searched"), "{text}");
    call_err(
        &engine,
        "search",
        json!({"patterns":["hello"],"globs":["!"]}),
        ToolErrorCode::InvalidInput,
    )
    .await;
}

#[tokio::test]
async fn search_defaults_to_literal_for_the_entire_batch() {
    let ws = TempDir::new("search-mode");
    fs::write(
        ws.0.join("code"),
        "fooXbar\nfoo.bar()\nfoo.bar\n[config]\n\\d+\n123\nFOO.BAR()\n",
    )
    .unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    let mut args = json!({"patterns":["foo.bar()", "[", r"\d+"]});
    let default = call_ok(&engine, "search", args.clone()).await;
    assert_eq!(
        default,
        "# search (3 matches, 1 files searched)\n# shown lines by pattern: [1,1,1]\ncode:2 [0]: foo.bar()\ncode:4 [1]: [config]\ncode:5 [2]: \\d+"
    );
    args["mode"] = json!("literal");
    assert_eq!(call_ok(&engine, "search", args.clone()).await, default);
    args["case_sensitive"] = json!(false);
    let folded = call_ok(&engine, "search", args).await;
    assert!(
        folded.contains("# shown lines by pattern: [2,1,1]"),
        "{folded}"
    );
    assert!(folded.ends_with("\ncode:7 [0]: FOO.BAR()"), "{folded}");

    let regex = call_ok(
        &engine,
        "search",
        json!({"mode":"regex","patterns":[r"^foo.bar()$",r"^\d+$"]}),
    )
    .await;
    assert_eq!(
        regex,
        "# search (3 matches, 1 files searched)\n# shown lines by pattern: [2,1]\ncode:1 [0]: fooXbar\ncode:3 [0]: foo.bar\ncode:6 [1]: 123"
    );
}

#[tokio::test]
async fn search_rejects_invalid_regexes_before_resolving_the_scope() {
    let ws = TempDir::new("search-invalid");
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    for (pattern, location) in [
        ("abc[", "line 1, column 4"),
        ("first\nabc(", "line 2, column 4"),
        (r"\p{UnknownCategory}", "line 1, column 1"),
    ] {
        let message = call_err(
            &engine,
            "search",
            json!({"mode":"regex", "patterns":["valid", pattern], "paths":["does-not-exist"]}),
            ToolErrorCode::InvalidInput,
        )
        .await;
        assert!(message.contains("patterns[1]"), "{message}");
        assert!(message.contains(location), "{message}");
        assert!(message.contains("mode=\"literal\""), "{message}");
    }
}

#[tokio::test]
async fn search_summaries_distinguish_returned_lines_from_returned_files() {
    let ws = TempDir::new("search-summary");
    fs::write(ws.0.join("a.rs"), "FileVersion\nVersion\n").unwrap();
    fs::write(ws.0.join("b.rs"), "ToolError\n").unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    for (action, unit, expected, row) in [
        ("text", "lines", [1, 1, 0], "a.rs:1 [0,1]: FileVersion"),
        ("files", "files", [1, 1, 0], "a.rs [0,1]"),
        ("count", "lines", [1, 2, 0], "a.rs: 2 [0=1,1=2]"),
    ] {
        let result = engine
            .call(
                "search",
                json!({
                    "patterns":["FileVersion","Version","ToolError"],
                    "output":action, "limit":1
                }),
            )
            .await;
        let ToolOutcome::Report {
            ref structured,
            is_error: false,
            ..
        } = result
        else {
            panic!("unexpected search outcome: {result:?}");
        };
        let text = result.first_text().unwrap();
        assert!(
            text.contains(&format!(
                "\n# shown {unit} by pattern: {}\n{row}",
                json!(expected)
            )),
            "{text}"
        );
        assert_eq!(structured["pattern_unit"], unit);
        assert_eq!(structured["pattern_counts"], json!(expected));
        assert_eq!(structured["truncated"], true);
        assert!(structured.get("skipped").is_none());
    }
}

#[tokio::test]
async fn search_reports_unreadable_files_and_directories_without_losing_good_results() {
    let ws = TempDir::new("search-permission");
    let blocked = ws.0.join("blocked");
    let private = ws.0.join("private.rs");
    fs::create_dir(&blocked).unwrap();
    fs::write(blocked.join("child.rs"), "hidden").unwrap();
    fs::write(&private, "hidden").unwrap();
    fs::write(ws.0.join("ok.rs"), "found").unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
    let can_read_dir = fs::read_dir(&blocked).is_ok();
    let can_read_file = fs::File::open(&private).is_ok();
    let result = engine.call("search", json!({"patterns":["found"]})).await;
    let found = engine
        .call("find_files", json!({"globs":["*.rs","ok.*"]}))
        .await;
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
    let ToolOutcome::Report {
        ref structured,
        is_error: false,
        ..
    } = found
    else {
        panic!("unexpected find_files outcome: {found:?}");
    };
    // Discovery needs file metadata only. An unreadable directory still limits the walk.
    assert!(found.first_text().unwrap().contains("private.rs\t[0]"));
    assert_eq!(structured["truncated"], false);
    if can_read_dir {
        assert!(structured.get("skipped").is_none());
    } else {
        assert_eq!(
            structured["skipped"],
            json!({"unreadable":1,"unreadable_samples":["blocked"]})
        );
        assert_eq!(structured["glob_counts"], json!([2, 1]));
    }
    let ToolOutcome::Report {
        ref structured,
        is_error: false,
        ..
    } = result
    else {
        panic!("unexpected search outcome: {result:?}");
    };
    let text = result.first_text().unwrap();
    assert!(text.ends_with("\nok.rs:1: found"), "{text}");
    assert!(!text.contains(ws.0.to_string_lossy().as_ref()));
    assert_eq!(structured["truncated"], false);
    let mut unreadable = Vec::new();
    if !can_read_dir {
        unreadable.push("blocked");
    }
    if !can_read_file {
        unreadable.push("private.rs");
    }
    // Privileged test runners can read mode-000 files.
    if unreadable.is_empty() {
        assert!(structured.get("skipped").is_none());
    } else {
        assert_eq!(structured["skipped"]["unreadable"], unreadable.len());
        assert_eq!(
            structured["skipped"]["unreadable_samples"],
            json!(unreadable)
        );
        assert!(
            text.contains(&format!("# unreadable samples: {}", json!(unreadable))),
            "{text}"
        );
    }
}

#[tokio::test]
async fn find_files_respects_gitignore_depth_glob_limits_and_symlinks() {
    let ws = TempDir::new("find");
    let outside = TempDir::new("find-outside");
    fs::write(outside.0.join("secret.rs"), "fn secret() {}").unwrap();

    fs::write(ws.0.join(".gitignore"), "target/\n*.log\n").unwrap();
    fs::create_dir_all(ws.0.join(".git")).unwrap();
    fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
    fs::create_dir_all(ws.0.join("target/debug")).unwrap();
    fs::write(ws.0.join("target/debug/out.rs"), "ignored").unwrap();
    fs::write(ws.0.join("debug.log"), "ignored").unwrap();
    fs::create_dir_all(ws.0.join("crates/a/src")).unwrap();
    fs::write(ws.0.join("crates/a/Cargo.toml"), "[package]\nname=\"a\"\n").unwrap();
    fs::write(ws.0.join("crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
    fs::write(ws.0.join("Cargo.toml"), "[workspace]\n").unwrap();
    symlink(outside.0.join("secret.rs"), ws.0.join("leak.rs")).unwrap();

    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());

    let run = async |args| {
        let outcome = engine.call("find_files", args).await;
        let text = outcome.first_text().unwrap().to_owned();
        let ToolOutcome::Report {
            structured,
            is_error: false,
            ..
        } = outcome
        else {
            panic!("{outcome:?}")
        };
        (text, structured)
    };
    let (all, facts) = run(json!({"globs":["*"]})).await;
    assert_eq!(
        all,
        concat!(
            "# . (7 entries)\nfile\t14\t.gitignore\nfile\t12\tCargo.toml",
            "\ndir\t-\tcrates/\ndir\t-\tcrates/a/\nfile\t19\tcrates/a/Cargo.toml\ndir\t-\tcrates/a/src/\nfile\t14\tcrates/a/src/lib.rs"
        )
    );
    assert_eq!(facts["truncated"], false);
    assert!(facts.get("glob_counts").is_none());
    assert_eq!(
        run(json!({"max_depth":1,"include_ignored":false})).await.0,
        "# . (4 entries)\nfile\t14\t.gitignore\nfile\t12\tCargo.toml\ndir\t-\tcrates/\nsymlink_external\t-\tleak.rs"
    );
    assert_eq!(
        run(json!({"globs":["*.rs"]})).await.0,
        "# . (1 entries)\nfile\t14\tcrates/a/src/lib.rs"
    );
    let (ignored, _) = run(json!({"globs":["*.rs"],"include_ignored":true})).await;
    assert!(ignored.contains("target/debug/out.rs") && !ignored.contains("leak.rs"));
    let (multi, counts) =
        run(json!({"globs":["*.rs","lib.*","*.log","*.rs","out.rs","Cargo.toml"]})).await;
    assert_eq!(counts["glob_counts"], json!([1, 1, 0, 1, 0, 2]));
    assert_eq!(multi.matches("lib.rs").count(), 1);
    assert!(multi.ends_with("crates/a/src/lib.rs\t[0,1,3]"));
    let (lim, limited) = run(json!({"globs":["*.rs","Cargo.toml"],"limit":2})).await;
    assert!(lim.contains("2 entries, truncated"));
    assert_eq!(limited["truncated"], true);
    assert_eq!(limited["glob_counts"], json!([0, 2]));
    let lim = call_ok(&engine, "find_files", json!({ "limit": 2, "max_depth":2 })).await;
    assert!(lim.contains("2 entries, truncated"), "lim={lim}");
}

#[tokio::test]
async fn read_files_batches_enforce_shared_budget_and_fail_closed() {
    let ws = TempDir::new("read-many");
    let outside = TempDir::new("read-many-outside");
    fs::write(outside.0.join("secret.txt"), "top-secret").unwrap();
    fs::write(ws.0.join("a.txt"), "alpha1\nalpha2\nalpha3\n").unwrap();
    fs::write(ws.0.join("b.txt"), "beta1\nbeta2\n").unwrap();
    symlink(outside.0.join("secret.txt"), ws.0.join("escape.txt")).unwrap();

    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());

    let ok = call_ok(
        &engine,
        "read_files",
        json!({
            "files": [
                { "path": "a.txt", "ranges": [[2, 3]] },
                { "path": "missing.txt" },
                { "path": "b.txt" }
            ]
        }),
    )
    .await;
    assert!(ok.contains("## a.txt"), "ok={ok}");
    assert!(ok.contains("2: alpha2\n3: alpha3"), "ok={ok}");
    assert!(ok.contains("## missing.txt [error:"), "ok={ok}");
    assert!(
        ok.contains("## b.txt") && ok.contains("1: beta1"),
        "ok={ok}"
    );

    let exhausted = call_ok(
        &engine,
        "read_files",
        json!({
            "files": [
                { "path": "a.txt" },
                { "path": "b.txt", "ranges": [[2, 2]] }
            ],
            "max_bytes": 20
        }),
    )
    .await;
    for expected in [
        "19/20 bytes, truncated",
        "## a.txt (lines 1-1/3",
        ", truncated)\nnext: {",
        "\n1: alpha1",
        "## b.txt (lines 2-2/2",
        "\n2: beta2",
    ] {
        assert!(
            exhausted.contains(expected),
            "missing {expected} in {exhausted}"
        );
    }
    assert!(!exhausted.contains("alpha2") && !exhausted.contains("skipped"));

    for path in ["../read-many-outside/secret.txt", "escape.txt"] {
        call_err(
            &engine,
            "read_files",
            json!({"files":[{"path":"a.txt"},{"path":path}],"max_bytes":1}),
            ToolErrorCode::PermissionDenied,
        )
        .await;
    }
}

#[tokio::test]
async fn read_files_resumes_partial_and_skipped_files_in_one_call() {
    let ws = TempDir::new("batch-continuations");
    let parts = "a\nb\nc\nd\ne\nf\ng";
    let long = "12345678\nend\n";
    let alias = "long \"name\"";
    for (name, text) in [
        ("parts", parts),
        ("long", long),
        ("tiny", "x\n"),
        ("same", "x\n"),
        ("changed", "x\n"),
        ("empty", ""),
    ] {
        fs::write(ws.0.join(name), text).unwrap();
    }
    symlink("long", ws.0.join(alias)).unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    let known = read_version(&engine, "same").await;
    let page = engine
        .call(
            "read_files",
            json!({
                "files": [
                    {"path":"parts","ranges":[[1,2],[4,4],[6,9],[12,20]]},
                    {"path":alias,"known_version":known,"max_bytes":12},
                    {"path":"tiny"},
                    {"path":"empty"},
                    {"path":"missing"},
                    {"path":"same","known_version":known},
                    {"path":"changed","version":"0000000000000000","known_version":known}
                ],
                "max_bytes":15
            }),
        )
        .await;
    let ToolOutcome::Report {
        structured,
        is_error: false,
        ..
    } = &page
    else {
        panic!("{page:?}");
    };
    let files = structured["files"].as_array().unwrap();
    assert_eq!(files[0]["ranges"], json!([[1, 2]]));
    let version = |text: &str| hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(text)[..8]);
    assert_eq!(files[0]["version"], version(parts));
    assert_eq!(files[1]["status"], "skipped");
    assert_eq!(files[1]["version"], version(long));
    assert_eq!(files[3]["version"], version(""));
    assert_eq!(files[5]["status"], "unchanged");
    assert_eq!(files[5]["version"], known);
    assert_eq!(files[6]["status"], "conflict");
    assert_eq!(files[6]["current_version"], known);
    let next: Vec<_> = files.iter().filter_map(|f| f.get("next")).collect();
    assert_eq!(
        json!(next),
        json!([
            {"path":"parts","ranges":[[4,4],[6,7]],"version":version(parts)},
            {"path":alias,"ranges":[[1,2]],"version":version(long),"max_bytes":12}
        ])
    );
    let text_next: Vec<serde_json::Value> = page
        .first_text()
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("next: "))
        .map(|request| serde_json::from_str(request).unwrap())
        .collect();
    assert_eq!(json!(text_next), json!(next));

    let resumed = engine.call("read_files", json!({"files":next})).await;
    let ToolOutcome::Report {
        structured,
        is_error: false,
        ..
    } = &resumed
    else {
        panic!("{resumed:?}");
    };
    let files = structured["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert!(files[0].get("next").is_none());
    assert_eq!(files[1]["next"]["max_bytes"], 12);
    assert_eq!(files[1]["next"]["ranges"], json!([[2, 2]]));
    let text = resumed.first_text().unwrap();
    assert!(text.contains("\n4: d\n--\n6: f\n7: g\n"));
    assert!(text.ends_with("\n1: 12345678"));
    let last = call_ok(&engine, "read_files", json!({"files":[files[1]["next"]]})).await;
    assert!(last.ends_with("\n2: end"));
}

#[tokio::test]
async fn tail_lines_resumes_with_absolute_ranges_and_version() {
    let ws = TempDir::new("read-tail");
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    for content in ["first\r\nb\r\nc", "first\nb\nc\n"] {
        fs::write(ws.0.join("text"), content).unwrap();
        let page = engine
            .call(
                "read_files",
                json!({"files":[{"path":"text","tail_lines":2}],"max_bytes":5}),
            )
            .await;
        assert!(page.first_text().unwrap().contains("2: b"));
        let ToolOutcome::Report { structured, .. } = page else {
            panic!()
        };
        let next = &structured["files"][0]["next"];
        assert_eq!(next["ranges"], json!([[3, 3]]));
        assert!(next["version"].is_string());
        let end = engine.call("read_files", json!({"files":[next]})).await;
        assert!(end.first_text().unwrap().contains("3: c"));
    }
}

#[tokio::test]
async fn read_files_rejects_legacy_fields_invalid_ranges_and_duplicate_paths() {
    let ws = TempDir::new("read-ranges");
    fs::write(ws.0.join("text"), "a\nb\nc\n").unwrap();
    symlink("text", ws.0.join("alias")).unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());

    for (entry, field) in [
        (json!({"path":"text","start_line":1}), "start_line"),
        (
            json!({"path":"text","end_line":2,"ranges":[[1,2]]}),
            "end_line",
        ),
        (json!({"path":"text","ranges":null}), "ranges"),
        (json!({"path":"text","ranges":[]}), "ranges"),
        (json!({"path":"text","tail_lines":0}), "tail_lines"),
        (
            json!({"path":"text","tail_lines":2,"ranges":[[1,1]]}),
            "tail_lines",
        ),
        (json!({"path":"text","ranges":vec![[1,1]; 33]}), "ranges"),
        (json!({"path":"text","ranges":[[0,1]]}), "ranges[0]"),
        (json!({"path":"text","ranges":[[1,2],[4,3]]}), "ranges[1]"),
        (json!({"path":"text","ranges":[[1]]}), "ranges[0]"),
        (json!({"path":"text","ranges":[[1,2,3]]}), "ranges[0]"),
        (json!({"path":"text","ranges":[[-1,2]]}), "ranges[0]"),
    ] {
        let err = call_err(
            &engine,
            "read_files",
            json!({"files":[entry]}),
            ToolErrorCode::InvalidInput,
        )
        .await;
        assert!(err.contains("files[0]") && err.contains(field), "{err}");
    }
    for duplicate in ["text", "./text", "alias"] {
        let err = call_err(
            &engine,
            "read_files",
            json!({"files":[{"path":"text","ranges":[[1,1]]},{"path":duplicate,"ranges":[[3,3]]}]}),
            ToolErrorCode::InvalidInput,
        )
        .await;
        assert!(
            err.contains("files[1].path") && err.contains("files[0].ranges"),
            "{err}"
        );
    }
}

#[tokio::test]
async fn read_files_rejects_old_hash_fields_and_reports_malformed_version_positions() {
    let ws = TempDir::new("version-input");
    fs::write(ws.0.join("text"), "hello\n").unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    for (field, args) in [
        (
            "include_sha256",
            json!({"files":[{"path":"text"}],"include_sha256":true}),
        ),
        (
            "known_sha256",
            json!({"files":[{"path":"text","known_sha256":"a".repeat(64)}]}),
        ),
        (
            "expected_sha256",
            json!({"files":[{"path":"text","expected_sha256":"b".repeat(64)}]}),
        ),
    ] {
        let err = call_err(&engine, "read_files", args, ToolErrorCode::InvalidInput).await;
        assert!(err.contains(field), "{err}");
    }
    for field in ["version", "known_version"] {
        for bad in ["".into(), "a".repeat(15), "Z".repeat(16), "b".repeat(64)] {
            let err = call_err(
                &engine,
                "read_files",
                json!({"files":[{"path":"text"},{"path":"other", (field):bad}]}),
                ToolErrorCode::InvalidInput,
            )
            .await;
            assert!(err.contains(&format!("files[1].{field}")), "{err}");
            assert!(err.contains("16 hexadecimal"), "{err}");
        }
    }
}

#[tokio::test]
async fn read_files_known_and_required_versions_gate_content() {
    let ws = TempDir::new("read-version");
    fs::write(ws.0.join("page.txt"), "p1\np2\np3\n").unwrap();
    fs::write(ws.0.join("other.txt"), "other\n").unwrap();

    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    let version = read_version(&engine, "page.txt").await;
    assert_eq!(version.len(), 16);

    let unchanged = call_ok(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "page.txt", "known_version": version.to_uppercase() }] }),
    )
    .await;
    assert_eq!(
        unchanged,
        format!("# page.txt (unchanged, version: {version})")
    );

    let batch = call_ok(
        &engine,
        "read_files",
        json!({
            "files": [
                { "path": "page.txt", "version": "deadbeefdeadbeef" },
                { "path": "other.txt", "known_version": version }
            ]
        }),
    )
    .await;
    assert!(
        batch.contains(&format!(
            "[conflict: file changed, current version: {version}]"
        )),
        "batch={batch}"
    );
    assert!(!batch.contains("1: p1"));
    assert!(batch.contains("1: other"));

    let hard = call_err(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "page.txt", "version": "deadbeefdeadbeef" }] }),
        ToolErrorCode::Conflict,
    )
    .await;
    assert!(hard.contains("re-read the file from the beginning"));

    let part = call_ok(
        &engine,
        "read_files",
        json!({ "files": [{ "path": "page.txt", "version": version.to_uppercase(), "max_bytes": 8 }] }),
    )
    .await;
    let next: serde_json::Value =
        serde_json::from_str(part.lines().nth(1).unwrap().strip_prefix("next: ").unwrap()).unwrap();
    assert_eq!(
        next,
        json!({"path":"page.txt","ranges":[[2,3]],"version":version,"max_bytes":8})
    );
    fs::write(ws.0.join("page.txt"), "p1\np2\np3-CHANGED\n").unwrap();
    call_err(
        &engine,
        "read_files",
        json!({"files": [next]}),
        ToolErrorCode::Conflict,
    )
    .await;
}

#[tokio::test]
async fn search_pages_reach_rare_patterns_without_repeating_overlapping_hits() {
    let ws = TempDir::new("search-pages");
    fs::write(
        ws.0.join("log"),
        format!("{}rare common\n", "common\n".repeat(12)),
    )
    .unwrap();
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    let mut args = json!({"patterns":["common","rare"],"limit":2});
    let mut lines = Vec::new();
    loop {
        let result = engine.call("search", args).await;
        let ToolOutcome::Report {
            ref structured,
            is_error: false,
            ..
        } = result
        else {
            panic!("{result:?}")
        };
        let text = result.first_text().unwrap();
        if lines.is_empty() {
            assert!(text.contains("log:13 [0,1]"), "{text}");
        }
        lines.extend(
            text.lines()
                .filter_map(|line| line.strip_prefix("log:"))
                .map(|s| s.split(' ').next().unwrap().parse::<usize>().unwrap()),
        );
        assert!(lines.len() <= 13);
        let Some(next) = structured.get("next") else {
            break;
        };
        args = next.clone();
    }
    lines.sort();
    assert_eq!(lines, (1..=13).collect::<Vec<_>>());
}
