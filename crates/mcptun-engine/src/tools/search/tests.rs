use std::fs;

use mcptun_protocol::Capabilities;
use serde_json::json;

use super::coverage::{Skip, Skipped, read_candidate};
use super::{
    MAX_FILE_SEARCH_BYTES, MAX_OUTPUT_BYTES, SearchAction, SearchArgs, SearchMode, execute, render,
    report,
};
use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::test_support::TempDir;

#[test]
fn search_batch_shares_scope_context_and_result_limits_across_modes() {
    let ws = TempDir::new("batch");
    let src = ws.0.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(ws.0.join("outside.rs"), "alpha\n").unwrap();
    fs::write(src.join(".gitignore"), "ignored.rs\n").unwrap();
    fs::write(src.join("ignored.rs"), "beta\n").unwrap();
    fs::write(src.join("other.txt"), "beta\n").unwrap();
    fs::write(
        src.join("a.rs"),
        "head\nALPHA alpha beta\nmiddle\nBeta\ntail\n",
    )
    .unwrap();
    fs::write(src.join("b.rs"), "alpha\n").unwrap();
    let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
    let run = |action, max_results| {
        execute(
            &engine,
            SearchArgs {
                patterns: vec!["alpha".into(), "beta".into(), "alpha".into()],
                mode: SearchMode::Literal,
                path: Some("src".into()),
                globs: vec!["*.rs".into()],
                exclude_globs: vec![],
                case_sensitive: false,
                action,
                context_lines: (action == SearchAction::Text).then_some(1),
                max_results,
            },
        )
        .unwrap()
    };

    assert_eq!(
        render(&run(SearchAction::Text, None)),
        "# search (3 matches, 2 files searched)\n# shown lines by pattern: [2,2,2]\nsrc/a.rs-1- head\nsrc/a.rs:2 [0,1,2]: ALPHA alpha beta\nsrc/a.rs-3- middle\nsrc/a.rs:4 [1]: Beta\nsrc/a.rs-5- tail\nsrc/b.rs:1 [0,2]: alpha"
    );
    assert_eq!(
        render(&run(SearchAction::Files, None)),
        "# search (2 files matched, 2 searched)\n# shown files by pattern: [2,1,2]\nsrc/a.rs [0,1,2]\nsrc/b.rs [0,2]"
    );
    assert_eq!(
        render(&run(SearchAction::Count, None)),
        "# search/count (2 files, 2 searched)\n# shown lines by pattern: [2,2,2]\nsrc/a.rs: 2 [0=1,1=2,2=1]\nsrc/b.rs: 1 [0=1,2=1]"
    );
    for action in [SearchAction::Text, SearchAction::Files, SearchAction::Count] {
        let out = run(action, Some(1));
        let text = render(&out);
        assert_eq!(out.results, 1);
        assert_eq!(
            out.pattern_counts,
            if action == SearchAction::Count {
                [1, 2, 1]
            } else {
                [1, 1, 1]
            }
        );
        assert!(text.contains("truncated"), "{text}");
        assert!(text.contains("src/a.rs"), "{text}");
        assert!(!text.contains("src/b.rs"), "{text}");
        assert!(!text.contains("src/a.rs:4 "), "{text}");
    }
}

#[test]
fn regex_patterns_keep_flags_comments_and_capture_names_local() {
    let ws = TempDir::new("independent");
    fs::write(ws.0.join("f"), "ABC1\nFoo\nfoo\n[abc\nbar\n").unwrap();
    let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
    let result = execute(
        &engine,
        SearchArgs {
            mode: SearchMode::Regex,
            patterns: vec![
                r"(?i)^(?P<name>abc)\d$".into(),
                "^(?P<name>foo)$".into(),
                r"\[".into(),
                "(?x)bar # item-local comment".into(),
            ],
            path: None,
            globs: vec![],
            exclude_globs: vec![],
            case_sensitive: true,
            action: SearchAction::Text,
            context_lines: None,
            max_results: None,
        },
    )
    .unwrap();
    assert_eq!(
        render(&result),
        "# search (4 matches, 1 files searched)\n# shown lines by pattern: [1,1,1,1]\nf:1 [0]: ABC1\nf:3 [1]: foo\nf:4 [2]: [abc\nf:5 [3]: bar"
    );
}

#[test]
fn overlapping_patterns_match_full_lines_before_preview_and_ignore_the_line_feed() {
    let ws = TempDir::new("overlap");
    let prefix = "x".repeat(400);
    fs::write(ws.0.join("f"), format!("FileVersion\n\n{prefix}Version")).unwrap();
    let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
    let run = |action| {
        execute(
            &engine,
            SearchArgs {
                mode: SearchMode::Regex,
                patterns: ["FileVersion", "Version$", "^File", "^$", r"\n", "absent"]
                    .map(String::from)
                    .to_vec(),
                path: None,
                globs: vec![],
                exclude_globs: vec![],
                case_sensitive: true,
                action,
                context_lines: None,
                max_results: None,
            },
        )
        .unwrap()
    };
    let out = run(SearchAction::Text);
    assert_eq!(out.pattern_counts, [1, 2, 1, 1, 0, 0]);
    assert_eq!(
        out.body,
        format!("\nf:1 [0,1,2]: FileVersion\nf:2 [3]: \nf:3 [1]: {prefix}")
    );
    let files = run(SearchAction::Files);
    assert_eq!(files.body, "\nf [0,1,2,3]");
    assert_eq!(files.pattern_counts, [1, 1, 1, 1, 0, 0]);
    let count = run(SearchAction::Count);
    assert_eq!(count.body, "\nf: 3 [0=1,1=2,2=1,3=1]");
    assert_eq!(count.pattern_counts, out.pattern_counts);
}

#[test]
fn pattern_summary_counts_only_rows_that_fit_the_shared_byte_budget() {
    let ws = TempDir::new("byte-limit");
    let line = "x".repeat(400);
    fs::write(ws.0.join("f"), format!("{line}\n").repeat(200)).unwrap();
    let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
    let out = execute(
        &engine,
        SearchArgs {
            patterns: vec!["x".into(); 32],
            mode: SearchMode::Literal,
            path: None,
            globs: vec![],
            exclude_globs: vec![],
            case_sensitive: true,
            action: SearchAction::Text,
            context_lines: None,
            max_results: Some(200),
        },
    )
    .unwrap();
    let report = report(&out);
    assert!(out.truncated);
    assert!(!report.facts.contains_key("skipped"));
    assert!(report.text.len() <= MAX_OUTPUT_BYTES);
    let delivered = report.text.matches(&line).count();
    assert!((1..200).contains(&delivered));
    assert_eq!(out.results, delivered);
    assert_eq!(out.pattern_counts, [delivered as u64; 32]);
    assert!(report.text.ends_with(&format!("31]: {line}")));
}

#[test]
fn search_modes_context_gitignore_and_renders() {
    let ws = TempDir::new("ctx");
    fs::write(ws.0.join(".gitignore"), "ignored.log\n").unwrap();
    fs::write(ws.0.join("ignored.log"), "hit_ignored\n").unwrap();
    fs::write(ws.0.join("binary.bin"), b"\x00\x01hit_bin\x02").unwrap();
    fs::write(
        ws.0.join("alpha.rs"),
        "line1\nhit_one\nline3\nline4\nline5\nline6\nhit_two\nline8\n",
    )
    .unwrap();
    fs::write(ws.0.join("beta.rs"), "nothing\nhit_three\ntail\n").unwrap();

    let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

    let ctx_res = execute(
        &engine,
        SearchArgs {
            action: SearchAction::Text,
            patterns: vec!["hit_".into()],
            mode: SearchMode::Literal,
            path: Some("alpha.rs".into()),
            globs: vec![],
            exclude_globs: vec![],
            case_sensitive: true,
            max_results: None,
            context_lines: Some(1),
        },
    )
    .unwrap();
    assert_eq!(ctx_res.results, 2);
    assert_eq!(
        render(&ctx_res),
        "# search (2 matches, 1 files searched)\nalpha.rs-1- line1\nalpha.rs:2: hit_one\nalpha.rs-3- line3\n--\nalpha.rs-6- line6\nalpha.rs:7: hit_two\nalpha.rs-8- line8"
    );
    assert!(!report(&ctx_res).facts.contains_key("pattern_counts"));

    let files_res = execute(
        &engine,
        SearchArgs {
            action: SearchAction::Files,
            patterns: vec!["hit_".into()],
            mode: SearchMode::Literal,
            path: None,
            globs: vec![],
            exclude_globs: vec![],
            case_sensitive: true,
            max_results: None,
            context_lines: None,
        },
    )
    .unwrap();
    assert_eq!(
        render(&files_res),
        "# search (2 files matched, 3 searched)\n# skipped: 1 binary\nalpha.rs\nbeta.rs"
    );

    let count_res = execute(
        &engine,
        SearchArgs {
            action: SearchAction::Count,
            patterns: vec!["hit_".into()],
            mode: SearchMode::Literal,
            path: None,
            globs: vec![],
            exclude_globs: vec![],
            case_sensitive: true,
            max_results: None,
            context_lines: None,
        },
    )
    .unwrap();
    assert_eq!(
        render(&count_res),
        "# search/count (2 files, 3 searched)\n# skipped: 1 binary\nalpha.rs: 2\nbeta.rs: 1"
    );

    let misuse = execute(
        &engine,
        SearchArgs {
            action: SearchAction::Files,
            patterns: vec!["hit_".into()],
            mode: SearchMode::Literal,
            path: None,
            globs: vec![],
            exclude_globs: vec![],
            case_sensitive: true,
            max_results: None,
            context_lines: Some(1),
        },
    );
    assert!(matches!(misuse, Err(ToolError::InvalidInput(_))));
}

#[test]
fn skipped_files_never_consume_matches_or_truncate_the_result() {
    let ws = TempDir::new("search-skipped");
    fs::write(ws.0.join(".gitignore"), "ignored.rs\n").unwrap();
    fs::write(ws.0.join("ignored.rs"), b"hit\0").unwrap();
    fs::write(ws.0.join("excluded.txt"), b"hit\0").unwrap();
    fs::create_dir(ws.0.join(".git")).unwrap();
    fs::write(ws.0.join(".git/meta.rs"), b"hit\0").unwrap();
    fs::write(
        ws.0.join("a.rs"),
        format!("hit\n{}\0", "x\n".repeat(10_000)),
    )
    .unwrap();
    fs::File::create(ws.0.join("b.rs"))
        .unwrap()
        .set_len(MAX_FILE_SEARCH_BYTES + 1)
        .unwrap();
    fs::write(ws.0.join("c.rs"), "hit\n").unwrap();
    let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
    for action in [SearchAction::Text, SearchAction::Files, SearchAction::Count] {
        let out = execute(
            &engine,
            SearchArgs {
                action,
                patterns: vec!["hit".into(), "it".into()],
                mode: SearchMode::Literal,
                globs: vec!["*.rs".into()],
                exclude_globs: vec![],
                path: None,
                max_results: Some(1),
                case_sensitive: true,
                context_lines: None,
            },
        )
        .unwrap();
        assert_eq!(out.files_searched, 1);
        assert_eq!(out.pattern_counts, [1, 1]);
        assert_eq!(out.results, 1);
        let report = report(&out);
        assert_eq!(report.facts["truncated"], false);
        assert_eq!(
            report.facts["skipped"],
            json!({"binary":1, "oversized":1, "unreadable":0})
        );
        assert!(report.text.contains("\n# skipped: 1 binary, 1 oversized\n"));
        assert!(out.body.starts_with("\nc.rs"), "{}", out.body);
    }
}

#[test]
fn search_classifies_the_size_boundary_and_bom_marked_text() {
    let ws = TempDir::new("search-bom");
    fs::write(
        ws.0.join("plain"),
        vec![b'x'; MAX_FILE_SEARCH_BYTES as usize],
    )
    .unwrap();
    fs::write(ws.0.join("le"), b"\xff\xfeh\0i\0t\0").unwrap();
    fs::write(ws.0.join("be"), b"\xfe\xff\0h\0i\0t").unwrap();
    fs::write(ws.0.join("nul"), b"\xff\xfeh\0i\0t\0\0\0").unwrap();
    let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
    let out = execute(
        &engine,
        serde_json::from_value(json!({"patterns":["hit"]})).unwrap(),
    )
    .unwrap();
    assert_eq!(
        render(&out),
        "# search (2 matches, 3 files searched)\n# skipped: 1 binary\nbe:1: hit\nle:1: hit"
    );
}

#[test]
fn unreadable_samples_are_bounded_complete_relative_paths() {
    let ws = TempDir::new("search-errors");
    let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
    let root = &engine.root;
    let mut skipped = Skipped::default();
    skipped.record(Skip::Unreadable, root, None);
    skipped.record(Skip::Unreadable, root, ws.0.parent());
    for name in ["x".repeat(300).as_str(), "line\nbreak", "a", "b", "c"] {
        let path = ws.0.join(name);
        let error = read_candidate(root, &path, &mut Vec::new()).unwrap_err();
        skipped.record(error, root, Some(&path));
    }
    let mut text = String::new();
    skipped.render(&mut text);
    assert_eq!(
        text,
        "\n# skipped: 7 unreadable\n# unreadable samples: [\"line\\nbreak\",\"a\",\"b\"]"
    );
    assert_eq!(
        json!(skipped)["unreadable_samples"],
        json!(["line\nbreak", "a", "b"])
    );
}
