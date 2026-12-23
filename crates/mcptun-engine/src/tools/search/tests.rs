use std::fs;

use mcptun_protocol::Capabilities;
use serde_json::json;

use super::{SearchArgs, SearchFormat, render, report};
fn execute(engine: &Mount, args: SearchArgs) -> Result<super::SearchOutput, ToolError> {
    super::execute(engine, &args)
}
use crate::Mount;
use crate::error::ToolError;
use crate::test_support::TempDir;
use mcptun_workspace::{
    discovery::MAX_OUTPUT_BYTES,
    search::{MAX_FILE_SEARCH_BYTES, SearchMode},
};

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
    let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();
    let run = |output, limit| {
        execute(
            &engine,
            SearchArgs {
                after: None,
                patterns: vec!["alpha".into(), "beta".into(), "alpha".into()],
                mode: SearchMode::Literal,
                paths: vec!["src".into()],
                globs: vec!["*.rs".into()],

                case_sensitive: false,
                output,
                context_lines: (output == SearchFormat::Text).then_some(1),
                limit,
            },
        )
        .unwrap()
    };

    assert_eq!(
        render(&run(SearchFormat::Text, None)),
        "# search (3 matches, 2 files searched)\n# shown lines by pattern: [2,2,2]\nsrc/a.rs-1- head\nsrc/a.rs:2 [0,1,2]: ALPHA alpha beta\nsrc/a.rs-3- middle\nsrc/a.rs:4 [1]: Beta\nsrc/a.rs-5- tail\nsrc/b.rs:1 [0,2]: alpha"
    );
    assert_eq!(
        render(&run(SearchFormat::Files, None)),
        "# search (2 files matched, 2 searched)\n# shown files by pattern: [2,1,2]\nsrc/a.rs [0,1,2]\nsrc/b.rs [0,2]"
    );
    assert_eq!(
        render(&run(SearchFormat::Count, None)),
        "# search/count (2 files, 2 searched)\n# shown lines by pattern: [2,2,2]\nsrc/a.rs: 2 [0=1,1=2,2=1]\nsrc/b.rs: 1 [0=1,2=1]"
    );
    for (output, unit) in [
        (SearchFormat::Text, "lines"),
        (SearchFormat::Files, "files"),
        (SearchFormat::Count, "lines"),
    ] {
        let out = run(output, Some(1));
        let rep = report(&out);
        let text = &rep.text;
        assert_eq!(out.results, 1);
        assert_eq!(rep.facts["pattern_unit"], unit);
        assert_eq!(rep.facts["truncated"], true);
        assert!(rep.facts.get("skipped").is_none());
        assert_eq!(
            out.pattern_counts,
            if output == SearchFormat::Count {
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
    let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();
    let result = execute(
        &engine,
        SearchArgs {
            after: None,
            mode: SearchMode::Regex,
            patterns: vec![
                r"(?i)^(?P<name>abc)\d$".into(),
                "^(?P<name>foo)$".into(),
                r"\[".into(),
                "(?x)bar # item-local comment".into(),
            ],
            paths: vec![".".into()],
            globs: vec![],

            case_sensitive: true,
            output: SearchFormat::Text,
            context_lines: None,
            limit: None,
        },
    )
    .unwrap();
    assert_eq!(result.results, 4);
    assert_eq!(result.files_searched, 1);
    assert_eq!(result.pattern_counts, [1, 1, 1, 1]);
    assert_eq!(
        result.body,
        "\nf:1 [0]: ABC1\nf:3 [1]: foo\nf:4 [2]: [abc\nf:5 [3]: bar"
    );
}

#[test]
fn overlapping_patterns_match_full_lines_before_preview_and_ignore_the_line_feed() {
    let ws = TempDir::new("overlap");
    let prefix = "x".repeat(400);
    fs::write(ws.0.join("f"), format!("FileVersion\n\n{prefix}Version")).unwrap();
    let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();
    let run = |output| {
        execute(
            &engine,
            SearchArgs {
                after: None,
                mode: SearchMode::Regex,
                patterns: ["FileVersion", "Version$", "^File", "^$", r"\n", "absent"]
                    .map(String::from)
                    .to_vec(),
                paths: vec![".".into()],
                globs: vec![],

                case_sensitive: true,
                output,
                context_lines: None,
                limit: None,
            },
        )
        .unwrap()
    };
    let out = run(SearchFormat::Text);
    assert_eq!(out.pattern_counts, [1, 2, 1, 1, 0, 0]);
    assert_eq!(
        out.body,
        format!(
            "\nf:1 [0,1,2]: FileVersion\nf:2 [3]: \nf:3 [1]: …{}Version",
            "x".repeat(100)
        )
    );
    let files = run(SearchFormat::Files);
    assert_eq!(files.body, "\nf [0,1,2,3]");
    assert_eq!(files.pattern_counts, [1, 1, 1, 1, 0, 0]);
    let count = run(SearchFormat::Count);
    assert_eq!(count.body, "\nf: 3 [0=1,1=2,2=1,3=1]");
    assert_eq!(count.pattern_counts, out.pattern_counts);
}

#[test]
fn pattern_summary_counts_only_rows_that_fit_the_shared_byte_budget() {
    let ws = TempDir::new("byte-limit");
    let line = "x".repeat(400);
    fs::write(ws.0.join("f"), format!("{line}\n").repeat(200)).unwrap();
    let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();
    let out = execute(
        &engine,
        SearchArgs {
            after: None,
            patterns: vec!["x".into(); 32],
            mode: SearchMode::Literal,
            paths: vec![".".into()],
            globs: vec![],

            case_sensitive: true,
            output: SearchFormat::Text,
            context_lines: None,
            limit: Some(200),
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

    let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();

    let run = |output, path: Option<String>, context_lines| {
        execute(
            &engine,
            SearchArgs {
                after: None,
                output,
                patterns: vec!["hit_".into()],
                mode: SearchMode::Literal,
                paths: vec![path.unwrap_or_else(|| ".".into())],
                globs: vec![],

                case_sensitive: true,
                limit: None,
                context_lines,
            },
        )
    };
    let ctx_res = run(SearchFormat::Text, Some("alpha.rs".into()), Some(1)).unwrap();
    assert_eq!(ctx_res.results, 2);
    assert_eq!(
        render(&ctx_res),
        "# search (2 matches, 1 files searched)\nalpha.rs-1- line1\nalpha.rs:2: hit_one\nalpha.rs-3- line3\n--\nalpha.rs-6- line6\nalpha.rs:7: hit_two\nalpha.rs-8- line8"
    );
    assert!(!report(&ctx_res).facts.contains_key("pattern_counts"));

    let files_res = run(SearchFormat::Files, None, None).unwrap();
    assert_eq!(
        render(&files_res),
        "# search (2 files matched, 3 searched)\n# skipped: 1 binary\nalpha.rs\nbeta.rs"
    );

    let count_res = run(SearchFormat::Count, None, None).unwrap();
    assert_eq!(
        render(&count_res),
        "# search/count (2 files, 3 searched)\n# skipped: 1 binary\nalpha.rs: 2\nbeta.rs: 1"
    );

    let misuse = run(SearchFormat::Files, None, Some(1));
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
    let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();
    for output in [SearchFormat::Text, SearchFormat::Files, SearchFormat::Count] {
        let out = execute(
            &engine,
            SearchArgs {
                after: None,
                output,
                patterns: vec!["hit".into(), "it".into()],
                mode: SearchMode::Literal,
                globs: vec!["*.rs".into()],

                paths: vec![".".into()],
                limit: Some(1),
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
    let engine = Mount::open(&ws.0, Capabilities::read_only()).unwrap();
    let out = execute(
        &engine,
        serde_json::from_value(json!({"patterns":["hit"]})).unwrap(),
    )
    .unwrap();
    assert_eq!(out.results, 2);
    assert_eq!(out.files_searched, 3);
    assert_eq!(report(&out).facts["skipped"]["binary"], 1);
    assert_eq!(out.body, "\nbe:1: hit\nle:1: hit");
}
