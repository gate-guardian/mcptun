use std::fs;
use std::os::unix::fs::symlink;

use mcptun_protocol::Capabilities;
use sha2::{Digest, Sha256};

use super::{
    NextRead, ReadFileItem, ReadFileItemOutput, ReadFilesArgs, ReadFilesOutput, execute, render,
};
use crate::WorkspaceEngine;
use crate::error::ToolError;
use crate::test_support::TempDir;
use crate::tools::FileVersion;

fn item(path: &str) -> ReadFileItem {
    ReadFileItem {
        path: path.into(),
        ranges: vec![],
        tail_lines: None,
        max_bytes: None,
        known_version: None,
        version: None,
    }
}

#[test]
fn disjoint_ranges_share_one_file_budget_and_resume_at_requested_lines() {
    let ws = TempDir::new("range-budget");
    let engine = WorkspaceEngine::for_tool_jobs(&ws.0);
    let data = "a\nb\nc\nd\ne\nf\ng\nh\ni\n";
    for path in ["parts", "whole"] {
        fs::write(ws.0.join(path), data).unwrap();
    }
    let read = |budget, cap| {
        execute(
            &engine,
            ReadFilesArgs {
                files: vec![
                    ReadFileItem {
                        ranges: vec![[2, 3], [6, 7], [9, 9]],
                        max_bytes: cap,
                        ..item("parts")
                    },
                    item("whole"),
                ],
                max_bytes: Some(budget),
            },
        )
        .unwrap()
    };
    // Each formatted line costs five bytes. Exercise both the per-file cap
    // and the second cut when the files compete for the shared budget.
    for (budget, cap, expected, next) in [
        (20, None, vec![[2, 3]], vec![[6, 7], [9, 9]]),
        (30, None, vec![[2, 3], [6, 6]], vec![[7, 7], [9, 9]]),
        (40, None, vec![[2, 3], [6, 7]], vec![[9, 9]]),
        (40, Some(10), vec![[2, 3]], vec![[6, 7], [9, 9]]),
        (40, Some(15), vec![[2, 3], [6, 6]], vec![[7, 7], [9, 9]]),
    ] {
        let out = read(budget, cap);
        assert_eq!(out.total_bytes, budget);
        let len = cap.unwrap_or(budget / 2);
        assert_eq!(out.files[0].body(), &"2: b\n3: c\n6: f\n7: g\n"[..len]);
        assert_eq!(out.files[1].body().len(), budget - len);
        assert!(matches!(&out.files[0], ReadFileItemOutput::Ok {
                ranges, ..
            } if ranges == &expected));
        let request = out.files[0].next().unwrap();
        assert_eq!(request.ranges, next);
        assert_eq!(request.path, "parts");
        assert_eq!(
            request.version.to_string(),
            hex::encode(&Sha256::digest(data)[..8])
        );
    }
}

#[test]
fn replaying_next_across_many_pages_delivers_each_requested_line_once() {
    let ws = TempDir::new("read-pages");
    let engine = WorkspaceEngine::for_tool_jobs(&ws.0);
    let text = (1..=160)
        .map(|n| format!("line {n}\r\n"))
        .collect::<String>();
    fs::write(ws.0.join("text"), text).unwrap();
    let mut request = ReadFileItem {
        ranges: (0..32).rev().map(|n| [5 * n + 1, 5 * n + 3]).collect(),
        ..item("text")
    };
    let expected = (1..=160)
        .filter(|n| (1..=3).contains(&(n % 5)))
        .map(|n| format!("{n}: line {n}\n"))
        .collect::<String>();
    let mut body = String::new();
    loop {
        let page = execute(
            &engine,
            ReadFilesArgs {
                files: vec![request],
                max_bytes: Some(53),
            },
        )
        .unwrap();
        assert!((1..=53).contains(&page.total_bytes));
        body.push_str(page.files[0].body());
        assert!(expected.starts_with(&body));
        let Some(next) = page.files[0].next() else {
            break;
        };
        request = serde_json::from_value(serde_json::json!(next)).unwrap();
    }
    assert_eq!(body, expected);
}

#[test]
fn ranges_merge_in_file_order_and_clip_to_eof_with_one_whole_file_version() {
    let ws = TempDir::new("range-order");
    let engine = WorkspaceEngine::for_tool_jobs(&ws.0);
    let data = "a\r\nb\r\nc\nd\nhidden\nf\ng";
    fs::write(ws.0.join("text"), data).unwrap();
    fs::write(ws.0.join("empty"), "").unwrap();
    let read = |path, ranges| {
        execute(
            &engine,
            ReadFilesArgs {
                files: vec![ReadFileItem {
                    ranges,
                    ..item(path)
                }],
                max_bytes: None,
            },
        )
        .unwrap()
    };
    let out = read(
        "text",
        vec![[6, usize::MAX], [2, 3], [1, 2], [4, 4], [2, 2], [7, 9]],
    );
    let expected = hex::encode(&Sha256::digest(data)[..8]);
    assert_eq!(out.files[0].body(), "1: a\n2: b\n3: c\n4: d\n6: f\n7: g\n");
    assert!(!out.truncated);
    let text = render(&out);
    assert_eq!(text.matches("version: ").count(), 1);
    assert!(text.starts_with(&format!("# text (lines 1-4, 6-7/7, version: {expected})")));
    for (path, total) in [("text", 7), ("empty", 0)] {
        let out = read(path, vec![[8, 9], [20, 30]]);
        assert!(!out.truncated);
        assert_eq!(out.total_bytes, 0);
        assert!(render(&out).contains(&format!("lines none/{total},")));
        assert!(
            matches!(&out.files[0], ReadFileItemOutput::Ok { ranges, .. } if ranges.is_empty())
        );
    }
}

#[test]
fn short_reads_release_budget_regardless_of_input_order() {
    let ws = TempDir::new("fair-batch");
    let engine = WorkspaceEngine::for_tool_jobs(&ws.0);
    // Each formatted line, including the number and newline, takes exactly 1 KiB.
    let lines = |count: usize| {
        (1..=count)
            .map(|i| format!("{}\n", "x".repeat(1024 - i.to_string().len() - 3)))
            .collect::<String>()
    };
    for (path, size) in [
        ("large", 200),
        ("second", 200),
        ("a", 2),
        ("b", 2),
        ("c", 2),
        ("d", 2),
        ("small", 4),
    ] {
        fs::write(ws.0.join(path), lines(size)).unwrap();
    }
    let read = |files| {
        execute(
            &engine,
            ReadFilesArgs {
                files,
                max_bytes: None,
            },
        )
        .unwrap()
    };
    let mut baseline = None;
    for paths in [["large", "a", "b", "c", "d"], ["a", "b", "c", "d", "large"]] {
        let out = read(paths.map(item).into());
        assert_eq!(out.total_bytes, 65536);
        assert!(out.truncated);
        for (file, expected_path) in out.files.iter().zip(paths) {
            let ReadFileItemOutput::Ok {
                path,
                content,
                ranges,
                next,
                ..
            } = file
            else {
                panic!("{expected_path}")
            };
            assert_eq!(path, expected_path);
            if path == "large" {
                assert_eq!(content.len(), 56 * 1024);
                assert_eq!(ranges, &[[1, 56]]);
                assert_eq!(next.as_ref().unwrap().ranges, [[57, 200]]);
                assert_eq!(baseline.get_or_insert_with(|| file.clone()), file);
            } else {
                assert_eq!(content.len(), 2 * 1024);
                assert_eq!(ranges, &[[1, 2]]);
                assert!(next.is_none());
            }
        }
    }
    for (limit, sizes) in [(None, [30, 30, 4]), (Some(8192), [8, 52, 4])] {
        let out = read(vec![
            ReadFileItem {
                max_bytes: limit,
                ..item("large")
            },
            item("second"),
            item("small"),
        ]);
        assert_eq!(out.total_bytes, 65536);
        for (file, size) in out.files.iter().zip(sizes) {
            assert_eq!(file.body().len(), size * 1024);
        }
    }
}

#[test]
fn large_first_line_can_use_released_bytes_and_only_delivered_lines_advance() {
    let ws = TempDir::new("fair-lines");
    let engine = WorkspaceEngine::for_tool_jobs(&ws.0);
    fs::write(
        ws.0.join("long"),
        "before\n\u{754c}\u{754c}\u{754c}\u{754c}\nlast\n",
    )
    .unwrap();
    for name in ["tiny", "stale", "known"] {
        fs::write(ws.0.join(name), "x\n").unwrap();
    }
    fs::write(ws.0.join("empty"), "").unwrap();
    let read = |budget| {
        execute(
            &engine,
            ReadFilesArgs {
                files: vec![
                    ReadFileItem {
                        ranges: vec![[2, 3]],
                        ..item("long")
                    },
                    item("tiny"),
                    item("empty"),
                    item("missing"),
                    ReadFileItem {
                        version: Some(FileVersion("0".repeat(16))),
                        ..item("stale")
                    },
                    ReadFileItem {
                        known_version: Some(FileVersion::from_digest(&Sha256::digest(b"x\n"))),
                        ..item("known")
                    },
                ],
                max_bytes: Some(budget),
            },
        )
        .unwrap()
    };
    let fits = read(21);
    assert_eq!(fits.total_bytes, 21);
    assert!(matches!(&fits.files[0], ReadFileItemOutput::Ok {
        ranges, content, ..
    } if ranges == &[[2,2]] && content == "2: \u{754c}\u{754c}\u{754c}\u{754c}\n"));
    assert_eq!(fits.files[0].next().unwrap().ranges, [[3, 3]]);
    assert_eq!(fits.files[1].body(), "1: x\n");
    assert!(matches!(&fits.files[2], ReadFileItemOutput::Ok {content, ..} if content.is_empty()));
    assert!(matches!(&fits.files[3], ReadFileItemOutput::Error { .. }));
    assert!(matches!(
        &fits.files[4],
        ReadFileItemOutput::Conflict { .. }
    ));
    assert!(matches!(
        &fits.files[5],
        ReadFileItemOutput::Unchanged { .. }
    ));
    let short = read(20);
    assert!(short.truncated);
    assert_eq!(short.total_bytes, 5);
    assert!(matches!(short.files[0], ReadFileItemOutput::Skipped { .. }));
    assert_eq!(short.files[0].next().unwrap().ranges, [[2, 3]]);
    assert_eq!(short.files[1].body(), "1: x\n");
}

#[test]
fn oversized_lines_never_advance_a_cursor_or_override_version_preconditions() {
    let ws = TempDir::new("long-lines");
    let engine = WorkspaceEngine::for_tool_jobs(&ws.0);
    let read = |files, max_bytes| {
        execute(
            &engine,
            ReadFilesArgs {
                files,
                max_bytes: Some(max_bytes),
            },
        )
    };
    for suffix in ["", "\nnext\n"] {
        let data = format!("x\n\u{6c49}\u{5b57}{suffix}");
        for name in ["text", "known", "stale", "full"] {
            fs::write(ws.0.join(name), &data).unwrap();
        }
        let page = read(vec![item("text")], 9).unwrap();
        assert_eq!(page.files[0].body(), "1: x\n");
        let last = if suffix.is_empty() { 2 } else { 3 };
        assert_eq!(page.files[0].next().unwrap().ranges, [[2, last]]);
        let second = || ReadFileItem {
            ranges: vec![[2, 2]],
            ..item("text")
        };
        let err = read(vec![second()], 9).unwrap_err().to_string();
        assert!(
            err.contains("ranges=[[2,2]]") && err.contains("max_bytes=10"),
            "{err}"
        );
        let retry = read(vec![second()], 10).unwrap();
        assert_eq!(retry.total_bytes, 10);
        assert!(
            matches!(&retry.files[0], ReadFileItemOutput::Ok {content, ..}
            if content == "2: \u{6c49}\u{5b57}\n")
        );
        let version = FileVersion::from_digest(&Sha256::digest(data.as_bytes()));
        let batch = read(
            vec![
                second(),
                ReadFileItem {
                    path: "known".into(),
                    known_version: Some(version),
                    ..second()
                },
                ReadFileItem {
                    path: "stale".into(),
                    version: Some(FileVersion("0".repeat(16))),
                    ..second()
                },
                item("full"),
            ],
            5,
        )
        .unwrap();
        assert!(matches!(batch.files[0], ReadFileItemOutput::Error { .. }));
        assert!(matches!(
            batch.files[1],
            ReadFileItemOutput::Unchanged { .. }
        ));
        assert!(matches!(
            batch.files[2],
            ReadFileItemOutput::Conflict { .. }
        ));
        assert_eq!(batch.total_bytes, 5);
    }
    fs::write(ws.0.join("text"), "a".repeat(super::HARD_READ_BYTES)).unwrap();
    let err = read(vec![item("text")], super::HARD_READ_BYTES).unwrap_err();
    assert!(err.to_string().contains("hard limit"), "{err}");
}

#[test]
fn read_files_batches_budgets_and_whole_file_versions() {
    let ws = TempDir::new("batch");
    let outside = TempDir::new("outside");
    fs::write(outside.0.join("secret.txt"), "top-secret").unwrap();
    fs::write(ws.0.join("a.txt"), "alpha1\nalpha2\nalpha3\n").unwrap();
    fs::write(ws.0.join("b.txt"), "beta1\nbeta2\n").unwrap();
    fs::create_dir_all(ws.0.join("sub")).unwrap();
    fs::write(ws.0.join("blob.bin"), b"\x89PNG\x00\x01text").unwrap();
    symlink(outside.0.join("secret.txt"), ws.0.join("escape.txt")).unwrap();

    let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

    let ok = execute(
        &engine,
        ReadFilesArgs {
            files: vec![
                ReadFileItem {
                    ranges: vec![[2, 3]],
                    ..item("a.txt")
                },
                item("missing.txt"),
                item("sub"),
                item("blob.bin"),
                item("b.txt"),
            ],
            max_bytes: None,
        },
    )
    .unwrap();
    assert_eq!(ok.files.len(), 5);
    assert!(matches!(
        &ok.files[0],
        ReadFileItemOutput::Ok { content, .. } if content == "2: alpha2\n3: alpha3\n"
    ));
    assert!(matches!(&ok.files[1], ReadFileItemOutput::Error { .. }));
    assert!(matches!(
        &ok.files[2],
        ReadFileItemOutput::Error { error, .. } if error.contains("list_dirs")
    ));
    assert!(matches!(
        &ok.files[3],
        ReadFileItemOutput::Error { error, .. } if error.contains("binary")
    ));
    assert!(matches!(
        &ok.files[4],
        ReadFileItemOutput::Ok { content, .. } if content.contains("1: beta1")
    ));

    let tight = execute(
        &engine,
        ReadFilesArgs {
            files: vec![item("a.txt"), item("b.txt")],
            max_bytes: Some(12),
        },
    )
    .unwrap();
    assert!(tight.truncated);
    assert!(matches!(
        &tight.files[0],
        ReadFileItemOutput::Skipped { .. }
    ));
    assert_eq!(tight.files[0].next().unwrap().ranges, [[1, 3]]);
    assert_eq!(tight.files[1].body(), "1: beta1\n");

    let exhausted = execute(
        &engine,
        ReadFilesArgs {
            files: vec![
                item("a.txt"),
                ReadFileItem {
                    ranges: vec![[2, 2]],
                    ..item("b.txt")
                },
            ],
            max_bytes: Some(20),
        },
    )
    .unwrap();
    assert_eq!(exhausted.total_bytes, 19);
    assert_eq!(exhausted.files[0].body(), "1: alpha1\n");
    assert_eq!(exhausted.files[1].body(), "2: beta2\n");
    assert!(matches!(
        &exhausted.files[0],
        ReadFileItemOutput::Ok {
            ranges,
            ..
        } if ranges == &[[1,1]]
    ));
    assert_eq!(exhausted.files[0].next().unwrap().ranges, [[2, 3]]);

    let trav = execute(
        &engine,
        ReadFilesArgs {
            files: vec![item("a.txt"), item("../outside/secret.txt")],
            max_bytes: Some(1),
        },
    );
    assert!(matches!(trav, Err(ToolError::PermissionDenied(_))));

    let ext = execute(
        &engine,
        ReadFilesArgs {
            files: vec![item("a.txt"), item("escape.txt")],
            max_bytes: Some(1),
        },
    );
    assert!(matches!(ext, Err(ToolError::PermissionDenied(_))));

    let window = execute(
        &engine,
        ReadFilesArgs {
            files: vec![ReadFileItem {
                ranges: vec![[1, 2]],
                ..item("a.txt")
            }],
            max_bytes: None,
        },
    )
    .unwrap();
    assert!(matches!(
        &window.files[0],
        ReadFileItemOutput::Ok {
            version,
            total_lines: 3,
            content,
            ..
        } if content == "1: alpha1\n2: alpha2\n"
            && version == &FileVersion::from_digest(&Sha256::digest(b"alpha1\nalpha2\nalpha3\n"))
    ));
}

#[test]
fn read_files_version_preconditions_and_render() {
    let ws = TempDir::new("version");
    fs::write(ws.0.join("page.txt"), "p1\np2\np3\n").unwrap();
    fs::write(ws.0.join("other.txt"), "other\n").unwrap();
    let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

    let full = execute(
        &engine,
        ReadFilesArgs {
            files: vec![item("page.txt")],
            max_bytes: None,
        },
    )
    .unwrap();
    let version = match &full.files[0] {
        ReadFileItemOutput::Ok {
            version,
            total_lines: 3,
            ..
        } => version.clone(),
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(version.to_string().len(), 16);

    let unchanged = execute(
        &engine,
        ReadFilesArgs {
            files: vec![ReadFileItem {
                known_version: Some(version.clone()),
                ..item("page.txt")
            }],
            max_bytes: None,
        },
    )
    .unwrap();
    assert_eq!(
        unchanged.files[0],
        ReadFileItemOutput::Unchanged {
            path: "page.txt".into(),
            version: version.clone(),
        }
    );

    let batch_conflict = execute(
        &engine,
        ReadFilesArgs {
            files: vec![
                ReadFileItem {
                    version: Some(FileVersion("0".repeat(16))),
                    known_version: Some(version.clone()),
                    ..item("page.txt")
                },
                item("other.txt"),
            ],
            max_bytes: None,
        },
    )
    .unwrap();
    assert!(matches!(
        &batch_conflict.files[0],
        ReadFileItemOutput::Conflict { current_version, .. } if current_version == &version
    ));
    assert!(matches!(
        &batch_conflict.files[1],
        ReadFileItemOutput::Ok { .. }
    ));

    let part = execute(
        &engine,
        ReadFilesArgs {
            files: vec![ReadFileItem {
                max_bytes: Some(8),
                ..item("page.txt")
            }],
            max_bytes: None,
        },
    )
    .unwrap();
    let next = part.files[0].next().unwrap();
    assert_eq!(next.ranges, [[2, 3]]);
    assert_eq!(next.version, version);
    fs::write(ws.0.join("page.txt"), "p1\np2\np3-CHANGED\n").unwrap();
    let resumed = execute(
        &engine,
        ReadFilesArgs {
            files: vec![serde_json::from_value(serde_json::json!(next)).unwrap()],
            max_bytes: None,
        },
    );
    assert!(matches!(resumed, Err(ToolError::Conflict(_))));

    // Render parity (single + multi)
    let single_rendered = render(&ReadFilesOutput {
        files: vec![ReadFileItemOutput::Ok {
            path: "src/main.rs".into(),
            version: FileVersion("abcd1234abcd1234".into()),
            total_lines: 10,
            ranges: vec![[1, 2]],
            next: None,
            content: "1: fn main() {}\n2: // end\n".into(),
        }],
        total_bytes: 25,
        budget_bytes: 100,
        truncated: false,
    });
    assert_eq!(
        single_rendered,
        "# src/main.rs (lines 1-2/10, version: abcd1234abcd1234)\n1: fn main() {}\n2: // end"
    );

    let multi_rendered = render(&ReadFilesOutput {
        files: vec![
            ReadFileItemOutput::Ok {
                path: "a.rs".into(),
                version: FileVersion("a".repeat(16)),
                total_lines: 1,
                ranges: vec![[1, 1]],
                next: None,
                content: "1: a\n".into(),
            },
            ReadFileItemOutput::Error {
                path: "missing.rs".into(),
                error: "not found".into(),
            },
            ReadFileItemOutput::Skipped {
                next: NextRead {
                    path: "b.rs".into(),
                    ranges: vec![[3, 5]],
                    version: FileVersion("b".repeat(16)),
                },
            },
            ReadFileItemOutput::Unchanged {
                path: "same.rs".into(),
                version: FileVersion("cafecafecafecafe".into()),
            },
            ReadFileItemOutput::Conflict {
                path: "stale.rs".into(),
                current_version: FileVersion("beef".repeat(4)),
                error: "mismatch".into(),
            },
        ],
        total_bytes: 5,
        budget_bytes: 100,
        truncated: true,
    });
    assert!(multi_rendered.contains("# read_files (5 files, 5/100 bytes, truncated)"));
    assert!(multi_rendered.contains("## a.rs (lines 1-1/1, version: aaaaaaaaaaaaaaaa)\n1: a"));
    assert!(multi_rendered.contains("## missing.rs [error: not found]"));
    assert!(multi_rendered.contains("## b.rs [skipped: budget exhausted]\nnext: {"));
    assert!(multi_rendered.contains("## same.rs (unchanged, version: cafecafecafecafe)"));
    assert!(
        multi_rendered
            .contains("## stale.rs [conflict: file changed, current version: beefbeefbeefbeef]")
    );
}
