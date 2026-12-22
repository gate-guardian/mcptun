mod workspace;

use std::fs;
use std::sync::Arc;

use mcptun_protocol::{Capabilities, ToolErrorCode, ToolOutcome};
use serde_json::json;

use super::Mount;
use crate::test_support::TempDir;

fn started_id(outcome: ToolOutcome, prefix: &str) -> String {
    let Some(text) = outcome.first_text() else {
        panic!("expected {prefix}, got {outcome:?}");
    };
    text.strip_prefix(prefix)
        .unwrap_or_else(|| panic!("missing {prefix} in {text}"))
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn expired_write_output_keeps_its_receipt_and_does_not_reapply_the_edit() {
    use mcptun_runtime::output::OutputStore;
    use std::time::Duration;

    let ws = TempDir::new("expired-write");
    let mut engine = Mount::open(&ws.0, Capabilities::read_write()).unwrap();
    let ttl = Duration::from_millis(50);
    engine.tasks.outputs = Arc::new(OutputStore::with_limits(64 * 1024, ttl));
    let engine = Arc::new(engine);
    let changes: Vec<_> = (0..16)
        .map(|index| {
            json!({
                "path":format!("file-{index}"), "content":"first"
            })
        })
        .collect();
    let args = json!({"request_key":"write-once","writes":changes});
    let first = engine
        .admit("change_files", args.clone(), |_| {})
        .unwrap()
        .run_with_budget(2400)
        .await;
    let ToolOutcome::Report {
        is_error: false,
        structured,
        ..
    } = first
    else {
        panic!("{first:?}")
    };
    let id = structured["outputs"][0]["path"].as_str().unwrap();
    let read = json!({"files":[{"path":id}]});
    fs::write(ws.0.join("file-0"), "changed later").unwrap();
    tokio::time::sleep(ttl + Duration::from_millis(10)).await;
    assert!(matches!(
        engine.call("read_files", read).await,
        ToolOutcome::Rejected {
            status: ToolErrorCode::InvalidInput,
            ..
        }
    ));
    let recovered = engine
        .call(
            "jobs",
            json!({"action":"recover","request_key":"write-once"}),
        )
        .await;
    assert!(recovered.first_text().unwrap().contains("status=ok"));
    let replayed = engine.call("change_files", args).await;
    assert!(replayed.first_text().unwrap().contains("## created file-0"));
    assert_eq!(
        fs::read_to_string(ws.0.join("file-0")).unwrap(),
        "changed later"
    );
}

#[tokio::test]
async fn image_reads_return_image_blocks_and_only_original_segments_advance_offset() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use mcptun_protocol::ContentBlock;

    let ws = TempDir::new("images");
    let engine = Arc::new(Mount::open(&ws.0, Capabilities::read_only()).unwrap());
    let png = STANDARD.decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=").unwrap();
    let meta = engine
        .tasks
        .outputs
        .put("tiny.png", "image/png", &png)
        .unwrap();
    for thumbnail in [true, false] {
        let response = engine
            .call(
                "read_files",
                json!({"files":[{"path":meta.path, "thumbnail":thumbnail}]}),
            )
            .await;
        let ToolOutcome::Report {
            content,
            structured,
            ..
        } = response
        else {
            panic!("{response:?}")
        };
        assert!(
            matches!(&content[1], ContentBlock::Image {mime_type, ..} if mime_type == "image/png")
        );
        assert_eq!(structured["complete"], !thumbnail);
        assert_eq!(
            structured["next_offset"],
            if thumbnail { 0 } else { png.len() }
        );
    }
}

#[tokio::test]
async fn output_uris_allow_mixed_text_reads_without_granting_workspace_access() {
    let ws = TempDir::new("output-scopes");
    fs::write(ws.0.join("source"), "shared\n").unwrap();
    for read in [true, false] {
        let engine = Arc::new(
            Mount::open(
                &ws.0,
                Capabilities {
                    read,
                    ..Capabilities::read_write()
                },
            )
            .unwrap(),
        );
        let uri = engine
            .tasks
            .outputs
            .put("result.log", "text/plain", b"first\nshared\nlast\n")
            .unwrap()
            .path;
        let out = engine
            .call(
                "read_files",
                json!({"files":[{"path":uri,"tail_lines":2}],"max_bytes":10}),
            )
            .await;
        let ToolOutcome::Report { structured, .. } = out else {
            panic!("{out:?}")
        };
        let next = &structured["files"][0]["next"];
        assert_eq!(next["path"], uri);
        let page = engine.call("read_files", json!({"files":[next]})).await;
        assert!(page.first_text().unwrap().contains("3: last"));
        let search = engine
            .call(
                "search",
                json!({"paths":[uri],"patterns":["shared"],"context_lines":1}),
            )
            .await;
        let body = search.first_text().unwrap();
        assert!(body.contains("first") && body.contains("last") && body.contains(&uri));
        for (tool, args) in [
            (
                "read_files",
                json!({"files":[{"path":"source"},{"path":uri}]}),
            ),
            (
                "search",
                json!({"patterns":["shared"],"paths":["source",uri]}),
            ),
        ] {
            let out = engine.call(tool, args).await;
            if read {
                let text = out.first_text().unwrap();
                assert!(text.contains("source") && text.contains(&uri), "{text}");
            } else {
                assert!(matches!(
                    out,
                    ToolOutcome::Rejected {
                        status: ToolErrorCode::PermissionDenied,
                        ..
                    }
                ));
            }
        }
        let edited = engine
            .call(
                "change_files",
                json!({"writes":[{"path":uri,"content":"bad"}]}),
            )
            .await;
        assert!(!matches!(
            edited,
            ToolOutcome::Report {
                is_error: false,
                ..
            }
        ));
    }
}
