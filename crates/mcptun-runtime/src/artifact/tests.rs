use super::*;
use mcptun_protocol::{
    AgentMessage, MAX_FRAME_BYTES, ReportPhase, encode_frame, tool_result_budget,
};

fn frame(outcome: ToolOutcome) -> AgentMessage {
    AgentMessage::ToolResult {
        request_id: "r\"".into(),
        workspace_id: "workspace".into(),
        scope_id: "scope".into(),
        outcome,
    }
}

#[tokio::test]
async fn complete_envelope_boundary_includes_escapes_and_keeps_the_original_bytes() {
    let store = Arc::new(ArtifactStore::default());
    let budget = tool_result_budget("r\"", "workspace", "scope");
    let count = budget - encoded_size(&ToolOutcome::text(String::new()));
    let mut text = "\"".repeat(count / 2);
    if !count.is_multiple_of(2) {
        text.push('a');
    }
    let exact = store.fit(ToolOutcome::text(text.clone()), budget).await;
    assert_eq!(encode_frame(&frame(exact)).unwrap().len(), MAX_FRAME_BYTES);
    assert!(store.live().is_empty());
    text.push('x');
    let overflow = ToolOutcome::text(text.clone());
    assert_eq!(encoded_size(&frame(overflow.clone())), MAX_FRAME_BYTES + 1);
    let fitted = store.fit(overflow, budget).await;
    let ToolOutcome::Report { ref structured, .. } = fitted else {
        panic!()
    };
    let id = structured["artifacts"][0]["artifact_id"].as_str().unwrap();
    let mut assembled = Vec::new();
    while assembled.len() < text.len() {
        let page = store
            .read(
                id,
                assembled.len(),
                Some(MAX_ARTIFACT_READ_BYTES),
                false,
                None,
            )
            .unwrap();
        assert!(!page.bytes.is_empty());
        assert!(encoded_size(&std::str::from_utf8(&page.bytes).unwrap()) < MAX_FRAME_BYTES);
        assembled.extend(page.bytes);
    }
    assert!(assembled == text.as_bytes());
    encode_frame(&frame(fitted)).unwrap();
}

#[tokio::test]
async fn large_image_roundtrips_in_segments_and_thumbnail_is_a_real_png() {
    let mut n = 1_u32;
    let pixels = image::RgbImage::from_fn(600, 480, |_, _| {
        n = n.wrapping_mul(1664525).wrapping_add(1013904223);
        image::Rgb([(n >> 8) as u8, (n >> 16) as u8, (n >> 24) as u8])
    });
    let mut png = Cursor::new(Vec::new());
    pixels.write_to(&mut png, ImageFormat::Png).unwrap();
    let png = png.into_inner();
    assert!(png.len() < MAX_FRAME_BYTES && STANDARD.encode(&png).len() > MAX_FRAME_BYTES);
    let result = ToolOutcome::Report {
        phase: ReportPhase::Done,
        is_error: true,
        content: vec![ContentBlock::Image {
            data: STANDARD.encode(&png),
            mime_type: "image/png".into(),
        }],
        structured: [
            ("status".into(), json!("failed")),
            ("job_id".into(), json!("job_x")),
        ]
        .into_iter()
        .collect(),
    };
    let store = Arc::new(ArtifactStore::default());
    let fitted = store.fit(result, MAX_FRAME_BYTES).await;
    encode_frame(&frame(fitted.clone())).unwrap();
    let ToolOutcome::Report {
        structured,
        is_error: true,
        ..
    } = fitted
    else {
        panic!()
    };
    assert_eq!(structured["job_id"], "job_x");
    let meta = &structured["artifacts"][0];
    let id = meta["artifact_id"].as_str().unwrap();
    let preview = store
        .read(id, 0, Some(MAX_ARTIFACT_READ_BYTES), true, None)
        .unwrap();
    let decoded = image::load_from_memory(&preview.bytes).unwrap();
    assert_eq!(decoded.width(), 320);
    let mut data = vec![];
    while data.len() < png.len() {
        data.extend(
            store
                .read(id, data.len(), Some(75091), false, None)
                .unwrap()
                .bytes,
        );
    }
    assert_eq!(meta["sha256"], hex::encode(Sha256::digest(&data)));
    assert_eq!(png, data);
    assert!(
        store
            .read(id, data.len() + 1, Some(1), false, None)
            .is_err()
    );
    assert!(store.read(id, 1, Some(100), true, None).is_err());
    assert!(
        store
            .read(id, 0, Some(MAX_ARTIFACT_READ_BYTES + 1), false, None)
            .is_err()
    );
    assert!(
        ArtifactStore::default()
            .read(id, 0, Some(1), false, None)
            .is_err()
    );
}

#[tokio::test]
async fn quota_or_unsupported_preview_does_not_reinterpret_execution() {
    let store = Arc::new(ArtifactStore::with_limits(3, Duration::from_secs(3600)));
    let meta = store.put("../result.txt", "text/plain", b"abc").unwrap();
    assert_eq!(meta.name, "result.txt");
    assert!(
        store
            .read(&meta.artifact_id, 0, Some(100), true, None)
            .is_err()
    );
    assert!(store.put("extra", "text/plain", b"x").is_err());
    let result = ToolOutcome::Report {
        phase: ReportPhase::Done,
        is_error: true,
        content: vec![ContentBlock::Text {
            text: "x".repeat(MAX_FRAME_BYTES),
        }],
        structured: [
            ("exit_code".into(), json!(23)),
            ("details".into(), json!("x".repeat(MAX_FRAME_BYTES))),
        ]
        .into_iter()
        .collect(),
    };
    let fitted = store.fit(result, MAX_FRAME_BYTES).await;
    encode_frame(&frame(fitted.clone())).unwrap();
    let ToolOutcome::Report {
        structured,
        is_error: true,
        ..
    } = fitted
    else {
        panic!()
    };
    assert_eq!(structured["exit_code"], 23);
    assert_eq!(
        structured["content_unavailable"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        store
            .read(&meta.artifact_id, 1, Some(20), false, None)
            .unwrap()
            .bytes,
        b"bc"
    );
}

#[tokio::test]
async fn idle_expiry_closes_files_and_frees_quota() {
    let store = ArtifactStore::with_limits(3, Duration::from_millis(15));
    let meta = store
        .put("data", "application/octet-stream", b"abc")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !store.entries.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        store
            .read(&meta.artifact_id, 0, Some(1), false, None)
            .is_err()
    );
    store.put("data", "text/plain", b"xyz").unwrap();
}

#[test]
fn text_pages_preserve_bytes_and_tail_keeps_complete_lines() {
    let store = ArtifactStore::default();
    let body = format!("{}中文\r\nlast\n", "a".repeat(16383));
    let id = store
        .put("log", "text/plain; charset=utf-8", body.as_bytes())
        .unwrap()
        .artifact_id;
    let page = store.read(&id, 0, None, false, None).unwrap();
    assert!(page.text);
    assert_eq!(page.bytes.len(), 16383);
    let rest = store
        .read(&id, page.bytes.len(), None, false, None)
        .unwrap();
    assert_eq!([page.bytes, rest.bytes].concat(), body.as_bytes());
    assert!(store.read(&id, 16384, None, false, None).is_err());
    assert!(store.read(&id, 16383, Some(2), false, None).is_err());
    let tail = store.read(&id, 0, Some(5), false, Some(2)).unwrap();
    assert!(tail.tail_truncated);
    assert_eq!(tail.bytes, b"last\n");
    assert_eq!(tail.offset, body.len() - 5);
    assert!(store.read(&id, 0, Some(4), false, Some(1)).is_err());
    assert!(store.read(&id, 1, None, false, Some(1)).is_err());
    assert!(store.read(&id, 0, None, true, Some(1)).is_err());
    assert!(store.read(&id, 0, None, false, Some(0)).is_err());
    for text in ["", "一", "a\r\nb\r\n", "a\n\n", "a\nb"] {
        let meta = store.put("text", "text/plain", text.as_bytes()).unwrap();
        let tail = store
            .read(&meta.artifact_id, 0, None, false, Some(1))
            .unwrap();
        assert_eq!(
            tail.bytes,
            text.split_inclusive('\n')
                .next_back()
                .unwrap_or("")
                .as_bytes()
        );
        assert!(!tail.tail_truncated);
    }
    let binary = store.put("bad", "text/plain", &[0x61, 0xff]).unwrap();
    assert!(
        !store
            .read(&binary.artifact_id, 0, Some(1), false, None)
            .unwrap()
            .text
    );
    assert!(
        store
            .read(&binary.artifact_id, 0, None, false, Some(1))
            .is_err()
    );
    let json = store.put("object", "application/json", b"{}").unwrap();
    assert!(
        store
            .read(&json.artifact_id, 0, None, false, None)
            .unwrap()
            .text
    );
}
