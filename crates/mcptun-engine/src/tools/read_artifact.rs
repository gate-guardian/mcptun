use crate::registry::{ToolAnnotations, ToolCapability, ToolDescription, ToolMeta, ToolRegistry};
use crate::{AdmissionClass, Mount, ToolError};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mcptun_protocol::ContentBlock;
use mcptun_runtime::artifact::ArtifactChunk;
use mcptun_runtime::report::Report;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Args {
    artifact_id: String,
    /// Last N whole lines of text within max_bytes. Requires offset=0 and no thumbnail.
    #[schemars(range(min = 1))]
    tail_lines: Option<usize>,
    #[serde(default)]
    offset: usize,
    #[schemars(range(min = 1, max = 524288))]
    max_bytes: Option<usize>,
    #[serde(default)]
    thumbnail: bool,
}

pub(super) fn register(registry: &mut ToolRegistry) {
    registry.register_async(ToolMeta {
        name:"read_artifact",capability:ToolCapability::Mount,
        description:ToolDescription::Static("Read a mount-owned text log, binary chunk or image preview. Pass next_offset as offset to continue."),
        annotations:ToolAnnotations::Static(||json!({"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true})),
    },execute,&[("",true,AdmissionClass::Query)]);
}

async fn execute(engine: std::sync::Arc<Mount>, args: Args) -> Result<Report, ToolError> {
    tokio::task::spawn_blocking(move || {
        engine.check_root_live()?;
        let chunk = engine.tasks.artifacts.read(
            &args.artifact_id,
            args.offset,
            args.max_bytes,
            args.thumbnail,
            args.tail_lines,
        )?;
        Ok(artifact_report(&chunk))
    })
    .await
    .map_err(|_| ToolError::Internal("artifact reader stopped".into()))?
}

fn artifact_report(chunk: &ArtifactChunk) -> Report {
    let meta = &chunk.artifact;
    let count = chunk.bytes.len();
    let next = if chunk.preview {
        0
    } else {
        chunk.offset + count
    };
    let complete = !chunk.preview && next == meta.length;
    let mut report = Report::from(format!(
        "artifact_id={} length={} sha256={} offset={} bytes={} next_offset={} complete={} thumbnail={}",
        meta.artifact_id,
        meta.length,
        meta.sha256,
        chunk.offset,
        count,
        next,
        complete,
        chunk.preview
    ));
    report.facts = json!({
        "artifact": meta, "offset": chunk.offset, "bytes": count,
        "next_offset": next, "complete": complete, "thumbnail": chunk.preview
    })
    .as_object()
    .unwrap()
    .clone();
    if chunk.text {
        report.facts.insert("encoding".into(), json!("utf8"));
        if chunk.tail_truncated {
            report.facts.insert("tail_truncated".into(), true.into());
            report.text.push_str(" tail_truncated=true");
        }
        report.attachments.push(ContentBlock::Text {
            text: std::str::from_utf8(&chunk.bytes)
                .expect("validated text page")
                .to_owned(),
        });
        return report;
    }
    let data = STANDARD.encode(&chunk.bytes);
    if chunk.preview
        || (complete
            && chunk.offset == 0
            && matches!(meta.mime_type.as_str(), "image/png" | "image/jpeg"))
    {
        report.attachments.push(ContentBlock::Image {
            data,
            mime_type: if chunk.preview {
                "image/png".into()
            } else {
                meta.mime_type.clone()
            },
        });
    } else {
        report.facts.insert("encoding".into(), json!("base64"));
        report.attachments.push(ContentBlock::Text { text: data });
    }
    report
}
