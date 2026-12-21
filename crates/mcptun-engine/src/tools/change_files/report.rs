use std::fmt::Write;
use std::time::Duration;

use mcptun_protocol::ToolErrorCode;
use mcptun_runtime::artifact::{ArtifactRef, ArtifactStore, MAX_ARTIFACT_BYTES};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use similar::{ChangeTag, TextDiff};

use super::preflight::{File, Plan};
use crate::ToolError;
use crate::runtime::report::{Outcome, Report};
use crate::tools::FileVersion;
use crate::tools::publication::{Failure, MoveSource, Prepared, Status};

const INLINE_DIFF: usize = 32 * 1024;
const MAX_DIAGNOSTICS: usize = 32;
const MAX_DIAGNOSTIC_BYTES: usize = 8192;

#[derive(Default)]
pub(super) struct Diagnostics {
    code: Option<ToolErrorCode>,
    shown: Vec<Value>,
    text: String,
    omitted: usize,
    first_omitted: Option<String>,
    last_omitted: Option<String>,
    unchecked: Vec<String>,
}

impl Diagnostics {
    pub fn count(&self) -> usize {
        self.shown.len() + self.omitted
    }

    pub fn invalid(&mut self, input: impl Into<String>, message: impl Into<String>) {
        self.push(input, ToolError::InvalidInput(message.into()));
    }

    pub fn unchecked(&mut self, input: String, reason: &str) {
        self.unchecked.push(input.clone());
        self.invalid(input, reason);
    }

    pub fn push(&mut self, input: impl Into<String>, error: ToolError) {
        let input = input.into();
        self.code.get_or_insert(error.error_code());
        let message = error.raw_message();
        let line = format!("\n{input}: {message}");
        if self.shown.len() >= MAX_DIAGNOSTICS
            || self.text.len() + line.len() > MAX_DIAGNOSTIC_BYTES
        {
            self.omitted += 1;
            self.first_omitted.get_or_insert_with(|| input.clone());
            self.last_omitted = Some(input);
            return;
        }
        self.text.push_str(&line);
        self.shown
            .push(json!({"input":input, "error_code":error.error_code(), "message":message}));
    }

    pub fn report(self) -> Report {
        let count = self.shown.len() + self.omitted;
        let mut text = format!(
            "# preflight failed ({count} errors, 0 files written){}",
            self.text
        );
        if let (Some(first), Some(last)) = (&self.first_omitted, &self.last_omitted) {
            write!(
                text,
                "\n{} more errors omitted ({first} to {last})",
                self.omitted
            )
            .unwrap();
        }
        if !self.unchecked.is_empty() {
            write!(text, "\nunchecked: {}", self.unchecked.join(", ")).unwrap();
        }
        let mut report = failed(text, self.code.unwrap(), "preflight_failed");
        report.facts.insert("errors".into(), self.shown.into());
        report.facts.insert("omitted".into(), self.omitted.into());
        if self.omitted > 0 {
            report.facts.insert(
                "omitted_range".into(),
                json!([self.first_omitted, self.last_omitted]),
            );
        }
        report
            .facts
            .insert("unchecked".into(), json!(self.unchecked));
        report
    }
}

fn failed(text: String, code: ToolErrorCode, result: &str) -> Report {
    let mut report = Report::from(text);
    report.outcome = Outcome::Error {
        error: report.text.lines().next().unwrap().to_owned(),
        error_code: Some(code),
        exit_code: None,
    };
    report.facts.insert("result".into(), result.into());
    report
}

impl File {
    fn details(&self) -> Value {
        let mut row = json!({"input":self.input, "path":self.path});
        if let Some((position, to)) = &self.moved {
            row["to"] = json!(to);
            if self.edited {
                row["move_input"] = json!(position);
            }
        }
        row
    }

    fn label(&self) -> String {
        match &self.moved {
            Some((_, to)) => format!("{} -> {to}", self.path),
            None => self.path.clone(),
        }
    }
}

pub(super) fn failure(plan: &Plan, failure: Failure) -> Report {
    let file = &plan.files[failure.index];
    let reverted = failure
        .statuses
        .iter()
        .filter(|&&s| s == Status::Reverted)
        .count();
    let inspect: Vec<_> = failure.inspect().map(|i| plan.files[i].label()).collect();
    let mut text = format!(
        "# commit failed at {} ({}): {}\n{reverted} reverted",
        file.input,
        file.label(),
        failure.error
    );
    let result = if inspect.is_empty() {
        text.push_str(", rollback complete. Re-read before retrying.");
        "rolled_back"
    } else {
        write!(
            text,
            ", rollback incomplete. Inspect before retrying: {}",
            inspect.join(", ")
        )
        .unwrap();
        "rollback_incomplete"
    };
    let mut report = failed(text, failure.error.error_code(), result);
    let rows: Vec<_> = plan
        .files
        .iter()
        .zip(failure.statuses)
        .enumerate()
        .map(|(i, (file, status))| {
            let mut row = file.details();
            row["status"] = json!(status);
            if i == failure.index {
                row["error"] = json!(failure.error.to_string());
            }
            row
        })
        .collect();
    report.facts.insert("files".into(), rows.into());
    report
        .facts
        .insert("failed_index".into(), failure.index.into());
    report
}

pub(super) struct Preview {
    rows: Vec<Value>,
    text: String,
    diff: String,
    artifact: Option<ArtifactRef>,
    changed: usize,
    readable: bool,
}

impl Preview {
    pub fn build(
        plan: &Plan,
        readable: bool,
        full: bool,
        store: &ArtifactStore,
    ) -> Result<Self, ToolError> {
        let mut diff = String::new();
        let mut rows = Vec::new();
        let mut text = String::new();
        let mut changed = 0;
        for (file, change) in plan.files.iter().zip(&plan.changes) {
            let mut row = file.details();
            let from = diff.len();
            let mut added = 0;
            let mut removed = 0;
            let mut version = None;
            let unchanged = change.unchanged();
            let (kind, old, new) = match change {
                Prepared::Write {
                    before,
                    after,
                    move_to,
                    ..
                } => {
                    let kind = if before.is_none() {
                        "created"
                    } else if move_to.is_some() {
                        "edited_and_moved"
                    } else if file.edited {
                        "edited"
                    } else {
                        "overwrote"
                    };
                    if let Some(s) = before {
                        row["previous_version"] = json!(FileVersion::from_hex(&s.sha256));
                    }
                    version = Some(FileVersion::from_digest(&Sha256::digest(after)));
                    (
                        kind,
                        before.as_ref().map(|s| s.bytes.as_slice()),
                        Some(after.as_slice()),
                    )
                }
                Prepared::Delete { before, .. } => {
                    row["previous_version"] = json!(FileVersion::from_hex(&before.sha256));
                    ("deleted", Some(before.bytes.as_slice()), None)
                }
                Prepared::Move { source, .. } => {
                    if let MoveSource::File { sha256, .. } = source {
                        version = Some(FileVersion::from_hex(sha256));
                    }
                    if file.edited {
                        row["edit_status"] = json!("unchanged");
                    }
                    ("moved", None, None)
                }
            };
            changed += usize::from(!unchanged);
            if readable && !unchanged {
                let to = file.moved.as_ref().map_or(&file.path, |(_, to)| to);
                if full && file.moved.is_some() {
                    writeln!(diff, "rename from {}\nrename to {to}", file.path).unwrap();
                }
                if old.is_some() || new.is_some() {
                    let labels = || {
                        let a =
                            old.map_or_else(|| "/dev/null".into(), |_| format!("a/{}", file.path));
                        let b = new.map_or_else(|| "/dev/null".into(), |_| format!("b/{to}"));
                        (a, b)
                    };
                    let left = std::str::from_utf8(old.unwrap_or_default());
                    let right = std::str::from_utf8(new.unwrap_or_default());
                    if let (Ok(left), Ok(right)) = (left, right)
                        && !left.contains('\0')
                        && !right.contains('\0')
                    {
                        let delta = TextDiff::configure()
                            .timeout(Duration::from_millis(100))
                            .diff_lines(left, right);
                        for line in delta.iter_all_changes() {
                            match line.tag() {
                                ChangeTag::Insert => added += 1,
                                ChangeTag::Delete => removed += 1,
                                ChangeTag::Equal => {}
                            }
                        }
                        if full {
                            let (a, b) = labels();
                            write!(diff, "{}", delta.unified_diff().header(&a, &b)).unwrap();
                        }
                    } else {
                        row["binary"] = json!(true);
                        if full {
                            let (a, b) = labels();
                            writeln!(diff, "Binary files {a} and {b} differ").unwrap();
                        }
                    }
                }
                if diff.len() > MAX_ARTIFACT_BYTES {
                    return Err(ToolError::InvalidInput(
                        "full diff exceeds 64 MiB; split the batch before writing".into(),
                    ));
                }
            }
            let label = if unchanged { "unchanged" } else { kind };
            write!(text, "\n## {label} {}", file.label()).unwrap();
            if readable {
                write!(text, " (+{added} -{removed})").unwrap();
                row["added"] = added.into();
                row["removed"] = removed.into();
            }
            if let Some(v) = version {
                write!(text, " version: {v}").unwrap();
                row["version"] = json!(v);
            }
            row["kind"] = kind.into();
            row["diff_truncated"] = (diff.len() > INLINE_DIFF && diff.len() != from).into();
            rows.push(row);
        }
        let artifact = if diff.len() > INLINE_DIFF {
            let meta = store.put("changes.diff", "text/plain", diff.as_bytes())?;
            diff.truncate(diff.floor_char_boundary(INLINE_DIFF));
            Some(meta)
        } else {
            None
        };
        Ok(Self {
            rows,
            text,
            diff,
            artifact,
            changed,
            readable,
        })
    }

    pub fn discard(self, store: &ArtifactStore) {
        if let Some(meta) = self.artifact {
            store.discard_unpublished(&meta);
        }
    }

    pub fn report(mut self, plan: &Plan, dry_run: bool) -> Report {
        let result = if dry_run { "preview" } else { "committed" };
        for (row, change) in self.rows.iter_mut().zip(&plan.changes) {
            row["status"] = json!(if change.unchanged() {
                Status::Unchanged
            } else if dry_run {
                Status::Preview
            } else {
                Status::Applied
            });
        }
        let mut report = Report::from(format!(
            "# change_files ({result}, {} changed){}",
            self.changed, self.text
        ));
        report.facts.insert("result".into(), result.into());
        report.facts.insert("changed".into(), self.changed.into());
        report.facts.insert("files".into(), self.rows.into());
        if !self.readable {
            report
                .facts
                .insert("diff_unavailable".into(), "read required".into());
        }
        report
            .facts
            .insert("diff_truncated".into(), self.artifact.is_some().into());
        if let Some(meta) = self.artifact {
            write!(
                report.text,
                "\nDiff truncated. Full diff: jobs.read_artifact artifact_id={}",
                meta.artifact_id
            )
            .unwrap();
            report.facts.insert("artifacts".into(), json!([meta]));
        }
        if !self.diff.is_empty() {
            report.text.push('\n');
            report.text.push_str(&self.diff);
        }
        report
    }
}
