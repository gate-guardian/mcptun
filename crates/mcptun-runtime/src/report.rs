use mcptun_protocol::{ContentBlock, ReportPhase, ToolErrorCode, ToolOutcome};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ToolError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Cancelling,
    Ok,
    Failed,
    Cancelled,
    Timeout,
    Unknown,
}

impl JobStatus {
    pub fn is_done(self) -> bool {
        matches!(
            self,
            Self::Ok | Self::Failed | Self::Cancelled | Self::Timeout | Self::Unknown
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Cancelling => "cancelling",
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Exec,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepResult {
    pub index: usize,
    pub kind: StepKind,
    #[serde(flatten)]
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<TestEvidence>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(try_from = "Vec<u8>")]
#[schemars(extend("minItems" = 1))]
pub struct AllowedExitCodes(Vec<u8>);

impl Default for AllowedExitCodes {
    fn default() -> Self {
        Self(vec![0])
    }
}

impl TryFrom<Vec<u8>> for AllowedExitCodes {
    type Error = &'static str;

    fn try_from(codes: Vec<u8>) -> Result<Self, Self::Error> {
        if codes.is_empty() {
            return Err("allowed_exit_codes must contain at least one exit code (default [0])");
        }
        Ok(Self(codes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Ok {
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
    Error {
        error: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        error_code: Option<ToolErrorCode>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
    Signaled,
    Cancelled,
    Timeout,
    Unknown {
        error: String,
    },
}

impl Outcome {
    pub fn exited(code: i32, allowed: &AllowedExitCodes) -> Self {
        if u8::try_from(code).is_ok_and(|value| allowed.0.contains(&value)) {
            Self::Ok {
                exit_code: Some(code),
            }
        } else {
            Self::Error {
                error: format!("command exited with code {code}"),
                error_code: None,
                exit_code: Some(code),
            }
        }
    }

    pub fn exit_code(&self) -> Option<i32> {
        match self {
            Self::Ok { exit_code } | Self::Error { exit_code, .. } => *exit_code,
            Self::Signaled | Self::Cancelled | Self::Timeout | Self::Unknown { .. } => None,
        }
    }
}

impl From<ToolError> for Outcome {
    fn from(err: ToolError) -> Self {
        Self::Error {
            error_code: Some(err.error_code()),
            error: err.to_string(),
            exit_code: None,
        }
    }
}

/// The transcript may be truncated independently of the execution facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub outcome: Outcome,
    pub text: String,
    pub attachments: Vec<ContentBlock>,
    pub evidence: Option<TestEvidence>,
    pub phase: ReportPhase,
    pub facts: Map<String, Value>,
}

impl Report {
    pub fn execution(
        text: String,
        outcome: Outcome,
        evidence: Option<TestEvidence>,
        job_id: Option<&str>,
    ) -> Self {
        let mut report = Self::from(text);
        if let Some(id) = job_id {
            report.facts.insert("job_id".into(), json!(id));
        }
        report.outcome = outcome;
        report.evidence = evidence;
        report
    }

    pub fn failed_job(job_id: &str, error: ToolError) -> Self {
        let tagged = error.with_job_id(job_id);
        Self::execution(tagged.to_string(), tagged.into(), None, Some(job_id))
    }

    pub fn submission(mut self, id: &str, status: JobStatus) -> Self {
        self.facts.insert("job_id".into(), json!(id));
        self.facts.insert("status".into(), json!(status));
        if !status.is_done() {
            self.phase = ReportPhase::Accepted;
        } else if status != JobStatus::Ok && matches!(self.outcome, Outcome::Ok { .. }) {
            self.outcome = match status {
                JobStatus::Cancelled => Outcome::Cancelled,
                JobStatus::Timeout => Outcome::Timeout,
                JobStatus::Unknown => Outcome::Unknown {
                    error: format!("job {id} result could not be confirmed"),
                },
                _ => Outcome::Error {
                    error: format!("job {id} {}", status.as_str()),
                    error_code: None,
                    exit_code: None,
                },
            };
        }
        self
    }

    pub fn into_wire(mut self) -> ToolOutcome {
        let status = match &self.outcome {
            Outcome::Ok { .. } => "ok",
            Outcome::Error { error_code, .. } => {
                if let Some(code) = error_code {
                    self.facts.insert("error_code".into(), json!(code));
                }
                "failed"
            }
            Outcome::Signaled => "signaled",
            Outcome::Cancelled => "cancelled",
            Outcome::Timeout => "timeout",
            Outcome::Unknown { .. } => "unknown",
        };
        self.facts.entry("status").or_insert_with(|| json!(status));
        if let Some(code) = self.outcome.exit_code() {
            self.facts.insert("exit_code".into(), json!(code));
        }
        if let Some(evidence) = self.evidence {
            self.facts.insert("evidence".into(), json!(evidence));
        }
        let mut content = vec![ContentBlock::Text { text: self.text }];
        content.append(&mut self.attachments);
        ToolOutcome::Report {
            phase: self.phase,
            is_error: !matches!(self.outcome, Outcome::Ok { .. }),
            content,
            structured: self.facts,
        }
    }
}

impl From<String> for Report {
    fn from(text: String) -> Self {
        Self {
            outcome: Outcome::Ok { exit_code: None },
            text,
            attachments: Vec::new(),
            evidence: None,
            phase: ReportPhase::Done,
            facts: Map::new(),
        }
    }
}

impl From<Outcome> for Report {
    fn from(outcome: Outcome) -> Self {
        Self {
            outcome,
            ..Self::from(String::new())
        }
    }
}

impl From<ToolError> for Report {
    fn from(error: ToolError) -> Self {
        Outcome::from(error).into()
    }
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum TestEvidence {
    Passed {
        passed: u64,
        #[serde(default, skip_serializing_if = "is_zero")]
        ignored: u64,
    },
    Failed {
        passed: u64,
        failed: u64,
        #[serde(default, skip_serializing_if = "is_zero")]
        ignored: u64,
    },
    Inconclusive {
        reason: Inconclusive,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Inconclusive {
    ZeroTestsRun,
    IncompleteOutput,
}

impl std::fmt::Display for TestEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passed { passed, ignored } => {
                write!(f, "tests=passed passed={passed} failed=0")?;
                if *ignored != 0 {
                    write!(f, " ignored={ignored}")?;
                }
                Ok(())
            }
            Self::Failed {
                passed,
                failed,
                ignored,
            } => {
                write!(f, "tests=failed passed={passed} failed={failed}")?;
                if *ignored != 0 {
                    write!(f, " ignored={ignored}")?;
                }
                Ok(())
            }
            Self::Inconclusive { reason } => {
                let reason = match reason {
                    Inconclusive::ZeroTestsRun => "zero_tests_run",
                    Inconclusive::IncompleteOutput => "incomplete_output",
                };
                write!(f, "tests=inconclusive reason={reason}")
            }
        }
    }
}
