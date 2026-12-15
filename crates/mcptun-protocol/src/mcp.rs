use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::capabilities::Capabilities;

pub const SUPPORTED_MCP_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
];

#[must_use]
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested {
        for &supported in SUPPORTED_MCP_VERSIONS {
            if supported == req {
                return supported;
            }
        }
    }
    SUPPORTED_MCP_VERSIONS[0]
}

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcResponse {
    #[must_use]
    pub fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    #[must_use]
    pub fn err(id: Option<Value>, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

/// Returns MCP tool definitions permitted by the workspace capability policy.
#[must_use]
pub fn tool_definitions(caps: &Capabilities) -> Vec<Value> {
    let mut tools = Vec::new();
    if caps.read {
        tools.push(json!({
            "name": "list_dir",
            "description": "List entries in a workspace directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative dir (default '.')." },
                    "max_entries": { "type": "integer", "minimum": 1, "maximum": 500, "description": "Default 200." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true
            }
        }));

        tools.push(json!({
            "name": "read_file",
            "description": "Read a UTF-8 workspace file with line numbers and optional SHA-256.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "start_line": { "type": "integer", "minimum": 1, "description": "1-based (default 1)." },
                    "end_line": { "type": "integer", "minimum": 1, "description": "1-based inclusive." },
                    "max_bytes": { "type": "integer", "minimum": 1, "maximum": 200000, "description": "Default 65536." },
                    "include_sha256": { "type": "boolean", "description": "Compute full-file SHA-256 (default true; set false for fast partial reads)." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true
            }
        }));

        tools.push(json!({
            "name": "search",
            "description": "Search regex/text in workspace (respects .gitignore). Supports context_lines and files_only.",
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string", "description": "Regex or literal fallback." },
                    "path": { "type": "string", "description": "Relative scope dir/file." },
                    "glob": { "type": "string", "description": "Filename glob (e.g. '*.rs')." },
                    "case_sensitive": { "type": "boolean", "description": "Default true." },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 200, "description": "Default 50." },
                    "context_lines": { "type": "integer", "minimum": 0, "maximum": 10, "description": "Lines before/after match (default 0)." },
                    "files_only": { "type": "boolean", "description": "Return matching file paths only (default false)." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true
            }
        }));

        tools.push(json!({
            "name": "find_files",
            "description": "Recursively find workspace files/dirs (respects .gitignore).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative start dir (default '.')." },
                    "glob": { "type": "string", "description": "Gitignore-style glob." },
                    "max_depth": { "type": "integer", "minimum": 1, "maximum": 20 },
                    "include_dirs": { "type": "boolean", "description": "Default true when max_depth set without glob." },
                    "max_results": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Default 200." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true
            }
        }));

        tools.push(json!({
            "name": "read_many_files",
            "description": "Batch read up to 20 workspace files sharing a total max_bytes budget.",
            "inputSchema": {
                "type": "object",
                "required": ["files"],
                "properties": {
                    "files": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 20,
                        "items": {
                            "type": "object",
                            "required": ["path"],
                            "properties": {
                                "path": { "type": "string" },
                                "start_line": { "type": "integer", "minimum": 1 },
                                "end_line": { "type": "integer", "minimum": 1 }
                            },
                            "additionalProperties": false
                        }
                    },
                    "max_bytes": { "type": "integer", "minimum": 1, "maximum": 200000, "description": "Shared total bytes (default 65536)." },
                    "max_bytes_per_file": { "type": "integer", "minimum": 1, "maximum": 200000 },
                    "include_sha256": { "type": "boolean", "description": "Compute full-file SHA-256 (default true)." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true
            }
        }));
    }

    if caps.edit {
        tools.push(json!({
            "name": "edit_file",
            "description": "Atomically edit an existing file with expected_sha256 lock using either old_text/new_text OR ordered edits array.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "expected_sha256"],
                "properties": {
                    "path": { "type": "string" },
                    "expected_sha256": { "type": "string", "description": "SHA-256 from read_file." },
                    "old_text": { "type": "string", "description": "Single-edit target (mutually exclusive with edits)." },
                    "new_text": { "type": "string", "description": "Single-edit replacement (mutually exclusive with edits)." },
                    "replace_all": { "type": "boolean", "description": "Default false." },
                    "edits": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 50,
                        "items": {
                            "type": "object",
                            "required": ["old_text", "new_text"],
                            "properties": {
                                "old_text": { "type": "string" },
                                "new_text": { "type": "string" },
                                "replace_all": { "type": "boolean" }
                            },
                            "additionalProperties": false
                        },
                        "description": "Sequential edits applied in memory (mutually exclusive with old_text/new_text)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false
            }
        }));

        tools.push(json!({
            "name": "write_file",
            "description": "Create new UTF-8 file (auto-creating parents) or atomically overwrite existing file (max 409600 bytes).",
            "inputSchema": {
                "type": "object",
                "required": ["path", "content"],
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "expected_sha256": { "type": "string", "description": "Required matching SHA-256 when overwriting; omit or pass null when creating a new file." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false
            }
        }));

        tools.push(json!({
            "name": "move_file",
            "description": "Move or rename a workspace file or dir (auto-creating dest parents).",
            "inputSchema": {
                "type": "object",
                "required": ["from", "to"],
                "properties": {
                    "from": { "type": "string" },
                    "to": { "type": "string" },
                    "overwrite": { "type": "boolean", "description": "Overwrite existing regular file (default false)." },
                    "expected_sha256": { "type": "string" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false
            }
        }));
    }

    if caps.delete {
        tools.push(json!({
            "name": "delete_file",
            "description": "Delete a regular workspace file (requires --allow-delete).",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "expected_sha256": { "type": "string" }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false
            }
        }));
    }

    if caps.exec {
        let rw_mode = if caps.edit { "read-write" } else { "read-only" };
        let net_mode = if caps.net { "enabled" } else { "disabled" };
        let desc = format!(
            "Run command directly via execve (no shell) in sandbox (mode: {rw_mode}, network: {net_mode}, max timeout 60s)."
        );
        tools.push(json!({
            "name": "exec_command",
            "description": desc,
            "inputSchema": {
                "type": "object",
                "required": ["program"],
                "properties": {
                    "program": { "type": "string", "description": "Command name on PATH or workspace-relative path (no absolute paths)." },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "cwd": { "type": "string", "description": "Relative subdir (default '.')." },
                    "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 60000, "description": "Default 15000, max 60000." }
                },
                "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": !caps.edit,
                "destructiveHint": caps.edit,
                "idempotentHint": false
            }
        }));
    }

    tools
}
