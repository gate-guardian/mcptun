use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SUPPORTED_MCP_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
pub const DEFAULT_POST_INIT_MCP_VERSION: &str = "2025-03-26";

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

/// Validates the `MCP-Protocol-Version` header on post-initialize HTTP requests.
///
/// Per MCP 2025-11-25 HTTP transport rules, when `MCP-Protocol-Version` is omitted
/// and the negotiated version cannot be determined by other means, the server assumes
/// `2025-03-26` for backwards compatibility; unrecognized or unsupported versions must
/// be rejected with HTTP 400.
pub fn validate_protocol_version(header: Option<&str>) -> Result<&'static str, String> {
    let Some(req) = header else {
        return Ok(DEFAULT_POST_INIT_MCP_VERSION);
    };
    for &supported in SUPPORTED_MCP_VERSIONS {
        if supported == req {
            return Ok(supported);
        }
    }
    Err(format!(
        "unsupported MCP-Protocol-Version '{req}'; supported: {}",
        SUPPORTED_MCP_VERSIONS.join(", ")
    ))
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
    pub fn err(
        id: Option<Value>,
        code: i64,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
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

#[cfg(test)]
mod tests {
    use super::{negotiate_protocol_version, validate_protocol_version};

    #[test]
    fn negotiates_supported_and_rejects_unsupported_mcp_versions() {
        assert_eq!(negotiate_protocol_version(None), "2025-11-25");
        assert_eq!(negotiate_protocol_version(Some("2025-11-25")), "2025-11-25");
        assert_eq!(negotiate_protocol_version(Some("2025-06-18")), "2025-06-18");
        assert_eq!(negotiate_protocol_version(Some("2025-03-26")), "2025-03-26");

        let from_2026 = negotiate_protocol_version(Some("2026-07-28"));
        assert_eq!(from_2026, "2025-11-25");
        assert_ne!(from_2026, "2026-07-28");

        assert_eq!(negotiate_protocol_version(Some("1999-01-01")), "2025-11-25");
    }

    #[test]
    fn validates_post_init_protocol_version_strictly() {
        assert_eq!(validate_protocol_version(None), Ok("2025-03-26"));
        assert_eq!(
            validate_protocol_version(Some("2025-11-25")),
            Ok("2025-11-25")
        );
        assert_eq!(
            validate_protocol_version(Some("2025-06-18")),
            Ok("2025-06-18")
        );
        assert_eq!(
            validate_protocol_version(Some("2025-03-26")),
            Ok("2025-03-26")
        );

        assert!(validate_protocol_version(Some("2026-07-28")).is_err());
        assert!(validate_protocol_version(Some("invalid")).is_err());
        assert!(validate_protocol_version(Some("")).is_err());
    }
}
