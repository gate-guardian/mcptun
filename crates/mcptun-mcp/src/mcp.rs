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
    #[serde(default, deserialize_with = "request_id")]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<RequestParams>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestParams {
    pub protocol_version: Option<String>,
    pub name: Option<String>,
    #[serde(default = "empty_arguments", deserialize_with = "arguments")]
    pub arguments: Value,
}

fn empty_arguments() -> Value {
    Value::Object(Default::default())
}

// The intent of a duplicate discriminator cannot be recovered from a Value.
fn arguments<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Value, D::Error> {
    struct Arguments;
    impl<'de> serde::de::Visitor<'de> for Arguments {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an arguments object")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Value, M::Error> {
            let mut args = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if key == "action" && args.contains_key(&key) {
                    return Err(serde::de::Error::duplicate_field("action"));
                }
                args.insert(key, map.next_value()?);
            }
            Ok(Value::Object(args))
        }
    }
    de.deserialize_map(Arguments)
}

fn request_id<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<Value>, D::Error> {
    let value = Value::deserialize(de)?;
    if value.is_string() || value.is_i64() || value.is_u64() {
        Ok(Some(value))
    } else {
        Err(serde::de::Error::custom(
            "request id must be a string or integer",
        ))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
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
