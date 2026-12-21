pub mod jsonrpc;
pub mod mcp;
pub mod schema;

pub use jsonrpc::{
    McpHttpOutcome, McpRejection, ToolResultFuture, extract_bearer, handle_mcp_jsonrpc, mcp_delete,
    mcp_get_disallowed,
};
pub use mcp::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, SUPPORTED_MCP_VERSIONS,
    negotiate_protocol_version, validate_protocol_version,
};

/// Native clients omit Origin. Browsers must use the configured server origin.
pub fn origin_allowed(headers: &axum::http::HeaderMap, origin: &str) -> bool {
    let mut values = headers.get_all(axum::http::header::ORIGIN).iter();
    match values.next() {
        None => true,
        Some(value) => value == origin && values.next().is_none(),
    }
}

/// A direct HTTP listener can be reached by its IP or a matching local name.
pub fn listener_origin_allowed(
    headers: &axum::http::HeaderMap,
    listen: std::net::SocketAddr,
) -> bool {
    use axum::http::{header, uri::Authority};
    if !headers.contains_key(header::ORIGIN) {
        return true;
    }
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.parse::<Authority>().ok())
    else {
        return false;
    };
    let name = host.host();
    let matches_listener = listen.ip().is_unspecified()
        || (listen.ip().is_loopback() && name == "localhost")
        || name.trim_matches(['[', ']']).parse().ok() == Some(listen.ip());
    matches_listener
        && host.port_u16().unwrap_or(80) == listen.port()
        && origin_allowed(headers, &format!("http://{host}"))
}

#[cfg(test)]
mod tests {
    use super::listener_origin_allowed;
    use axum::http::{HeaderMap, header};

    #[test]
    fn browser_origins_match_the_request_host_and_bound_listener() {
        for (bind, host, allowed) in [
            ("127.0.0.1:8788", "localhost:8788", true),
            ("127.0.0.1:8788", "localhost:8787", false),
            ("127.0.0.1:8788", "other.example:8788", false),
            ("[::1]:80", "[::1]", true),
            ("0.0.0.0:8788", "192.0.2.1:8788", true),
        ] {
            let mut headers = HeaderMap::new();
            let bind = bind.parse().unwrap();
            headers.insert(header::HOST, host.parse().unwrap());
            headers.insert(header::ORIGIN, format!("http://{host}").parse().unwrap());
            assert_eq!(listener_origin_allowed(&headers, bind), allowed, "{host}");
            headers.append(header::ORIGIN, "null".parse().unwrap());
            assert!(!listener_origin_allowed(&headers, bind));
        }
    }
}
