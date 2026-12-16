use tracing::warn;
use url::Url;

pub(super) fn resolve_proxy_for(scheme: &str, host: &str) -> Option<Url> {
    let no_proxy = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    if should_bypass_proxy(host, &no_proxy) {
        return None;
    }

    let candidates: &[&str] = if scheme == "wss" {
        &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    };

    for var in candidates {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = if trimmed.contains("://") {
                trimmed.to_string()
            } else {
                format!("http://{trimmed}")
            };
            if let Ok(parsed) = Url::parse(&normalized) {
                if parsed.scheme() == "http" {
                    return Some(parsed);
                }
                warn!(env_var = %var, scheme = %parsed.scheme(), "ignoring unsupported proxy scheme; only http:// CONNECT proxies are supported");
            }
        }
    }
    None
}

#[must_use]
pub fn should_bypass_proxy(host: &str, no_proxy: &str) -> bool {
    let clean_host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if clean_host == "localhost" || clean_host == "127.0.0.1" || clean_host == "::1" {
        return true;
    }
    for raw_rule in no_proxy.split(',') {
        let rule = raw_rule.trim().to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }
        if let Some(prefix) = rule.strip_suffix(".*") {
            if clean_host.starts_with(prefix)
                && clean_host
                    .as_bytes()
                    .get(prefix.len())
                    .is_some_and(|b| *b == b'.')
            {
                return true;
            }
            continue;
        }
        if let Some(prefix) = rule.strip_suffix('*') {
            if clean_host.starts_with(prefix) {
                return true;
            }
            continue;
        }
        if let Some(suffix) = rule.strip_prefix("*.") {
            if clean_host == suffix || clean_host.ends_with(&format!(".{suffix}")) {
                return true;
            }
            continue;
        }
        if let Some(suffix) = rule.strip_prefix('.') {
            if clean_host == suffix || clean_host.ends_with(&format!(".{suffix}")) {
                return true;
            }
            continue;
        }
        if clean_host == rule || clean_host.ends_with(&format!(".{rule}")) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::should_bypass_proxy;

    #[test]
    fn no_proxy_matching_handles_loopback_wildcards_and_public_hosts() {
        let no_proxy = "*.local,172.16.*,192.168.*,127.*,localhost,<local>";
        assert!(should_bypass_proxy("localhost", no_proxy));
        assert!(should_bypass_proxy("127.0.0.1", no_proxy));
        assert!(should_bypass_proxy("192.168.1.5", no_proxy));
        assert!(should_bypass_proxy("printer.local", no_proxy));
        assert!(!should_bypass_proxy("mcp.example.com", no_proxy));
    }
}
