use super::validate_redirect_uri;
use crate::state::{OAuthClientRecord, RelayState};
use serde::Deserialize;
use std::{net::IpAddr, time::Duration};
use url::Url;
const MAX_CIMD_BYTES: usize = 32 * 1024;
#[derive(Debug, Deserialize)]
struct CimdDocument {
    client_id: String,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

pub(super) async fn resolve_client(
    state: &RelayState,
    client_id: &str,
) -> Result<OAuthClientRecord, String> {
    if let Some(existing) = state.get_oauth_client(client_id).await {
        return Ok(existing);
    }
    if client_id.starts_with("https://") {
        let doc = fetch_cimd_document(client_id).await?;
        return state
            .upsert_cimd_client(
                doc.client_id,
                doc.client_name.unwrap_or_else(|| client_id.to_string()),
                doc.redirect_uris,
            )
            .await;
    }
    Err(format!("unknown OAuth client_id '{client_id}'"))
}

async fn fetch_cimd_document(client_id: &str) -> Result<CimdDocument, String> {
    tokio::time::timeout(Duration::from_secs(5), fetch_metadata(client_id))
        .await
        .map_err(|_| "CIMD metadata request timed out".to_string())?
}

async fn fetch_metadata(client_id: &str) -> Result<CimdDocument, String> {
    let url = Url::parse(client_id).map_err(|e| format!("invalid CIMD client_id URL: {e}"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.path() == "/"
    {
        return Err("CIMD requires an HTTPS document URL without credentials or fragment".into());
    }
    let host = url
        .domain()
        .ok_or_else(|| "CIMD requires a public DNS hostname".to_string())?;
    if !host.contains('.')
        || host.ends_with('.')
        || [".localhost", ".local", ".internal"]
            .iter()
            .any(|s| host.ends_with(s))
    {
        return Err("CIMD URL host is not publicly routable".into());
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let resolved: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("CIMD DNS lookup failed: {e}"))?
        .collect();
    if resolved.is_empty() || !resolved.iter().all(|addr| is_public_ip(addr.ip())) {
        return Err("CIMD requires publicly routable addresses".into());
    }

    let client = reqwest::Client::builder()
        .no_proxy()
        .resolve_to_addrs(host, &resolved)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let resp = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("failed to fetch CIMD metadata: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("CIMD endpoint returned HTTP {}", resp.status()));
    }
    read_cimd_document(resp, client_id).await
}

async fn read_cimd_document(
    mut resp: reqwest::Response,
    client_id: &str,
) -> Result<CimdDocument, String> {
    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed reading CIMD body: {e}"))?
    {
        if chunk.len() > MAX_CIMD_BYTES - bytes.len() {
            return Err("CIMD metadata document exceeds 32 KiB limit".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    let doc: CimdDocument =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid CIMD JSON metadata: {e}"))?;
    if doc.client_id != client_id {
        return Err("CIMD document client_id does not match requested client_id".into());
    }
    if doc.redirect_uris.is_empty() {
        return Err("CIMD document contains no redirect_uris".into());
    }
    for uri in &doc.redirect_uris {
        validate_redirect_uri(uri)?;
    }
    Ok(doc)
}

fn is_public_ip(ip: IpAddr) -> bool {
    // Limit metadata fetches to global unicast. IP literals are rejected by URL policy.
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_documentation()
                && !matches!(
                    v4.octets(),
                    [0 | 127 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(v6) => {
            matches!(v6.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn cimd_byte_limit_allows_exact_fit_and_rejects_one_extra_byte() {
        const CLIENT: &str = "https://client.example/metadata";
        let doc =
            json!({"client_id": CLIENT, "redirect_uris": ["https://client.example/callback"]})
                .to_string();
        for extra in [0, 1] {
            let mut body = doc.as_bytes().to_vec();
            body.resize(MAX_CIMD_BYTES + extra, b' ');
            let response = axum::http::Response::new(body);
            let result = read_cimd_document(response.into(), CLIENT).await;
            if extra == 0 {
                assert_eq!(result.unwrap().client_id, CLIENT);
            } else {
                assert!(result.is_err_and(|err| err.contains("32 KiB")));
            }
        }
    }
}
