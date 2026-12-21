use anyhow::{Context, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::info;

use crate::HANDSHAKE_TIMEOUT;
use crate::proxy::resolve_proxy_for;

pub(super) async fn connect_tcp_or_proxy(
    scheme: &str,
    target_host: &str,
    target_port: u16,
) -> anyhow::Result<TcpStream> {
    if let Some(proxy_url) = resolve_proxy_for(scheme, target_host) {
        let proxy_host = proxy_url
            .host_str()
            .context("proxy URL missing host")?
            .to_string();
        let proxy_port = proxy_url
            .port_or_known_default()
            .context("proxy URL missing port")?;
        let proxy_addr = format!("{proxy_host}:{proxy_port}");
        info!(proxy = %proxy_addr, target = %format!("{target_host}:{target_port}"), "connecting via HTTP CONNECT proxy");

        let mut stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&proxy_addr))
            .await
            .with_context(|| format!("timed out connecting to proxy {proxy_addr}"))?
            .with_context(|| format!("failed to connect to proxy {proxy_addr}"))?;
        configure_tcp_socket(&stream);

        let authority = format!("{target_host}:{target_port}");
        let req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );
        tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.write_all(req.as_bytes()))
            .await
            .context("timed out writing HTTP CONNECT to proxy")??;

        let mut buf = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            loop {
                let n = stream.read(&mut byte).await?;
                if n == 0 {
                    bail!("proxy closed connection during CONNECT handshake");
                }
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
                if buf.len() > 8192 {
                    bail!("proxy CONNECT response headers exceeded 8 KiB");
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("timed out waiting for proxy CONNECT response")??;

        validate_connect_response(&buf)?;
        Ok(stream)
    } else {
        let addr = format!("{target_host}:{target_port}");
        let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&addr))
            .await
            .with_context(|| format!("timed out connecting TCP to {addr}"))?
            .with_context(|| format!("failed to connect TCP to {addr}"))?;
        configure_tcp_socket(&stream);
        Ok(stream)
    }
}

fn configure_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(30))
        .with_interval(std::time::Duration::from_secs(10));
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

fn validate_connect_response(raw: &[u8]) -> anyhow::Result<()> {
    let header_str = std::str::from_utf8(raw).context("non-UTF-8 proxy CONNECT response")?;
    let status_line = header_str
        .lines()
        .next()
        .context("empty proxy CONNECT response")?;
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .with_context(|| format!("malformed proxy status line: '{status_line}'"))?;
    if !(200..300).contains(&code) {
        bail!("proxy CONNECT failed: '{status_line}'");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_connect_response;

    #[test]
    fn connect_response_validation() {
        for code in [200, 204, 299] {
            let response = format!("HTTP/1.1 {code} Connection established\r\n\r\n");
            assert!(
                validate_connect_response(response.as_bytes()).is_ok(),
                "{code}"
            );
        }
        for code in [199, 300, 403, 407] {
            let response = format!("HTTP/1.1 {code} Rejected\r\n\r\n");
            assert!(
                validate_connect_response(response.as_bytes()).is_err(),
                "{code}"
            );
        }
    }
}
