use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tracing::debug;

pub struct CfTunnelChild {
    child: Child,
    pub public_url: Option<String>,
}

impl CfTunnelChild {
    #[allow(dead_code)]
    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }
}

/// Launches `cloudflared tunnel --no-autoupdate --url <local_http_url>` and waits
/// up to 25 seconds for Cloudflare to assign a `https://*.trycloudflare.com` URL.
pub async fn start_quick_tunnel(local_http_url: &str) -> anyhow::Result<CfTunnelChild> {
    let mut cmd = Command::new("cloudflared");
    cmd.args(["tunnel", "--no-autoupdate", "--url", local_http_url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!(
                "`cloudflared` was not found on PATH. Enter `nix develop` or install cloudflared to use --cf-tunnel"
            )
        } else {
            anyhow::anyhow!("failed to spawn cloudflared: {err}")
        }
    })?;

    let stderr = child
        .stderr
        .take()
        .context("failed to capture cloudflared stderr")?;
    let mut lines = BufReader::new(stderr).lines();
    let mut recent_logs = Vec::new();

    let wait_res = tokio::time::timeout(Duration::from_secs(25), async {
        while let Some(line) = lines.next_line().await? {
            debug!(target: "cloudflared", "{line}");
            if let Some(url) = extract_trycloudflare_url(&line) {
                return Ok::<Option<String>, anyhow::Error>(Some(url));
            }
            if recent_logs.len() < 20 {
                recent_logs.push(line);
            }
        }
        Ok(None)
    })
    .await;

    let public_url = match wait_res {
        Ok(Ok(Some(url))) => url,
        Ok(Ok(None)) => {
            let _ = child.kill().await;
            bail!(
                "cloudflared exited before assigning a trycloudflare.com URL.\nRecent output:\n{}",
                recent_logs.join("\n")
            );
        }
        Ok(Err(err)) => {
            let _ = child.kill().await;
            return Err(err);
        }
        Err(_) => {
            let _ = child.kill().await;
            bail!(
                "timed out waiting 25s for cloudflared Quick Tunnel URL.\nRecent output:\n{}",
                recent_logs.join("\n")
            );
        }
    };

    // Keep draining stderr so cloudflared never blocks on a full pipe
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            debug!(target: "cloudflared", "{line}");
        }
    });

    Ok(CfTunnelChild {
        child,
        public_url: Some(public_url),
    })
}

/// Launches a managed Cloudflare Named Tunnel using `TUNNEL_TOKEN` env var.
pub fn start_named_tunnel(token: &str) -> anyhow::Result<CfTunnelChild> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        bail!("--cf-tunnel-token must not be empty");
    }
    let mut cmd = Command::new("cloudflared");
    cmd.args(["tunnel", "--no-autoupdate", "run"])
        .env("TUNNEL_TOKEN", trimmed)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!(
                "`cloudflared` was not found on PATH. Enter `nix develop` or install cloudflared to use --cf-tunnel-token"
            )
        } else {
            anyhow::anyhow!("failed to spawn cloudflared: {err}")
        }
    })?;

    if let Some(stderr) = child.stderr.take() {
        let mut lines = BufReader::new(stderr).lines();
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                debug!(target: "cloudflared", "{line}");
            }
        });
    }

    Ok(CfTunnelChild {
        child,
        public_url: None,
    })
}

#[must_use]
pub fn extract_trycloudflare_url(line: &str) -> Option<String> {
    let idx = line.find("https://")?;
    let rest = &line[idx..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '|' || c == '"' || c == '\'' || c == ')')
        .unwrap_or(rest.len());
    let candidate = rest[..end].trim_end_matches('/');
    if candidate.ends_with(".trycloudflare.com")
        && candidate.len() > "https://.trycloudflare.com".len()
    {
        Some(candidate.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::extract_trycloudflare_url;

    #[test]
    fn extracts_url_from_cloudflared_box_banner() {
        let line = "2026-12-16T00:00:00Z INF |  https://copper-maple-42.trycloudflare.com  |";
        assert_eq!(
            extract_trycloudflare_url(line).as_deref(),
            Some("https://copper-maple-42.trycloudflare.com")
        );
    }

    #[test]
    fn ignores_non_trycloudflare_urls() {
        assert_eq!(
            extract_trycloudflare_url("Visit https://developers.cloudflare.com/cloudflare-one"),
            None
        );
    }
}
