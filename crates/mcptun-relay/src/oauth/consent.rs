use crate::state::{OAuthPendingAuth, TOOLS_SCOPE};
const CONSENT_TEMPLATE: &str = include_str!("../consent.html");
pub(super) fn render_consent_html(pending: &OAuthPendingAuth, error: Option<&str>) -> String {
    let workspaces = &pending.workspace_snapshots;
    let mut ws_html = String::new();
    if workspaces.is_empty() {
        ws_html.push_str(
            "<div class=\"hint\">No workspaces connected yet. Run <code>mcptun join</code> on your machine first.</div>",
        );
    } else {
        let mut any_checked = false;
        for ws in workspaces {
            let checked = if pending.requested_workspace_id.as_deref() == Some(ws.mount_id.as_str())
            {
                any_checked = true;
                " checked"
            } else {
                ""
            };
            let mode = ws.capabilities.mode_label();
            let online = if ws.online { "online" } else { "offline" };
            ws_html.push_str(&format!(
                "<label class=\"ws-item\"><input type=\"radio\" name=\"workspace_id\" value=\"{}\"{checked} /> <span>{} ({online})<br>Built-ins: {mode}",
                escape_html(&ws.mount_id),
                escape_html(&format!("{} [{}]", ws.name, ws.mount_id)),
            ));
            if ws.capabilities.is_full_access() {
                ws_html.push_str("<br><strong>Commands run as the Agent user with unrestricted access to host files, credentials and network.</strong>");
            } else if ws.capabilities.exec {
                ws_html.push_str("<br>A configured host Nix daemon can persist builds and download dependencies independently of registry HTTPS permissions.");
                ws_html.push_str(if ws.capabilities.edit {"<br>Sandbox commands can read, modify and delete files in ordinary HOME directories."} else {"<br>Sandbox commands can read ordinary HOME directories."});
            }
            if ws.capabilities.exec {
                ws_html.push_str("<br>Commands automatically run the checkout’s .envrc or Nix devShell hooks, including later edits.");
            }
            for (name, service) in &ws.extensions.mcp {
                let tools = if service.tools.contains("*") {
                    "all current and future tools (*)".into()
                } else {
                    service.tools.iter().cloned().collect::<Vec<_>>().join(", ")
                };
                ws_html.push_str(&format!(
                    "<br>MCP {}: {}",
                    escape_html(name),
                    escape_html(&tools)
                ));
            }
            for (name, preset) in &ws.extensions.agents {
                let modes = preset
                    .workspaces
                    .iter()
                    .map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                ws_html.push_str(&format!(
                    "<br>Agent {}: {}",
                    escape_html(name),
                    escape_html(&modes)
                ));
            }
            if !ws.extensions.is_empty() {
                ws_html.push_str("<br><strong>Extensions may write files or use the network independently of built-in permissions.</strong>");
            }
            ws_html.push_str("</span></label>");
        }
        let all_checked = if !any_checked && pending.requested_workspace_id.is_none() {
            " checked"
        } else {
            ""
        };
        if workspaces.len() > 1 {
            ws_html.push_str(&format!(
                "<label class=\"ws-item\"><input type=\"radio\" name=\"workspace_id\" value=\"__all__\"{all_checked} /> <span>All mounted workspaces</span></label>"
            ));
        } else if !any_checked {
            // Single workspace default checked
            ws_html = ws_html.replacen("type=\"radio\"", "type=\"radio\" checked", 1);
        }
    }

    let (err_display, err_text) = match error {
        Some(msg) => ("block", escape_html(msg)),
        None => ("none", String::new()),
    };

    CONSENT_TEMPLATE
        .replace("__ERROR_DISPLAY__", err_display)
        .replace("__ERROR_TEXT__", &err_text)
        .replace("__CLIENT_NAME__", &escape_html(&pending.client_name))
        .replace("__CLIENT_SOURCE__", &escape_html(&pending.client_source))
        .replace("__CLIENT_ID__", &escape_html(&pending.client_id))
        .replace("__REDIRECT_URI__", &escape_html(&pending.redirect_uri))
        .replace("__SCOPE__", TOOLS_SCOPE)
        .replace("__CSRF_TOKEN__", &escape_html(&pending.csrf_token))
        .replace("__WORKSPACES_HTML__", &ws_html)
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
