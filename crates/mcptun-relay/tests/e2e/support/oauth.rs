use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(crate) const REDIRECT: &str = "https://gemini.google.com/oauth/callback";
pub(crate) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra-entropy-12345";

pub(crate) struct OAuthClient<'a> {
    http: &'a reqwest::Client,
    base: &'a str,
    pub id: String,
}

impl<'a> OAuthClient<'a> {
    pub async fn register(client: &'a reqwest::Client, public_base: &'a str) -> Self {
        let dcr_resp = client
            .post(format!("{public_base}/oauth/register"))
            .json(&json!({
                "client_name": "Gemini Connector",
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dcr_resp.status(), 201);
        let dcr_json: Value = dcr_resp.json().await.unwrap();
        let dcr_client_id = dcr_json["client_id"].as_str().unwrap().to_string();

        Self {
            http: client,
            base: public_base,
            id: dcr_client_id,
        }
    }

    pub async fn consent(&self, extra: &[(&str, &str)]) -> String {
        extract_csrf_from_html(&self.consent_html(extra).await)
    }

    pub async fn consent_html(&self, extra: &[(&str, &str)]) -> String {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()));
        let mut query = vec![
            ("response_type", "code"),
            ("client_id", self.id.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        query.extend_from_slice(extra);
        oauth_consent_html(self.http, self.base, &query).await
    }

    pub async fn code(&self, admin: &str, workspace: &str, extra: &[(&str, &str)]) -> String {
        let csrf = self.consent(extra).await;
        let response = oauth_approve(self.http, self.base, &csrf, admin, workspace).await;
        assert_eq!(response.status(), 302);
        redirect_params(&response)["code"].clone()
    }

    pub async fn exchange(&self, code: &str, verifier: &str) -> reqwest::Response {
        oauth_token_request(
            self.http,
            self.base,
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", REDIRECT),
                ("client_id", &self.id),
                ("code_verifier", verifier),
            ],
        )
        .await
    }

    pub async fn refresh(&self, token: &str) -> reqwest::Response {
        oauth_token_request(
            self.http,
            self.base,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", token),
                ("client_id", &self.id),
            ],
        )
        .await
    }
}

pub(crate) fn extract_csrf_from_html(html: &str) -> String {
    let needle = "name=\"csrf_token\" value=\"";
    let start = html.find(needle).expect("csrf_token input missing") + needle.len();
    let end = html[start..].find('"').expect("closing quote missing");
    html[start..start + end].to_string()
}

pub(crate) async fn oauth_consent_html(
    client: &reqwest::Client,
    base: &str,
    query: &[(&str, &str)],
) -> String {
    client
        .get(format!("{base}/oauth/authorize"))
        .query(query)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

pub(crate) async fn oauth_approve(
    client: &reqwest::Client,
    base: &str,
    csrf: &str,
    passcode: &str,
    workspace_id: &str,
) -> reqwest::Response {
    client
        .post(format!("{base}/oauth/authorize"))
        .form(&[
            ("csrf_token", csrf),
            ("action", "approve"),
            ("passcode", passcode),
            ("workspace_id", workspace_id),
        ])
        .send()
        .await
        .unwrap()
}

pub(crate) fn redirect_params(resp: &reqwest::Response) -> HashMap<String, String> {
    let loc = resp.headers().get("location").unwrap().to_str().unwrap();
    url::Url::parse(loc)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

pub(crate) async fn oauth_token_request(
    client: &reqwest::Client,
    base: &str,
    fields: &[(&str, &str)],
) -> reqwest::Response {
    client
        .post(format!("{base}/oauth/token"))
        .form(fields)
        .send()
        .await
        .unwrap()
}
