//! Minimal client for the Bitwarden / Vaultwarden REST API.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use reqwest::{header, Method, RequestBuilder, Response, StatusCode};
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;

use crate::crypto::Kdf;
use crate::error::{Error, Result};
use crate::util::ci;

/// Bitwarden's servers only accept their own client identifiers, so we
/// identify as the desktop client family.
const CLIENT_ID: &str = "desktop";
const CLIENT_VERSION: &str = "2025.11.0";
const DEVICE_NAME: &str = "Litewarden";
/// How long a connection may deliver nothing.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);
/// A large vault on a slow connection takes far longer than other requests.
const SYNC_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Debug, PartialEq)]
pub struct Urls {
    pub api: String,
    pub identity: String,
}

pub const BITWARDEN_US: &str = "https://vault.bitwarden.com";
pub const BITWARDEN_EU: &str = "https://vault.bitwarden.eu";

/// Normalise and validate a user-entered server URL.
pub fn normalize_server(server: &str) -> Result<String> {
    let s = server.trim().trim_end_matches('/');
    if s.is_empty() || s.eq_ignore_ascii_case("bitwarden.com") {
        return Ok(BITWARDEN_US.into());
    }
    if s.eq_ignore_ascii_case("bitwarden.eu") {
        return Ok(BITWARDEN_EU.into());
    }
    let with_scheme = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let url = url::Url::parse(&with_scheme).map_err(|_| Error::msg("Invalid server URL"))?;
    let host = url.host_str().unwrap_or("");
    let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]") || host.ends_with(".localhost");
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return Err(Error::msg("Server URL must use https://")),
    }
    Ok(with_scheme.trim_end_matches('/').to_string())
}

pub fn urls(server: &str) -> Urls {
    match server {
        BITWARDEN_US => Urls { api: "https://api.bitwarden.com".into(), identity: "https://identity.bitwarden.com".into() },
        BITWARDEN_EU => Urls { api: "https://api.bitwarden.eu".into(), identity: "https://identity.bitwarden.eu".into() },
        s => Urls { api: format!("{s}/api"), identity: format!("{s}/identity") },
    }
}

fn device_type() -> u8 {
    if cfg!(target_os = "windows") {
        6
    } else if cfg!(target_os = "macos") {
        7
    } else {
        8
    }
}

fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        let mut h = header::HeaderMap::new();
        h.insert("Bitwarden-Client-Name", header::HeaderValue::from_static(CLIENT_ID));
        h.insert("Bitwarden-Client-Version", header::HeaderValue::from_static(CLIENT_VERSION));
        h.insert("Device-Type", header::HeaderValue::from(device_type() as u16));
        reqwest::Client::builder()
            .user_agent(concat!("Litewarden/", env!("CARGO_PKG_VERSION")))
            .default_headers(h)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .read_timeout(STALL_TIMEOUT)
            .build()
            .expect("HTTP client")
    })
}

async fn error_from(resp: Response) -> Error {
    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED {
        return Error::Unauthorized;
    }
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    let msg = ["message", "error_description", "error"]
        .iter()
        .find_map(|k| ci(&body, k).and_then(Value::as_str))
        .map(str::to_string)
        .or_else(|| {
            // ASP.NET validation errors: {"validationErrors": {"field": ["msg"]}}
            ci(&body, "validationErrors")?.as_object()?.values().find_map(|v| v.get(0)?.as_str().map(String::from))
        })
        .unwrap_or_else(|| format!("Server returned {status}"));
    Error::Msg(msg)
}

async fn json_or_err(resp: Response) -> Result<Value> {
    if resp.status().is_success() {
        let text = resp.text().await?;
        Ok(if text.trim().is_empty() { Value::Null } else { serde_json::from_str(&text)? })
    } else {
        Err(error_from(resp).await)
    }
}

pub enum TokenOutcome {
    Success(Value),
    TwoFactor(Vec<u8>),
    NewDeviceOtp,
}

pub struct Device<'a> {
    pub id: &'a str,
}

impl Device<'_> {
    fn form(&self) -> Vec<(&'static str, String)> {
        vec![
            ("deviceType", device_type().to_string()),
            ("deviceIdentifier", self.id.to_string()),
            ("deviceName", DEVICE_NAME.to_string()),
        ]
    }
}

pub struct Api {
    pub urls: Urls,
}

impl Api {
    pub fn new(server: &str) -> Self {
        Api { urls: urls(server) }
    }

    pub async fn prelogin(&self, email: &str) -> Result<Kdf> {
        let body = json!({ "email": email });
        // Newer servers expose prelogin on the identity service; older ones on the API.
        let mut resp = client().post(format!("{}/accounts/prelogin", self.urls.identity)).json(&body).send().await?;
        if resp.status() == StatusCode::NOT_FOUND {
            resp = client().post(format!("{}/accounts/prelogin", self.urls.api)).json(&body).send().await?;
        }
        let v = json_or_err(resp).await?;
        let num = |k: &str| ci(&v, k).and_then(Value::as_u64).map(|n| n as u32);
        Ok(Kdf {
            kind: num("kdf").unwrap_or(0) as u8,
            iterations: num("kdfIterations").unwrap_or(600_000),
            memory: num("kdfMemory"),
            parallelism: num("kdfParallelism"),
        })
    }

    pub async fn token(&self, form: Vec<(&'static str, String)>, email: Option<&str>) -> Result<TokenOutcome> {
        let mut req = client().post(format!("{}/connect/token", self.urls.identity)).form(&form);
        if let Some(e) = email {
            req = req.header("Auth-Email", URL_SAFE_NO_PAD.encode(e));
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(TokenOutcome::Success(resp.json().await?));
        }
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if let Some(p) = ci(&body, "TwoFactorProviders2").and_then(Value::as_object) {
            return Ok(TokenOutcome::TwoFactor(p.keys().filter_map(|k| k.parse().ok()).collect()));
        }
        if let Some(p) = ci(&body, "TwoFactorProviders").and_then(Value::as_array) {
            let ids = p.iter().filter_map(|v| v.as_u64().map(|n| n as u8).or_else(|| v.as_str()?.parse().ok())).collect();
            return Ok(TokenOutcome::TwoFactor(ids));
        }
        let desc = ["error_description", "message", "error"]
            .iter()
            .find_map(|k| ci(&body, k).and_then(Value::as_str))
            .unwrap_or("")
            .to_string();
        if desc.to_ascii_lowercase().contains("new device verification") {
            return Ok(TokenOutcome::NewDeviceOtp);
        }
        if ci(&body, "HCaptcha_SiteKey").is_some() {
            return Err(Error::msg("The server requires a captcha. Log in with your personal API key instead."));
        }
        let detail = ci(&body, "ErrorModel").and_then(|m| ci(m, "Message")).and_then(Value::as_str);
        Err(Error::Msg(detail.map(String::from).unwrap_or(if desc.is_empty() { format!("Login failed ({status})") } else { desc })))
    }

    pub fn password_form(device: &Device, email: &str, hash: &str) -> Vec<(&'static str, String)> {
        let mut f = vec![
            ("grant_type", "password".to_string()),
            ("username", email.to_string()),
            ("password", hash.to_string()),
            ("scope", "api offline_access".to_string()),
            ("client_id", CLIENT_ID.to_string()),
        ];
        f.extend(device.form());
        f
    }

    pub fn api_key_form(device: &Device, client_id: &str, secret: &str) -> Vec<(&'static str, String)> {
        let mut f = vec![
            ("grant_type", "client_credentials".to_string()),
            ("client_id", client_id.to_string()),
            ("client_secret", secret.to_string()),
            ("scope", "api".to_string()),
        ];
        f.extend(device.form());
        f
    }

    /// A challenge for logging in with a passkey, and the token that goes back with the answer.
    pub async fn passkey_options(&self) -> Result<Value> {
        let resp = client().get(format!("{}/accounts/webauthn/assertion-options", self.urls.identity)).send().await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(Error::msg("This server does not support logging in with a passkey"));
        }
        json_or_err(resp).await
    }

    pub fn passkey_form(device: &Device, token: &str, device_response: &str) -> Vec<(&'static str, String)> {
        let mut f = vec![
            ("grant_type", "webauthn".to_string()),
            ("token", token.to_string()),
            ("deviceResponse", device_response.to_string()),
            ("scope", "api offline_access".to_string()),
            ("client_id", CLIENT_ID.to_string()),
        ];
        f.extend(device.form());
        f
    }

    pub async fn refresh(&self, refresh_token: &str) -> Result<Value> {
        let form = [("grant_type", "refresh_token"), ("client_id", CLIENT_ID), ("refresh_token", refresh_token)];
        let resp = client().post(format!("{}/connect/token", self.urls.identity)).form(&form).send().await?;
        if resp.status() == StatusCode::BAD_REQUEST || resp.status() == StatusCode::UNAUTHORIZED {
            return Err(Error::SessionExpired);
        }
        json_or_err(resp).await
    }

    pub async fn send_email_login(&self, email: &str, hash: &str, device_id: &str) -> Result<()> {
        let body = json!({ "email": email, "masterPasswordHash": hash, "deviceIdentifier": device_id });
        json_or_err(client().post(format!("{}/two-factor/send-email-login", self.urls.api)).json(&body).send().await?).await?;
        Ok(())
    }

    fn authed(&self, method: Method, path: &str, token: &str) -> RequestBuilder {
        client().request(method, format!("{}{}", self.urls.api, path)).bearer_auth(token)
    }

    pub async fn call(&self, method: Method, path: &str, token: &str, body: Option<&Value>) -> Result<Value> {
        let mut req = self.authed(method, path, token);
        if let Some(b) = body {
            req = req.json(b);
        }
        json_or_err(req.send().await?).await
    }

    /// When anything in the account last changed, in milliseconds since 1970.
    /// `None` if the server answers but does not say.
    pub async fn revision_date(&self, token: &str) -> Result<Option<i64>> {
        match self.call(Method::GET, "/accounts/revision-date", token, None).await {
            Ok(v) => Ok(v.as_i64()),
            Err(Error::Msg(_) | Error::Json(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// GET /sync. `progress` receives the bytes received so far and the size of
    /// the response, if the server says it.
    pub async fn sync(&self, token: &str, progress: &mut (dyn FnMut(u64, Option<u64>) + Send)) -> Result<Value> {
        let req = self.authed(Method::GET, "/sync?excludeDomains=true", token).timeout(SYNC_TIMEOUT);
        let mut resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(error_from(resp).await);
        }
        let total = resp.content_length();
        let mut body = Vec::new();
        let mut reported = 0;
        progress(0, total);
        while let Some(chunk) = resp.chunk().await? {
            body.extend_from_slice(&chunk);
            // Chunks are small and many; don't flood the UI
            if body.len() - reported >= 32 * 1024 {
                reported = body.len();
                progress(reported as u64, total);
            }
        }
        progress(body.len() as u64, total);
        Ok(serde_json::from_slice(&body)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_urls() {
        assert_eq!(normalize_server("").unwrap(), BITWARDEN_US);
        assert_eq!(normalize_server("vault.example.com/").unwrap(), "https://vault.example.com");
        assert_eq!(normalize_server("http://localhost:8080").unwrap(), "http://localhost:8080");
        assert!(normalize_server("http://vault.example.com").is_err());
        assert_eq!(urls(BITWARDEN_EU).api, "https://api.bitwarden.eu");
        assert_eq!(urls("https://vw.example.com").identity, "https://vw.example.com/identity");
    }
}
