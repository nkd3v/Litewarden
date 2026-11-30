//! "Log in with passkey": the platform-independent half of the WebAuthn
//! exchange. A passkey authenticates to the server, and if it supports the PRF
//! extension it can also unwrap the vault key, so no master password is needed.
//!
//! The webview cannot do this itself because its origin is not the vault's, so
//! the assertion is made with the operating system's native API, or by a phone
//! over the hybrid transport.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{self, SymKey};
use crate::error::{Error, Result};
use crate::util::ci;

pub mod hybrid;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use self::windows::{available, PlatformAuthenticator};

#[cfg(not(windows))]
mod unsupported;
#[cfg(not(windows))]
pub use self::unsupported::{available, PlatformAuthenticator};

/// The PRF input every Bitwarden client uses for login passkeys is the SHA-256 of this.
const PRF_INPUT_LABEL: &[u8] = b"passwordless-login";

pub struct AssertionRequest {
    pub rp_id: String,
    pub client_data_json: Vec<u8>,
    /// PRF `eval.first`. The platform turns it into the authenticator's HMAC salt
    /// as the WebAuthn PRF extension defines.
    pub prf_input: [u8; 32],
    pub timeout_ms: u32,
}

pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
    /// PRF output, if the platform and authenticator support it. Never sent to the server.
    pub prf: Option<Zeroizing<[u8; 32]>>,
}

/// Something that can sign with a discoverable credential, asking the user to verify.
pub trait Authenticator: Send + 'static {
    /// Blocks until the user has finished with the authenticator.
    fn get_assertion(&self, request: &AssertionRequest) -> Result<Assertion>;
}

/// Turn the server's assertion options into a request for `server`.
pub fn assertion_request(server: &str, options: &Value) -> Result<AssertionRequest> {
    let url = url::Url::parse(server).map_err(|_| Error::msg("Invalid server URL"))?;
    let host = url.host_str().ok_or_else(|| Error::msg("Invalid server URL"))?;
    let rp_id = ci(options, "rpId").and_then(Value::as_str).unwrap_or(host);
    // A browser enforces this for web pages. Here we must, or a malicious server
    // could obtain an assertion for another site and replay it there.
    if !rp_id.eq_ignore_ascii_case(host) {
        return Err(Error::msg(format!(
            "The server asked for a passkey belonging to \"{rp_id}\", which does not match its address \"{host}\""
        )));
    }
    let challenge = ci(options, "challenge")
        .and_then(Value::as_str)
        .and_then(|c| URL_SAFE_NO_PAD.decode(c.trim_end_matches('=')).ok())
        .filter(|c| !c.is_empty())
        .ok_or_else(|| Error::msg("The server sent an invalid passkey challenge"))?;
    let client_data = json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "origin": url.origin().ascii_serialization(),
        "crossOrigin": false,
    });
    let timeout = ci(options, "timeout").and_then(Value::as_u64).unwrap_or(60_000);
    Ok(AssertionRequest {
        rp_id: host.to_string(),
        client_data_json: serde_json::to_vec(&client_data)?,
        prf_input: Sha256::digest(PRF_INPUT_LABEL).into(),
        timeout_ms: timeout.clamp(60_000, 300_000) as u32,
    })
}

/// The assertion as the JSON the token endpoint expects. Extension outputs are
/// deliberately left out: sending the PRF result would reveal the vault key.
pub fn device_response(request: &AssertionRequest, a: &Assertion) -> String {
    let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    json!({
        "id": b64(&a.credential_id),
        "rawId": b64(&a.credential_id),
        "type": "public-key",
        "extensions": {},
        "response": {
            "authenticatorData": b64(&a.authenticator_data),
            "clientDataJSON": b64(&request.client_data_json),
            "signature": b64(&a.signature),
            "userHandle": b64(&a.user_handle),
        },
    })
    .to_string()
}

/// Unwrap the user key: the PRF output protects an RSA private key, which in
/// turn protects the user key. `option` is the server's `WebAuthnPrfOption`.
pub fn unwrap_user_key(option: &Value, prf: &[u8; 32]) -> Result<SymKey> {
    let field = |k: &str| ci(option, k).and_then(Value::as_str).ok_or(Error::Crypto);
    let private_key = crypto::decrypt_private_key(field("EncryptedPrivateKey")?, &crypto::stretch(prf))?;
    SymKey::from_bytes(&crypto::rsa_decrypt(field("EncryptedUserKey")?, &private_key)?)
}

/// The account email from an access token. A passkey login never asks for it,
/// but it is the master password's salt.
pub fn token_email(access_token: &str) -> Result<String> {
    access_token
        .split('.')
        .nth(1)
        .and_then(|p| URL_SAFE_NO_PAD.decode(p.trim_end_matches('=')).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|claims| Some(ci(&claims, "email")?.as_str()?.trim().to_lowercase()))
        .filter(|e| !e.is_empty())
        .ok_or_else(|| Error::msg("The server did not say which account this passkey belongs to"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(rp_id: &str) -> Value {
        json!({ "challenge": "AAECAwQF", "rpId": rp_id, "timeout": 60000, "userVerification": "required" })
    }

    #[test]
    fn request_binds_origin_to_the_server() {
        let r = assertion_request("https://vault.example.com:8443/bitwarden", &options("vault.example.com")).unwrap();
        assert_eq!(r.rp_id, "vault.example.com");
        let c: Value = serde_json::from_slice(&r.client_data_json).unwrap();
        assert_eq!(c["origin"], "https://vault.example.com:8443");
        assert_eq!(c["type"], "webauthn.get");
        assert_eq!(c["challenge"], "AAECAwQF");
    }

    #[test]
    fn request_rejects_a_foreign_relying_party() {
        for rp in ["vault.bitwarden.com", "example.com", "evil.vault.example.com", ""] {
            assert!(assertion_request("https://vault.example.com", &options(rp)).is_err(), "{rp} accepted");
        }
    }

    #[test]
    fn request_rejects_a_missing_challenge() {
        assert!(assertion_request("https://vault.example.com", &json!({})).is_err());
    }

    #[test]
    fn email_from_access_token() {
        let claims = URL_SAFE_NO_PAD.encode(r#"{"email":"Alice@Example.com"}"#);
        assert_eq!(token_email(&format!("e30.{claims}.sig")).unwrap(), "alice@example.com");
        assert!(token_email("opaque-token").is_err());
    }
}
