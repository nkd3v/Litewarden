//! End-to-end test of the vault core against an in-process mock of the
//! Bitwarden API (prelogin, token + 2FA + refresh, passkey login, sync, cipher CRUD).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use litewarden_lib::crypto::{self, Kdf, SymKey};
use litewarden_lib::error::Error;
use litewarden_lib::mirror::Accounts;
use litewarden_lib::models::EditItem;
use litewarden_lib::passkey::{Assertion, AssertionRequest, Authenticator};
use litewarden_lib::vault::{sync_shared, LoginOutcome, LoginRequest, SyncProgress, Vault};
use rsa::{pkcs8::DecodePrivateKey, Oaep, RsaPrivateKey, RsaPublicKey};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "hunter2 but longer";
const KDF: Kdf = Kdf { kind: 0, iterations: 5000, memory: None, parallelism: None };
const PRF: [u8; 32] = [42; 32];
/// SHA-256("passwordless-login"), the PRF input shared by all Bitwarden clients.
const PRF_INPUT: &str = "97b006dfd8db597b892c9a50343b5248ba6c328059ef812cec347ce0d774390b";

struct Mock {
    hash: String,
    enc_user_key: String,
    enc_private_key: String,
    org_key_enc: String,
    folders: Vec<Value>,
    ciphers: Vec<Value>,
    access: String,
    refresh_calls: u32,
    token_calls: u32,
    last_put: Option<Value>,
    revision: u32,
    /// `None`: the server predates passkey login.
    rp_id: Option<String>,
    /// Returned to a passkey login if the passkey is set up for encryption.
    prf_option: Option<Value>,
    /// The server does not know the passkey.
    reject_passkey: bool,
    /// How long the next sync takes to arrive.
    sync_delay_ms: u64,
    /// Everything fails, as when the server is unreachable.
    down: bool,
    created: u32,
    /// The account's revision date.
    changed: i64,
    /// The server cannot say when the account changed.
    no_revision: bool,
    syncs: u32,
}

type Shared = Arc<Mutex<Mock>>;

fn route(m: &mut Mock, method: &str, path: &str, headers: &HashMap<String, String>, body: &[u8]) -> (u16, Value) {
    let form: HashMap<String, String> = url::form_urlencoded::parse(body).into_owned().collect();
    let json_body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if m.down {
        return (503, json!({ "message": "server is down" }));
    }
    if path == "/identity/accounts/prelogin" {
        return (200, json!({ "kdf": 0, "kdfIterations": KDF.iterations }));
    }
    if path == "/identity/accounts/webauthn/assertion-options" {
        let Some(rp_id) = &m.rp_id else { return (404, Value::Null) };
        assert_eq!(method, "GET");
        return (
            200,
            json!({
                "options": { "challenge": "Y2hhbGxlbmdl", "rpId": rp_id, "timeout": 60000, "allowCredentials": [], "userVerification": "required" },
                "token": "passkey-token", "object": "webAuthnLoginAssertionOptions"
            }),
        );
    }
    if path == "/identity/connect/token" {
        m.token_calls += 1;
        let ok = |m: &mut Mock, extra: Value| {
            m.access = format!("access-{}", m.token_calls);
            let mut v = json!({
                "access_token": m.access, "refresh_token": "refresh-1", "expires_in": 30, "token_type": "Bearer",
                "Key": m.enc_user_key, "PrivateKey": m.enc_private_key, "Kdf": 0, "KdfIterations": KDF.iterations
            });
            for (k, val) in extra.as_object().unwrap() {
                v[k] = val.clone();
            }
            (200, v)
        };
        return match form.get("grant_type").map(String::as_str) {
            Some("password") => {
                assert_eq!(form["username"], EMAIL);
                assert!(headers.contains_key("auth-email"));
                if form["password"] != m.hash {
                    return (400, json!({ "error": "invalid_grant", "error_description": "invalid_username_or_password" }));
                }
                match (form.get("twoFactorProvider").map(String::as_str), form.get("twoFactorToken").map(String::as_str)) {
                    (Some("0"), Some("123456")) => ok(m, json!({ "TwoFactorToken": "remember-token" })),
                    (Some("5"), Some("remember-token")) => ok(m, json!({})),
                    (Some(_), _) => (400, json!({ "error": "invalid_grant", "error_description": "Two-step token is invalid. Try again." })),
                    _ => (400, json!({ "error": "invalid_grant", "TwoFactorProviders": ["0"], "TwoFactorProviders2": { "0": null } })),
                }
            }
            Some("refresh_token") => {
                assert_eq!(form["refresh_token"], "refresh-1");
                m.refresh_calls += 1;
                ok(m, json!({}))
            }
            Some("webauthn") if m.reject_passkey => (400, json!({ "error": "invalid_grant" })),
            Some("webauthn") => {
                assert_eq!(form["token"], "passkey-token");
                assert_eq!((form["client_id"].as_str(), form["scope"].as_str()), ("desktop", "api offline_access"));
                assert!(form.contains_key("deviceIdentifier") && !form.contains_key("password"));
                let response: Value = serde_json::from_str(&form["deviceResponse"]).unwrap();
                assert_eq!(response["id"], B64URL.encode("credential-1"));
                assert_eq!(response["type"], "public-key");
                assert_eq!(response["extensions"], json!({}), "the PRF result must never reach the server");
                assert_eq!(response["response"]["signature"], B64URL.encode("signature"));
                assert_eq!(response["response"]["authenticatorData"], B64URL.encode("authenticator-data"));
                assert_eq!(response["response"]["userHandle"], B64URL.encode("user-1"));
                let client_data = B64URL.decode(response["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
                let client_data: Value = serde_json::from_slice(&client_data).unwrap();
                assert_eq!(client_data["type"], "webauthn.get");
                assert_eq!(client_data["challenge"], "Y2hhbGxlbmdl");
                assert_eq!(client_data["origin"], format!("http://{}", headers["host"]));
                let option = m.prf_option.clone();
                let (status, mut v) = ok(m, json!({}));
                let claims = B64URL.encode(json!({ "email": EMAIL }).to_string());
                m.access = format!("e30.{claims}.{}", m.token_calls);
                v["access_token"] = m.access.clone().into();
                v["UserDecryptionOptions"] = json!({ "HasMasterPassword": true });
                if let Some(option) = option {
                    v["UserDecryptionOptions"]["WebAuthnPrfOption"] = option;
                }
                (status, v)
            }
            _ => (400, json!({ "error": "unsupported_grant_type" })),
        };
    }
    if headers.get("authorization").map(String::as_str) != Some(&format!("Bearer {}", m.access)) {
        return (401, Value::Null);
    }
    if method != "GET" {
        m.changed += 1;
    }
    if path == "/api/sync?excludeDomains=true" {
        m.syncs += 1;
    }
    match (method, path) {
        ("GET", "/api/accounts/revision-date") if !m.no_revision => (200, m.changed.into()),
        ("GET", "/api/sync?excludeDomains=true") => (
            200,
            json!({
                "profile": {
                    "id": "user-1", "email": EMAIL, "name": "Alice", "key": m.enc_user_key, "privateKey": m.enc_private_key,
                    "organizations": [{ "id": "org-1", "name": "Acme", "key": m.org_key_enc }]
                },
                "folders": m.folders, "ciphers": m.ciphers, "object": "sync"
            }),
        ),
        // As Vaultwarden does: a cipher must say whose key encrypted it
        ("POST" | "PUT", p) if p.starts_with("/api/ciphers") && !body.is_empty() && json_body["encryptedFor"] != "user-1" => (422, Value::Null),
        ("PUT", p) if p.starts_with("/api/ciphers/") && p.ends_with("/delete") => {
            let id = &p["/api/ciphers/".len()..p.len() - "/delete".len()];
            let c = m.ciphers.iter_mut().find(|c| c["id"] == id).unwrap();
            c["deletedDate"] = "2026-01-01T00:00:00Z".into();
            (200, Value::Null)
        }
        ("PUT", p) if p.starts_with("/api/ciphers/") && p.ends_with("/restore") => {
            let id = &p["/api/ciphers/".len()..p.len() - "/restore".len()];
            let c = m.ciphers.iter_mut().find(|c| c["id"] == id).unwrap();
            c["deletedDate"] = Value::Null;
            (200, c.clone())
        }
        ("DELETE", p) if p.starts_with("/api/ciphers/") => {
            let id = &p["/api/ciphers/".len()..];
            m.ciphers.retain(|c| c["id"] != id);
            (200, Value::Null)
        }
        ("POST", "/api/folders") => {
            let mut folder = json_body;
            folder["id"] = format!("folder-{}", m.folders.len()).into();
            m.folders.push(folder.clone());
            (200, folder)
        }
        ("PUT", p) if p.starts_with("/api/ciphers/") => {
            let id = p["/api/ciphers/".len()..].to_string();
            m.last_put = Some(json_body.clone());
            let old = m.ciphers.iter().position(|c| c["id"] == id).unwrap();
            assert_eq!(json_body["lastKnownRevisionDate"], m.ciphers[old]["revisionDate"]);
            m.revision += 1;
            let mut c = json_body;
            c.as_object_mut().unwrap().remove("lastKnownRevisionDate");
            c["id"] = id.into();
            c["revisionDate"] = format!("2026-02-{:02}T00:00:00Z", m.revision).into();
            m.ciphers[old] = c.clone();
            (200, c)
        }
        ("POST", "/api/ciphers") => {
            let mut c = json_body;
            m.created += 1;
            c["id"] = format!("new-{}-{}", m.ciphers.len(), m.created).into();
            c["revisionDate"] = "2026-03-01T00:00:00Z".into();
            m.ciphers.push(c.clone());
            (200, c)
        }
        _ => (404, json!({ "message": format!("no route {method} {path}") })),
    }
}

fn handle(stream: TcpStream, state: &Shared) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).unwrap();
        if h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers.get("content-length").and_then(|l| l.parse().ok()).unwrap_or(0);
    let mut body = vec![0; len];
    reader.read_exact(&mut body).unwrap();
    let (status, resp) = route(&mut state.lock().unwrap(), &method, &path, &headers, &body);
    // The response is fixed before the delay, so it can be out of date on arrival
    if path.starts_with("/api/sync") {
        let delay = std::mem::take(&mut state.lock().unwrap().sync_delay_ms);
        std::thread::sleep(std::time::Duration::from_millis(delay));
    }
    let text = if resp.is_null() { String::new() } else { resp.to_string() };
    let mut s = stream;
    write!(s, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len()).unwrap();
}

fn enc(s: &str, k: &SymKey) -> String {
    crypto::encrypt_str(s, k).unwrap()
}

fn setup() -> (Shared, String) {
    let mk = crypto::derive_master_key(PASSWORD, EMAIL, &KDF).unwrap();
    let user_key = SymKey::generate();
    let stretched = crypto::stretch(&mk);
    let pk_der = B64.decode(include_str!("rsa_pkcs8.b64").trim()).unwrap();
    let pk = RsaPrivateKey::from_pkcs8_der(&pk_der).unwrap();
    let org_key = SymKey::generate();
    let org_key_ct = RsaPublicKey::from(&pk).encrypt(&mut rand::rngs::OsRng, Oaep::new::<sha1::Sha1>(), &org_key.to_bytes()).unwrap();
    let item_key = SymKey::generate();
    let u = &user_key;
    let ciphers = vec![
        json!({ "id": "c1", "type": 1, "name": enc("GitHub", u), "folderId": "f1", "favorite": true, "revisionDate": "2026-01-01T00:00:00Z",
                "login": { "username": enc("alice", u), "password": enc("old-pass", u), "totp": enc("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", u),
                           "uris": [{ "uri": enc("https://github.com", u), "match": 3 }] },
                "fields": [{ "name": enc("PIN", u), "value": enc("4242", u), "type": 1 }],
                "attachments": [{ "id": "a1", "fileName": "x" }], "edit": true }),
        json!({ "id": "c2", "type": 2, "name": enc("Wifi", u), "notes": enc("pw is in the drawer", u), "secureNote": { "type": 0 }, "revisionDate": "2026-01-01T00:00:00Z" }),
        json!({ "id": "c3", "type": 3, "name": enc("Visa", u), "reprompt": 1, "revisionDate": "2026-01-01T00:00:00Z",
                "card": { "brand": enc("Visa", u), "number": enc("4111111111111111", u), "code": enc("123", u), "expMonth": enc("4", u), "expYear": enc("2030", u) } }),
        // Organization item with its own per-item key
        json!({ "id": "c4", "type": 1, "organizationId": "org-1", "key": enc_bytes(&item_key.to_bytes(), &org_key),
                "name": enc("Shared DB", &item_key), "login": { "username": enc("dbadmin", &item_key), "password": enc("s3cret", &item_key) },
                "revisionDate": "2026-01-01T00:00:00Z", "edit": false }),
    ];
    let passkey_key = RsaPublicKey::from(&pk).encrypt(&mut rand::rngs::OsRng, Oaep::new::<sha1::Sha1>(), &user_key.to_bytes()).unwrap();
    let prf_option = json!({
        "EncryptedPrivateKey": crypto::encrypt(&pk_der, &crypto::stretch(&PRF)).unwrap(),
        "EncryptedUserKey": format!("4.{}", B64.encode(passkey_key)),
        "CredentialId": B64URL.encode("credential-1"), "Transports": []
    });
    let mock = Mock {
        hash: crypto::master_password_hash(&mk, PASSWORD),
        enc_user_key: crypto::encrypt(&user_key.to_bytes(), &stretched).unwrap(),
        enc_private_key: crypto::encrypt(&pk_der, &user_key).unwrap(),
        org_key_enc: format!("4.{}", B64.encode(org_key_ct)),
        folders: vec![json!({ "id": "f1", "name": enc("Work", u) })],
        ciphers,
        access: String::new(),
        refresh_calls: 0,
        token_calls: 0,
        last_put: None,
        revision: 0,
        rp_id: Some("127.0.0.1".into()),
        prf_option: Some(prf_option),
        reject_passkey: false,
        sync_delay_ms: 0,
        down: false,
        created: 0,
        changed: 1_700_000_000_000,
        no_revision: false,
        syncs: 0,
    };
    let state = Arc::new(Mutex::new(mock));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let s2 = state.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let state = s2.clone();
            std::thread::spawn(move || handle(stream, &state));
        }
    });
    (state, format!("http://127.0.0.1:{port}"))
}

fn enc_bytes(b: &[u8], k: &SymKey) -> String {
    crypto::encrypt(b, k).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn full_flow() {
    let (mock, server) = setup();
    let dir = std::env::temp_dir().join(format!("litewarden-test-{}", uuid::Uuid::new_v4()));
    let mut v = Vault::load(dir.clone()).unwrap();
    assert_eq!(v.status().state, "loggedOut");

    // Wrong password is rejected by the server
    let bad = LoginRequest { server: server.clone(), email: EMAIL.into(), password: "nope".into(), ..Default::default() };
    assert!(v.login(bad).await.is_err());

    // Login -> 2FA -> success
    let req = || LoginRequest { server: server.clone(), email: EMAIL.to_uppercase(), password: PASSWORD.into(), ..Default::default() };
    assert_eq!(v.login(req()).await.unwrap(), LoginOutcome::TwoFactor { providers: vec![0] });
    assert!(v.login_two_factor(0, "000000", false).await.is_err());
    assert_eq!(v.login_two_factor(0, "123 456", true).await.unwrap(), LoginOutcome::Success);
    assert_eq!(v.status().state, "unlocked");

    // Sync (token expires in 30s, so this also exercises refresh)
    let mut steps = Vec::new();
    let shared = tokio::sync::Mutex::new(v);
    let view = sync_shared(&shared, &mut |p| steps.push(p)).await.unwrap();
    let mut v = shared.into_inner();
    assert_eq!(steps[0], SyncProgress::Requesting);
    assert!(steps.iter().any(|p| matches!(p, SyncProgress::Downloading { received, total: Some(total) } if received == total && *total > 0)));
    let items = view.items.len();
    assert_eq!(steps.last(), Some(&SyncProgress::Decrypting { done: items, total: items }));
    assert!(mock.lock().unwrap().refresh_calls >= 1);
    let names: Vec<&str> = view.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["GitHub", "Shared DB", "Visa", "Wifi"]);
    assert_eq!(view.folders[0].name, "Work");
    assert_eq!(view.organizations[0].name, "Acme");
    let gh = &view.items[0];
    assert_eq!((gh.subtitle.as_str(), gh.has_totp, gh.uris[0].as_str()), ("alice", true, "https://github.com"));
    assert_eq!(view.items[2].subtitle, "Visa, *1111");

    // Detail withholds secrets; field_value reveals them
    let d = v.detail("c1").unwrap();
    let pw = d.rows.iter().find(|r| r.key == "password").unwrap();
    assert!(pw.secret && pw.value.is_none());
    assert_eq!(d.rows.iter().find(|r| r.key == "username").unwrap().value.as_deref(), Some("alice"));
    assert_eq!(&*v.field_value("c1", "password").unwrap(), "old-pass");
    assert_eq!(&*v.field_value("c1", "field:0").unwrap(), "4242");
    assert_eq!(v.totp("c1").unwrap().code.len(), 6);
    assert_eq!(&*v.field_value("c4", "password").unwrap(), "s3cret");
    assert!(!v.detail("c4").unwrap().editable);

    // Master password re-prompt
    assert!(matches!(v.field_value("c3", "number"), Err(Error::RepromptRequired)));
    assert!(v.unlock_reprompt("c3", "wrong").await.is_err());
    v.unlock_reprompt("c3", PASSWORD).await.unwrap();
    assert_eq!(&*v.field_value("c3", "number").unwrap(), "4111111111111111");

    // Edit: password change records history, keeps unknown data, drops attachments array
    let mut item = v.edit_data("c1").unwrap();
    assert_eq!((item.password.as_str(), item.uris.len()), ("old-pass", 1));
    item.password = "new-pass".into();
    item.uris.push("https://gist.github.com".into());
    v.save_item(item).await.unwrap();
    let put = mock.lock().unwrap().last_put.clone().unwrap();
    assert!(put.get("attachments").is_none());
    assert_eq!(put["passwordHistory"].as_array().unwrap().len(), 1);
    assert_eq!(put["login"]["uris"][0]["match"], 3);
    assert!(put["login"]["uris"][1]["uriChecksum"].as_str().unwrap().starts_with("2."));
    assert_eq!(&*v.field_value("c1", "password").unwrap(), "new-pass");
    assert_eq!(v.detail("c1").unwrap().password_history, 1);

    // Read-only org item cannot be edited
    let ro = v.edit_data("c4").unwrap();
    assert!(v.save_item(ro).await.is_err());

    // Create + soft delete
    let new = EditItem { kind: 2, name: "Recovery codes".into(), notes: "aaaa-bbbb".into(), ..Default::default() };
    let id = v.save_item(new).await.unwrap();
    assert!(v.view().unwrap().items.iter().any(|i| i.id == id && i.name == "Recovery codes"));
    v.delete_item("c2", false).await.unwrap();
    assert!(v.view().unwrap().items.iter().find(|i| i.id == "c2").unwrap().deleted);

    // Lock / unlock works offline from the encrypted cache
    v.lock();
    assert!(matches!(v.view(), Err(Error::Locked)));
    assert!(matches!(v.unlock("wrong").await, Err(Error::InvalidPassword)));
    v.unlock(PASSWORD).await.unwrap();
    assert_eq!(v.view().unwrap().items.len(), 5);

    // Nothing sensitive is stored in plaintext on disk
    let state = std::fs::read_to_string(dir.join("state.json")).unwrap();
    let cache = std::fs::read_to_string(dir.join("cache.json")).unwrap();
    for secret in ["access-", "refresh-1", "new-pass", "\"alice\"", "GitHub", "4242"] {
        assert!(!state.contains(secret) && !cache.contains(secret), "{secret} leaked to disk");
    }

    // A fresh instance can unlock from disk, then log out and back in using the remembered 2FA token
    let mut v2 = Vault::load(dir.clone()).unwrap();
    assert_eq!(v2.status().state, "locked");
    v2.unlock(PASSWORD).await.unwrap();
    v2.logout().unwrap();
    assert_eq!(v2.status().state, "loggedOut");
    assert_eq!(v2.login(req()).await.unwrap(), LoginOutcome::Success);

    let _ = std::fs::remove_dir_all(dir);
}

/// A software stand-in for Windows Hello / a security key.
#[derive(Clone, Default)]
struct FakeKey {
    prf: Option<[u8; 32]>,
    cancel: bool,
    uses: Arc<AtomicU32>,
}

impl Authenticator for FakeKey {
    fn get_assertion(&self, request: &AssertionRequest) -> litewarden_lib::error::Result<Assertion> {
        self.uses.fetch_add(1, Ordering::SeqCst);
        assert_eq!(request.rp_id, "127.0.0.1");
        let input: String = request.prf_input.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(input, PRF_INPUT);
        if self.cancel {
            return Err(Error::msg("Passkey login was cancelled"));
        }
        Ok(Assertion {
            credential_id: b"credential-1".to_vec(),
            authenticator_data: b"authenticator-data".to_vec(),
            signature: b"signature".to_vec(),
            user_handle: b"user-1".to_vec(),
            prf: self.prf.map(Zeroizing::new),
        })
    }
}

fn new_vault() -> (Vault, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("litewarden-test-{}", uuid::Uuid::new_v4()));
    (Vault::load(dir.clone()).unwrap(), dir)
}

#[tokio::test(flavor = "multi_thread")]
async fn passkey_login_with_prf() {
    let (_mock, server) = setup();
    let (mut v, dir) = new_vault();
    let key = FakeKey { prf: Some(PRF), ..Default::default() };
    assert_eq!(v.login_passkey(&server, key).await.unwrap(), LoginOutcome::Success);
    let status = v.status();
    assert_eq!((status.state, status.email.as_deref()), ("unlocked", Some(EMAIL)));
    v.sync().await.unwrap();
    assert_eq!(&*v.field_value("c1", "password").unwrap(), "old-pass");
    assert_eq!(&*v.field_value("c4", "password").unwrap(), "s3cret");

    // The stored account unlocks with the master password like any other
    v.lock();
    v.unlock(PASSWORD).await.unwrap();
    assert_eq!(v.view().unwrap().items.len(), 4);

    let state = std::fs::read_to_string(dir.join("state.json")).unwrap();
    for secret in ["e30.", "refresh-1", &B64.encode(PRF)] {
        assert!(!state.contains(secret), "{secret} leaked to disk");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn passkey_login_falls_back_to_master_password() {
    let (mock, server) = setup();
    let (mut v, dir) = new_vault();
    let needs_password = LoginOutcome::MasterPassword { email: EMAIL.into() };

    // The platform or authenticator has no PRF support, or the PRF result is not the right one
    for prf in [None, Some([7; 32])] {
        let key = FakeKey { prf, ..Default::default() };
        assert_eq!(v.login_passkey(&server, key).await.unwrap(), needs_password);
        assert_eq!(v.status().state, "loggedOut");
    }
    // The passkey is not set up for encryption
    mock.lock().unwrap().prf_option = None;
    let key = FakeKey { prf: Some(PRF), ..Default::default() };
    assert_eq!(v.login_passkey(&server, key.clone()).await.unwrap(), needs_password);

    // Locking discards the half-finished login
    v.lock();
    assert!(v.login_passkey_password(PASSWORD).await.is_err());

    assert_eq!(v.login_passkey(&server, key).await.unwrap(), needs_password);
    assert!(matches!(v.login_passkey_password("wrong").await, Err(Error::InvalidPassword)));
    assert_eq!(v.status().state, "loggedOut");
    v.login_passkey_password(PASSWORD).await.unwrap();
    assert_eq!(v.status().state, "unlocked");
    v.sync().await.unwrap();
    assert_eq!(&*v.field_value("c1", "password").unwrap(), "old-pass");
    assert!(v.login_passkey_password(PASSWORD).await.is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn passkey_login_refusals() {
    let (mock, server) = setup();
    let (mut v, dir) = new_vault();
    let key = FakeKey { prf: Some(PRF), ..Default::default() };

    let cancelled = FakeKey { cancel: true, ..key.clone() };
    let err = v.login_passkey(&server, cancelled).await.unwrap_err();
    assert_eq!(err.to_string(), "Passkey login was cancelled");

    // A server may not ask for another site's passkey: the authenticator is never touched
    let uses = key.uses.load(Ordering::SeqCst);
    mock.lock().unwrap().rp_id = Some("vault.bitwarden.com".into());
    assert!(v.login_passkey(&server, key.clone()).await.unwrap_err().to_string().contains("does not match"));
    assert_eq!(key.uses.load(Ordering::SeqCst), uses);

    mock.lock().unwrap().rp_id = None;
    let err = v.login_passkey(&server, key.clone()).await.unwrap_err();
    assert_eq!(err.to_string(), "This server does not support logging in with a passkey");
    assert_eq!(mock.lock().unwrap().token_calls, 0);

    // For example a passkey that was only added for two-step login
    {
        let mut m = mock.lock().unwrap();
        m.rp_id = Some("127.0.0.1".into());
        m.reject_passkey = true;
    }
    let err = v.login_passkey(&server, key).await.unwrap_err();
    assert!(err.to_string().starts_with("The server rejected this passkey."), "{err}");
    assert_eq!(v.status().state, "loggedOut");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn quick_unlock() {
    let (_mock, server) = setup();
    let (mut v, dir) = new_vault();
    assert!(v.user_key_bytes().is_err() && v.quick_unlock_data().is_err());
    assert_eq!(v.login_passkey(&server, FakeKey { prf: Some(PRF), ..Default::default() }).await.unwrap(), LoginOutcome::Success);
    v.sync().await.unwrap();

    // Turning it on stores what the system returned, and only for the key in use
    let key = v.user_key_bytes().unwrap();
    assert!(v.enable_quick_unlock(&[0; 64], "protected".into()).is_err());
    assert!(!v.status().quick_unlock);
    v.enable_quick_unlock(&key, "protected".into()).unwrap();

    // It survives a restart and opens the cached vault
    let mut v = Vault::load(dir.clone()).unwrap();
    assert!(v.status().quick_unlock);
    assert_eq!(v.quick_unlock_data().unwrap(), "protected");
    v.unlock_with_user_key(&key).unwrap();
    assert_eq!(v.view().unwrap().items.len(), 4);
    assert_eq!(&*v.field_value("c1", "password").unwrap(), "old-pass");
    let state = std::fs::read_to_string(dir.join("state.json")).unwrap();
    assert!(!state.contains(&B64.encode(&*key)), "vault key leaked to disk");

    // A key that no longer fits is refused and forgotten
    v.lock();
    assert!(v.unlock_with_user_key(&[0; 64]).is_err());
    assert_eq!(v.status().state, "locked");
    assert!(!v.status().quick_unlock);
    assert!(v.unlock_with_user_key(&key).is_err(), "turned off");

    // Logging out forgets it too
    v.unlock(PASSWORD).await.unwrap();
    v.enable_quick_unlock(&key, "protected".into()).unwrap();
    v.logout().unwrap();
    assert!(!v.status().quick_unlock && v.quick_unlock_data().is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_stays_usable_during_a_slow_sync() {
    let (mock, server) = setup();
    let (mut v, dir) = new_vault();
    assert_eq!(v.login_passkey(&server, FakeKey { prf: Some(PRF), ..Default::default() }).await.unwrap(), LoginOutcome::Success);
    v.sync().await.unwrap();
    let vault = Arc::new(tokio::sync::Mutex::new(v));
    let slow_sync = || {
        {
            let mut m = mock.lock().unwrap();
            m.sync_delay_ms = 1500;
            m.changed += 1;
        }
        let vault = vault.clone();
        tokio::spawn(async move { sync_shared(&vault, &mut |_| {}).await })
    };
    let downloading = || tokio::time::sleep(std::time::Duration::from_millis(500));
    let soon = std::time::Duration::from_millis(200);

    // Settings can be saved, and an edit made now is not undone by the older download
    let sync = slow_sync();
    downloading().await;
    {
        let mut v = tokio::time::timeout(soon, vault.lock()).await.expect("sync holds the vault");
        let settings = v.settings().clone();
        v.set_settings(settings).unwrap();
        v.delete_item("c2", false).await.unwrap();
    }
    let view = sync.await.unwrap().unwrap();
    assert!(view.items.iter().find(|i| i.id == "c2").unwrap().deleted);

    // Locking takes effect at once, and the download does not reopen the vault
    let sync = slow_sync();
    downloading().await;
    tokio::time::timeout(soon, vault.lock()).await.expect("sync holds the vault").lock();
    assert!(matches!(sync.await.unwrap(), Err(Error::Locked)));
    assert!(!vault.lock().await.is_unlocked());
    let _ = std::fs::remove_dir_all(dir);
}

/// How many downloads a sync made, and whether it said nothing had changed.
async fn counted_sync(mock: &Shared, vault: &tokio::sync::Mutex<Vault>) -> (u32, bool) {
    let before = mock.lock().unwrap().syncs;
    let mut unchanged = false;
    let view = sync_shared(vault, &mut |p| unchanged |= p == SyncProgress::Unchanged).await.unwrap();
    assert_eq!(view.items.len(), 4);
    (mock.lock().unwrap().syncs - before, unchanged)
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_downloads_only_what_changed() {
    let (mock, server) = setup();
    let (mut v, dir) = new_vault();
    assert_eq!(v.login_passkey(&server, FakeKey { prf: Some(PRF), ..Default::default() }).await.unwrap(), LoginOutcome::Success);
    let vault = tokio::sync::Mutex::new(v);
        assert_eq!(counted_sync(&mock, &vault).await, (1, false), "nothing cached yet");
    assert_eq!(counted_sync(&mock, &vault).await, (0, true));

    // The revision is remembered across restarts
    let mut v = Vault::load(dir.clone()).unwrap();
    v.unlock(PASSWORD).await.unwrap();
    let vault = tokio::sync::Mutex::new(v);
    assert_eq!(counted_sync(&mock, &vault).await, (0, true));

    // A change made elsewhere
    mock.lock().unwrap().changed += 1;
    assert_eq!(counted_sync(&mock, &vault).await, (1, false));

    // A change made here, which the cache only approximates
    vault.lock().await.delete_item("c2", false).await.unwrap();
    assert_eq!(counted_sync(&mock, &vault).await, (1, false));
    assert_eq!(counted_sync(&mock, &vault).await, (0, true));

    // A server that cannot say is downloaded from every time
    mock.lock().unwrap().no_revision = true;
    assert_eq!(counted_sync(&mock, &vault).await, (1, false));
    assert_eq!(counted_sync(&mock, &vault).await, (1, false));
    let _ = std::fs::remove_dir_all(dir);
}

// ---------- two accounts ----------

async fn log_in(accounts: &Accounts, server: &str) {
    let req = LoginRequest { server: server.into(), email: EMAIL.into(), password: PASSWORD.into(), ..Default::default() };
    let mut v = accounts.login_target().lock().await;
    v.login(req).await.unwrap();
    let outcome = v.login_two_factor(0, "123456", false).await.unwrap();
    drop(v);
    accounts.after_login(&outcome).await.unwrap();
}

/// The names of the items one server holds, trashed ones marked.
async fn on_server(server: &str) -> Vec<String> {
    let (mut v, dir) = new_vault();
    let req = LoginRequest { server: server.into(), email: EMAIL.into(), password: PASSWORD.into(), ..Default::default() };
    v.login(req).await.unwrap();
    v.login_two_factor(0, "123456", false).await.unwrap();
    let mut names: Vec<String> =
        v.sync().await.unwrap().items.into_iter().map(|i| if i.deleted { format!("-{}", i.name) } else { i.name }).collect();
    names.sort();
    let _ = std::fs::remove_dir_all(dir);
    names
}

fn new_item(name: &str, password: &str) -> EditItem {
    EditItem { kind: 1, name: name.into(), username: "alice".into(), password: password.into(), ..Default::default() }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_accounts_back_each_other_up() {
    let (first, a) = setup();
    let (second, b) = setup();
    let dir = std::env::temp_dir().join(format!("litewarden-test-{}", uuid::Uuid::new_v4()));
    let accounts = Accounts::load(dir.clone()).unwrap();
    log_in(&accounts, &a).await;

    // Only the second server has this item, in a folder of its own
    {
        let (mut v, other_dir) = new_vault();
        let req = LoginRequest { server: b.clone(), email: EMAIL.into(), password: PASSWORD.into(), ..Default::default() };
        v.login(req).await.unwrap();
        v.login_two_factor(0, "123456", false).await.unwrap();
        v.sync().await.unwrap();
        let folder = v.create_folder("Servers").await.unwrap();
        v.save_item(EditItem { folder_id: Some(folder), ..new_item("Only on B", "bee") }).await.unwrap();
        let _ = std::fs::remove_dir_all(other_dir);
    }

    accounts.begin_add().await.unwrap();
    log_in(&accounts, &b).await;
    assert!(accounts.status().await.second.unwrap().unlocked);

    // The server that answers first is shown while the other still downloads
    first.lock().unwrap().sync_delay_ms = 1500;
    let mut partials = Vec::new();
    let view = accounts
        .sync(&mut |p| {
            if let SyncProgress::Partial { view } = p {
                partials.push(view)
            }
        })
        .await
        .unwrap();
    assert_eq!(partials.len(), 2);
    assert!(partials[0].items.iter().any(|i| i.name == "Only on B"), "the quicker server was not shown first");

    // Equal items are shown once, and the missing one is copied with its folder
    let names: Vec<&str> = view.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["GitHub", "Only on B", "Shared DB", "Shared DB", "Visa", "Wifi"]);
    let backup = view.backup.as_ref().expect("backup result");
    assert!(backup.error.is_none() && backup.skipped > 0, "{backup:?}");
    // The first server was made slow to answer, and had the missing item written to it
    let [one, two] = &backup.servers[..] else { panic!("{backup:?}") };
    assert!(one.download_ms.unwrap() >= 1500 && two.download_ms.unwrap() < 1500, "{backup:?}");
    assert!(one.uploaded > 0, "{backup:?}");
    assert!(view.warnings.iter().any(|w| w.contains("not backed up")), "{:?}", view.warnings);
    assert_eq!(on_server(&a).await, ["GitHub", "Only on B", "Shared DB", "Visa", "Wifi"]);
    let copied = view.items.iter().find(|i| i.name == "Only on B").unwrap();
    assert!(view.folders.iter().any(|f| Some(&f.id) == copied.folder_id.as_ref() && f.name == "Servers"));
    assert_eq!(&*accounts.field_value(&copied.id, "password").await.unwrap(), "bee");
    assert_eq!(accounts.detail(&copied.id).await.unwrap().servers.len(), 2);

    // Nothing left to do the second time
    let writes = || {
        let a = {
            let m = first.lock().unwrap();
            (m.revision, m.created)
        };
        (a, second.lock().unwrap().created)
    };
    let before = writes();
    accounts.sync(&mut |_| {}).await.unwrap();
    assert_eq!(writes(), before);

    // Create, edit, trash, restore and delete reach both
    let id = accounts.save_item(new_item("Router", "one")).await.unwrap();
    assert!(on_server(&b).await.contains(&"Router".to_string()));
    let mut item = accounts.edit_data(&id).await.unwrap();
    item.password = "two".into();
    item.name = "Router (home)".into();
    accounts.save_item(item).await.unwrap();
    assert!(on_server(&b).await.contains(&"Router (home)".to_string()));
    accounts.delete_item(&id, false).await.unwrap();
    assert!(on_server(&b).await.contains(&"-Router (home)".to_string()));
    accounts.restore_item(&id).await.unwrap();
    assert!(on_server(&b).await.contains(&"Router (home)".to_string()));
    accounts.delete_item(&id, true).await.unwrap();
    for server in [&a, &b] {
        assert!(!on_server(server).await.iter().any(|n| n.contains("Router")));
    }

    // Keys are not stored in the clear, and unlocking opens both
    accounts.lock().await;
    assert!(accounts.view().await.is_err());
    let links = std::fs::read_to_string(dir.join("mirror.json")).unwrap();
    assert!(links.starts_with("2.") && !links.contains('{'));
    // An older Litewarden sharing the folder rewrites the state with only what it knows
    let state_file = dir.join("state.json");
    let mut state: Value = serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
    let known = ["server", "email", "name", "kdf", "userKey", "privateKey", "tokens", "quickUnlock"];
    state["account"].as_object_mut().unwrap().retain(|k, _| known.contains(&k.as_str()));
    std::fs::write(&state_file, state.to_string()).unwrap();
    let accounts = Accounts::load(dir.clone()).unwrap();
    accounts.first().lock().await.unlock(PASSWORD).await.unwrap();
    accounts.open_second().await;
    assert!(accounts.status().await.second.unwrap().unlocked);
    assert!(accounts.view().await.unwrap().items.iter().any(|i| i.name == "Only on B"));

    // A server that is down does not hide the other, and nothing is changed
    second.lock().unwrap().down = true;
    let view = accounts.sync(&mut |_| {}).await.unwrap();
    assert!(view.items.iter().any(|i| i.name == "GitHub"));
    assert!(view.warnings.iter().any(|w| w.contains("server is down")), "{:?}", view.warnings);
    let error = view.backup.and_then(|b| b.error).expect("failure stays visible");
    assert!(error.contains("server is down"), "{error}");
    let servers = accounts.view().await.unwrap().backup.unwrap().servers;
    assert!(servers[0].download_ms.is_some() && servers[1].download_ms.is_none(), "{servers:?}");
    // It is still there after the warning was shown once
    assert!(accounts.report().await.unwrap().backup.unwrap().error.is_some());
    second.lock().unwrap().down = false;
    assert!(accounts.sync(&mut |_| {}).await.unwrap().backup.unwrap().error.is_none());

    // With nothing new on either, neither is downloaded and they still count as synced
    let downloads = || (first.lock().unwrap().syncs, second.lock().unwrap().syncs);
    accounts.sync(&mut |_| {}).await.unwrap();
    let before = downloads();
    let backup = accounts.sync(&mut |_| {}).await.unwrap().backup.unwrap();
    assert_eq!(downloads(), before);
    assert!(backup.error.is_none() && backup.servers.iter().all(|s| s.unchanged && s.download_ms.is_none()), "{backup:?}");

    // Removing the second account leaves both servers as they are
    accounts.remove_second().await.unwrap();
    assert!(accounts.status().await.second.is_none() && !dir.join("mirror.json").exists());
    assert!(on_server(&b).await.contains(&"Only on B".to_string()));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_made_elsewhere_are_carried_over() {
    let (_first, a) = setup();
    let (_second, b) = setup();
    let dir = std::env::temp_dir().join(format!("litewarden-test-{}", uuid::Uuid::new_v4()));
    let accounts = Accounts::load(dir.clone()).unwrap();
    log_in(&accounts, &a).await;
    accounts.begin_add().await.unwrap();
    log_in(&accounts, &b).await;
    accounts.sync(&mut |_| {}).await.unwrap();

    // Another client, talking to the first server only
    let (mut web, web_dir) = new_vault();
    let req = LoginRequest { server: a.clone(), email: EMAIL.into(), password: PASSWORD.into(), ..Default::default() };
    web.login(req).await.unwrap();
    web.login_two_factor(0, "123456", false).await.unwrap();
    web.sync().await.unwrap();
    let mut item = web.edit_data("c1").unwrap();
    item.password = "changed-in-web".into();
    web.save_item(item).await.unwrap();
    web.delete_item("c2", true).await.unwrap();

    let view = accounts.sync(&mut |_| {}).await.unwrap();
    // The edit is copied; the item deleted for good only moves to the other trash
    assert!(on_server(&b).await.contains(&"-Wifi".to_string()));
    assert!(view.items.iter().any(|i| i.name == "Wifi" && i.deleted));
    let mut check = Vault::load(web_dir.join("b")).unwrap();
    let req = LoginRequest { server: b.clone(), email: EMAIL.into(), password: PASSWORD.into(), ..Default::default() };
    check.login(req).await.unwrap();
    check.login_two_factor(0, "123456", false).await.unwrap();
    check.sync().await.unwrap();
    assert_eq!(&*check.field_value("c1", "password").unwrap(), "changed-in-web");
    assert_eq!(&*check.field_value("c1", "field:0").unwrap(), "4242");
    assert_eq!(check.detail("c1").unwrap().password_history, 1);

    // Changed on both since the last sync: the newer wins, the older is kept
    let mut item = check.edit_data("c1").unwrap();
    item.password = "from-b".into();
    check.save_item(item).await.unwrap();
    web.sync().await.unwrap();
    for password in ["from-a", "from-a-again"] {
        let mut item = web.edit_data("c1").unwrap();
        item.password = password.into();
        web.save_item(item).await.unwrap();
    }
    accounts.sync(&mut |_| {}).await.unwrap();
    let view = accounts.sync(&mut |_| {}).await.unwrap();
    assert_eq!(&*accounts.field_value("c1", "password").await.unwrap(), "from-a-again");
    let older = view.items.iter().find(|i| i.name.starts_with("GitHub (conflict from ")).expect("older copy kept");
    assert_eq!(&*accounts.field_value(&older.id, "password").await.unwrap(), "from-b");
    for server in [&a, &b] {
        assert!(on_server(server).await.iter().any(|n| n.starts_with("GitHub (conflict from ")));
    }
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(web_dir);
}
