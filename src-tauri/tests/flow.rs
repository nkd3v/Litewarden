//! End-to-end test of the vault core against an in-process mock of the
//! Bitwarden API (prelogin, token + 2FA + refresh, sync, cipher CRUD).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use litewarden_lib::crypto::{self, Kdf, SymKey};
use litewarden_lib::error::Error;
use litewarden_lib::models::EditItem;
use litewarden_lib::vault::{LoginOutcome, LoginRequest, Vault};
use rsa::{pkcs8::DecodePrivateKey, Oaep, RsaPrivateKey, RsaPublicKey};
use serde_json::{json, Value};

const EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "hunter2 but longer";
const KDF: Kdf = Kdf { kind: 0, iterations: 5000, memory: None, parallelism: None };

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
}

type Shared = Arc<Mutex<Mock>>;

fn route(m: &mut Mock, method: &str, path: &str, headers: &HashMap<String, String>, body: &[u8]) -> (u16, Value) {
    let form: HashMap<String, String> = url::form_urlencoded::parse(body).into_owned().collect();
    let json_body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    if path == "/identity/accounts/prelogin" {
        return (200, json!({ "kdf": 0, "kdfIterations": KDF.iterations }));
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
            _ => (400, json!({ "error": "unsupported_grant_type" })),
        };
    }
    if headers.get("authorization").map(String::as_str) != Some(&format!("Bearer {}", m.access)) {
        return (401, Value::Null);
    }
    match (method, path) {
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
        ("PUT", p) if p.starts_with("/api/ciphers/") && p.ends_with("/delete") => {
            let id = &p["/api/ciphers/".len()..p.len() - "/delete".len()];
            let c = m.ciphers.iter_mut().find(|c| c["id"] == id).unwrap();
            c["deletedDate"] = "2026-01-01T00:00:00Z".into();
            (200, Value::Null)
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
            c["revisionDate"] = format!("2026-02-0{}T00:00:00Z", m.revision).into();
            m.ciphers[old] = c.clone();
            (200, c)
        }
        ("POST", "/api/ciphers") => {
            let mut c = json_body;
            c["id"] = format!("new-{}", m.ciphers.len()).into();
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
    };
    let state = Arc::new(Mutex::new(mock));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let s2 = state.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            handle(stream, &s2);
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
    let view = v.sync().await.unwrap();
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
