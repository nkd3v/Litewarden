//! The vault core: account state, login/unlock, sync and item operations.
//! Independent of Tauri so it can be tested against a mock server.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

use reqwest::Method;
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::api::{self, Api, Device, TokenOutcome};
use crate::crypto::{self, Kdf, SymKey};
use crate::error::{Error, Result};
use crate::models::*;
use crate::passkey::{self, Authenticator};
use crate::totp::{Totp, TotpCode};
use crate::util::{camelize, ci, iso_now, now_secs};

mod portable;
pub use portable::{Entry, Portable};

const STATE_FILE: &str = "state.json";
const CACHE_FILE: &str = "cache.json";
const PASSKEY_REJECTED: &str = "The server rejected this passkey. It must be added under \"Log in with passkey\" in the web vault; \
    a passkey for two-step login does not work here.";

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// Minutes of inactivity before the vault locks (0 = never)
    pub lock_minutes: u32,
    /// Seconds before copied secrets are cleared from the clipboard (0 = never)
    pub clipboard_seconds: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { lock_minutes: 15, clipboard_seconds: 30 }
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Account {
    server: String,
    email: String,
    name: Option<String>,
    kdf: Kdf,
    /// User key encrypted with the stretched master key (from the server).
    user_key: String,
    /// RSA private key encrypted with the user key.
    private_key: Option<String>,
    /// Tokens, encrypted with the user key so nothing usable is stored in plaintext.
    tokens: String,
    /// The user key as protected by Windows Hello or Touch ID, if turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quick_unlock: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Persisted {
    device_id: String,
    settings: Settings,
    account: Option<Account>,
    /// "Remember me" two-factor tokens, per email.
    remember: HashMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
struct Tokens {
    access: String,
    refresh: Option<String>,
    expiry: u64,
    api_key: Option<(String, String)>,
}

/// What a running sync is doing.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "stage", rename_all = "camelCase")]
pub enum SyncProgress {
    /// Waiting for the server, which may take a while to assemble a large vault.
    Requesting,
    /// Nothing changed on the server since the last download.
    Unchanged,
    /// Bytes received, of `total` if the server says.
    Downloading { received: u64, total: Option<u64> },
    /// Items decrypted so far.
    Decrypting { done: usize, total: usize },
    /// One of two accounts has synced: what there is to show so far.
    Partial { view: VaultView },
    /// Changes copied from one account to the other.
    Mirroring { done: usize, total: usize },
}

/// Encrypted sync data as returned by the server (only ids, dates and flags are plaintext).
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Cache {
    profile: Value,
    folders: Vec<Value>,
    ciphers: Vec<Value>,
    last_sync: u64,
    /// The account's revision date when this was downloaded. Local changes
    /// leave it as it was, so the next sync downloads what the server made of them.
    revision: Option<i64>,
}

struct Session {
    user_key: SymKey,
    private_key: Option<RsaPrivateKey>,
    org_keys: HashMap<String, SymKey>,
    orgs: Vec<NamedRef>,
    folders: Vec<NamedRef>,
    tokens: Tokens,
    cache: Cache,
    summaries: Vec<ItemSummary>,
    reprompt_ok: HashSet<String>,
    /// Tells this session from earlier ones.
    id: u64,
    /// Counts local changes to the cache.
    edits: u64,
}

/// A sync that is being downloaded. It borrows nothing from the vault, which
/// stays usable meanwhile.
pub struct SyncRequest {
    api: Api,
    token: String,
    session: u64,
    edits: u64,
    /// The revision of the cache. `None`: download whatever the server says.
    known: Option<i64>,
}

/// What a [`SyncRequest`] brought back.
pub struct Download {
    revision: Option<i64>,
    /// `None`: the cache is up to date.
    raw: Option<Value>,
}

impl SyncRequest {
    pub async fn download(&self, progress: &mut (dyn FnMut(SyncProgress) + Send)) -> Result<Download> {
        // Asked first: a change made during the download shows up next time
        let revision = self.api.revision_date(&self.token).await?;
        if revision.is_some() && revision == self.known {
            progress(SyncProgress::Unchanged);
            return Ok(Download { revision, raw: None });
        }
        let raw = self.api.sync(&self.token, &mut |received, total| progress(SyncProgress::Downloading { received, total })).await?;
        Ok(Download { revision, raw: Some(raw) })
    }
}

/// Sync a shared vault, holding it only before and after the download, which
/// can take minutes. Locking, settings and everything else must not wait for it.
/// Nothing is downloaded if the account has not changed.
pub async fn sync_shared(vault: &tokio::sync::Mutex<Vault>, progress: &mut (dyn FnMut(SyncProgress) + Send)) -> Result<VaultView> {
    let mut refresh = false;
    // Again if the token was rejected, or items changed during the download
    for _ in 0..3 {
        progress(SyncProgress::Requesting);
        let request = vault.lock().await.begin_sync(refresh).await?;
        refresh = false;
        let download = match request.download(progress).await {
            Err(Error::Unauthorized) => {
                refresh = true;
                continue;
            }
            r => r?,
        };
        if let Some(view) = vault.lock().await.finish_sync(request, download, progress)? {
            return Ok(view);
        }
    }
    Err(Error::msg("The vault kept changing during the sync. Try again."))
}

struct Pending {
    server: String,
    email: String,
    kdf: Kdf,
    master_key: Zeroizing<[u8; 32]>,
    hash: String,
    api_key: Option<(String, String)>,
}

/// What a successful token request gives us. The account is stored once the
/// user key has been unwrapped.
struct Grant {
    server: String,
    email: String,
    kdf: Kdf,
    enc_user_key: String,
    private_key: Option<String>,
    tokens: Tokens,
}

impl Grant {
    /// `kdf` is used where the response does not include the account's parameters.
    fn new(json: &Value, server: String, email: String, kdf: Kdf, api_key: Option<(String, String)>) -> Result<Self> {
        let enc_user_key = str_of(json, "Key")
            .or_else(|| {
                let opts = ci(json, "UserDecryptionOptions")?;
                str_of(ci(opts, "MasterPasswordUnlock")?, "MasterKeyEncryptedUserKey")
            })
            .ok_or_else(|| Error::msg("The server did not return a vault key (SSO / key-connector accounts are not supported)"))?;
        let tokens = Tokens {
            access: str_of(json, "access_token").ok_or_else(|| Error::msg("No access token returned"))?,
            refresh: str_of(json, "refresh_token"),
            expiry: now_secs() + ci(json, "expires_in").and_then(Value::as_u64).unwrap_or(3600),
            api_key,
        };
        let kdf = kdf_of(json, kdf).unwrap_or(kdf);
        Ok(Grant { server, email, kdf, enc_user_key, private_key: str_of(json, "PrivateKey"), tokens })
    }
}

/// The KDF parameters in a token response, if it has any.
fn kdf_of(json: &Value, fallback: Kdf) -> Option<Kdf> {
    let num = |k: &str| ci(json, k).and_then(Value::as_u64).map(|n| n as u32);
    Some(Kdf {
        kind: num("Kdf")? as u8,
        iterations: num("KdfIterations").unwrap_or(fallback.iterations),
        memory: num("KdfMemory"),
        parallelism: num("KdfParallelism"),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub state: &'static str,
    pub email: Option<String>,
    pub server: Option<String>,
    pub settings: Settings,
    /// Windows Hello or Touch ID is turned on for this account.
    pub quick_unlock: bool,
}

#[derive(Serialize, Debug, PartialEq)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum LoginOutcome {
    Success,
    TwoFactor { providers: Vec<u8> },
    NewDevice,
    /// The passkey was accepted but could not decrypt the vault.
    MasterPassword { email: String },
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct LoginRequest {
    pub server: String,
    pub email: String,
    pub password: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

pub struct Vault {
    dir: PathBuf,
    state: Persisted,
    session: Option<Session>,
    pending: Option<Pending>,
    /// A passkey login that still needs the master password.
    pending_passkey: Option<Grant>,
    /// Sessions opened so far.
    sessions: u64,
}

async fn derive_key(password: &str, email: &str, kdf: Kdf) -> Result<Zeroizing<[u8; 32]>> {
    let (password, email) = (Zeroizing::new(password.to_string()), email.to_string());
    tokio::task::spawn_blocking(move || crypto::derive_master_key(&password, &email, &kdf))
        .await
        .map_err(|e| Error::msg(e.to_string()))?
}

fn dec(s: &Option<String>, key: &SymKey) -> Option<String> {
    s.as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|s| crypto::decrypt_str(s, key).ok())
        .filter(|s| !s.is_empty())
}

fn str_of(v: &Value, k: &str) -> Option<String> {
    ci(v, k).and_then(Value::as_str).map(String::from)
}

impl Session {
    fn item_key(&self, c: &Cipher) -> Result<SymKey> {
        let base = match &c.organization_id {
            Some(o) => self.org_keys.get(o).ok_or_else(|| Error::msg("Missing organization key"))?,
            None => &self.user_key,
        };
        match &c.key {
            Some(k) if !k.is_empty() => SymKey::from_bytes(&crypto::decrypt(k, base)?),
            _ => Ok(base.clone()),
        }
    }

    fn rebuild(&mut self) {
        self.rebuild_with(&mut |_, _| {});
    }

    /// `progress` receives the number of items decrypted and how many there are.
    fn rebuild_with(&mut self, progress: &mut dyn FnMut(usize, usize)) {
        self.org_keys.clear();
        self.orgs.clear();
        if let Some(orgs) = self.cache.profile.get("organizations").and_then(Value::as_array) {
            for o in orgs {
                let (Some(id), name) = (str_of(o, "id"), str_of(o, "name").unwrap_or_default()) else { continue };
                if let (Some(pk), Some(k)) = (&self.private_key, o.get("key").and_then(Value::as_str)) {
                    if let Some(key) = crypto::rsa_decrypt(k, pk).ok().and_then(|b| SymKey::from_bytes(&b).ok()) {
                        self.org_keys.insert(id.clone(), key);
                    }
                }
                self.orgs.push(NamedRef { id, name });
            }
        }
        self.folders = self
            .cache
            .folders
            .iter()
            .filter_map(|f| {
                Some(NamedRef { id: str_of(f, "id")?, name: dec(&str_of(f, "name"), &self.user_key).unwrap_or_default() })
            })
            .collect();
        self.folders.sort_by_key(|f| f.name.to_lowercase());
        let total = self.cache.ciphers.len();
        let step = (total / 100).max(1);
        progress(0, total);
        let mut items = Vec::with_capacity(total);
        for (i, c) in self.cache.ciphers.iter().enumerate() {
            items.push(self.summarize(c));
            if (i + 1) % step == 0 || i + 1 == total {
                progress(i + 1, total);
            }
        }
        items.sort_by_cached_key(|i| i.name.to_lowercase());
        self.summaries = items;
    }

    fn summarize(&self, raw: &Value) -> ItemSummary {
        let c = Cipher::deserialize(raw).unwrap_or_default();
        let mut s = ItemSummary {
            id: c.id.clone(),
            kind: c.kind,
            name: String::new(),
            subtitle: String::new(),
            folder_id: c.folder_id.clone(),
            organization_id: c.organization_id.clone(),
            favorite: c.favorite.unwrap_or(false),
            deleted: c.deleted_date.is_some(),
            reprompt: c.reprompt == Some(1),
            has_totp: false,
            uris: vec![],
        };
        let Ok(key) = self.item_key(&c) else {
            s.name = "[Cannot decrypt]".into();
            return s;
        };
        s.name = match &c.name {
            Some(n) if !n.is_empty() => crypto::decrypt_str(n, &key).unwrap_or_else(|_| "[Cannot decrypt]".into()),
            _ => "(no name)".into(),
        };
        match c.kind {
            LOGIN => {
                if let Some(l) = &c.login {
                    s.subtitle = dec(&l.username, &key).unwrap_or_default();
                    s.has_totp = l.totp.as_deref().is_some_and(|t| !t.is_empty());
                    s.uris = l.uris.iter().flatten().filter_map(|u| dec(&u.uri, &key)).collect();
                }
            }
            CARD => {
                if let Some(card) = &c.card {
                    let brand = dec(&card.brand, &key).unwrap_or_default();
                    let last4: String = dec(&card.number, &key)
                        .map(|n| n.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect())
                        .unwrap_or_default();
                    s.subtitle = match (brand.is_empty(), last4.is_empty()) {
                        (_, true) => brand,
                        (true, false) => format!("*{last4}"),
                        _ => format!("{brand}, *{last4}"),
                    };
                }
            }
            IDENTITY => {
                if let Some(i) = &c.identity {
                    s.subtitle = [dec(&i.first_name, &key), dec(&i.last_name, &key)].into_iter().flatten().collect::<Vec<_>>().join(" ");
                }
            }
            SSH_KEY => {
                if let Some(k) = &c.ssh_key {
                    s.subtitle = dec(&k.key_fingerprint, &key).unwrap_or_default();
                }
            }
            _ => {}
        }
        s
    }

    fn find_raw(&self, id: &str) -> Result<&Value> {
        self.cache
            .ciphers
            .iter()
            .find(|c| c.get("id").and_then(Value::as_str) == Some(id))
            .ok_or_else(|| Error::msg("Item not found"))
    }

    fn cipher(&self, id: &str) -> Result<(Cipher, SymKey)> {
        let c = Cipher::deserialize(self.find_raw(id)?)?;
        let key = self.item_key(&c)?;
        Ok((c, key))
    }

    fn rows(c: &Cipher, key: &SymKey) -> Vec<Row> {
        let mut rows = Vec::new();
        let mut push = |k: &str, label: &str, value: Option<String>, secret: bool, kind: &'static str| {
            if let Some(v) = value {
                rows.push(Row { key: k.into(), label: label.into(), value: Some(v), secret, kind });
            }
        };
        let d = |s: &Option<String>| dec(s, key);
        match c.kind {
            LOGIN => {
                if let Some(l) = &c.login {
                    push("username", "Username", d(&l.username), false, "text");
                    push("password", "Password", d(&l.password), true, "password");
                    push("totp", "Verification code (TOTP)", d(&l.totp), true, "totp");
                    for (i, u) in l.uris.iter().flatten().enumerate() {
                        push(&format!("uri:{i}"), "Website", d(&u.uri), false, "uri");
                    }
                }
            }
            CARD => {
                if let Some(cd) = &c.card {
                    push("cardholderName", "Cardholder name", d(&cd.cardholder_name), false, "text");
                    push("brand", "Brand", d(&cd.brand), false, "text");
                    push("number", "Number", d(&cd.number), true, "password");
                    let exp = match (d(&cd.exp_month), d(&cd.exp_year)) {
                        (Some(m), Some(y)) => Some(format!("{m:0>2} / {y}")),
                        (m, y) => m.or(y),
                    };
                    push("expiration", "Expiration", exp, false, "text");
                    push("code", "Security code", d(&cd.code), true, "password");
                }
            }
            IDENTITY => {
                if let Some(i) = &c.identity {
                    let join = |parts: Vec<Option<String>>, sep: &str| {
                        let v: Vec<String> = parts.into_iter().flatten().collect();
                        (!v.is_empty()).then(|| v.join(sep))
                    };
                    push("name", "Name", join(vec![d(&i.title), d(&i.first_name), d(&i.middle_name), d(&i.last_name)], " "), false, "text");
                    push("identityUsername", "Username", d(&i.username), false, "text");
                    push("company", "Company", d(&i.company), false, "text");
                    push("email", "Email", d(&i.email), false, "text");
                    push("phone", "Phone", d(&i.phone), false, "text");
                    push("ssn", "Social security number", d(&i.ssn), true, "password");
                    push("passport", "Passport number", d(&i.passport_number), true, "password");
                    push("license", "License number", d(&i.license_number), false, "text");
                    let city = join(vec![d(&i.city), d(&i.state), d(&i.postal_code)], ", ");
                    let addr = join(vec![d(&i.address1), d(&i.address2), d(&i.address3), city, d(&i.country)], "\n");
                    push("address", "Address", addr, false, "multiline");
                }
            }
            SSH_KEY => {
                if let Some(k) = &c.ssh_key {
                    push("privateKey", "Private key", d(&k.private_key), true, "multiline");
                    push("publicKey", "Public key", d(&k.public_key), false, "text");
                    push("fingerprint", "Fingerprint", d(&k.key_fingerprint), false, "text");
                }
            }
            _ => {}
        }
        for (i, f) in c.fields.iter().flatten().enumerate() {
            let label = d(&f.name).unwrap_or_else(|| "Field".into());
            let key = format!("field:{i}");
            match f.kind.unwrap_or(0) {
                1 => push(&key, &label, Some(d(&f.value).unwrap_or_default()), true, "password"),
                2 => push(&key, &label, Some(d(&f.value).unwrap_or_else(|| "false".into())), false, "boolean"),
                3 => {}
                _ => push(&key, &label, Some(d(&f.value).unwrap_or_default()), false, "text"),
            }
        }
        push("notes", "Notes", d(&c.notes), false, "multiline");
        rows
    }

    fn check_reprompt(&self, c: &Cipher) -> Result<()> {
        if c.reprompt == Some(1) && !self.reprompt_ok.contains(&c.id) {
            return Err(Error::RepromptRequired);
        }
        Ok(())
    }

    fn upsert(&mut self, raw: Value) {
        let raw = camelize(raw);
        let id = raw.get("id").cloned();
        match self.cache.ciphers.iter_mut().find(|c| c.get("id") == id.as_ref()) {
            Some(slot) => *slot = raw,
            None => self.cache.ciphers.push(raw),
        }
    }
}

impl Vault {
    pub fn load(dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut state: Persisted =
            fs::read(dir.join(STATE_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let fresh = state.device_id.is_empty();
        if fresh {
            state.device_id = uuid::Uuid::new_v4().to_string();
        }
        let v = Vault { dir, state, session: None, pending: None, pending_passkey: None, sessions: 0 };
        if fresh {
            v.save_state()?;
        }
        Ok(v)
    }

    fn write_private(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let tmp = self.dir.join(format!("{name}.tmp"));
        fs::write(&tmp, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp, self.dir.join(name))?;
        Ok(())
    }

    fn save_state(&self) -> Result<()> {
        self.write_private(STATE_FILE, &serde_json::to_vec_pretty(&self.state)?)
    }

    fn save_cache(&self) -> Result<()> {
        let s = self.session.as_ref().ok_or(Error::Locked)?;
        self.write_private(CACHE_FILE, &serde_json::to_vec(&s.cache)?)
    }

    fn load_cache(&self) -> Cache {
        fs::read(self.dir.join(CACHE_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn session(&self) -> Result<&Session> {
        self.session.as_ref().ok_or(Error::Locked)
    }

    fn session_mut(&mut self) -> Result<&mut Session> {
        self.session.as_mut().ok_or(Error::Locked)
    }

    fn account(&self) -> Result<&Account> {
        self.state.account.as_ref().ok_or(Error::NotLoggedIn)
    }

    pub fn is_unlocked(&self) -> bool {
        self.session.is_some()
    }

    pub fn settings(&self) -> &Settings {
        &self.state.settings
    }

    pub fn set_settings(&mut self, s: Settings) -> Result<()> {
        self.state.settings = s;
        self.save_state()
    }

    pub fn status(&self) -> Status {
        let acc = self.state.account.as_ref();
        Status {
            state: match (acc, &self.session) {
                (None, _) => "loggedOut",
                (Some(_), None) => "locked",
                (Some(_), Some(_)) => "unlocked",
            },
            email: acc.map(|a| a.email.clone()),
            server: acc.map(|a| a.server.clone()),
            settings: self.state.settings.clone(),
            quick_unlock: acc.is_some_and(|a| a.quick_unlock.is_some()),
        }
    }

    // ---------- login ----------

    pub async fn login(&mut self, req: LoginRequest) -> Result<LoginOutcome> {
        self.lock();
        let server = api::normalize_server(&req.server)?;
        let email = req.email.trim().to_lowercase();
        if email.is_empty() || req.password.is_empty() {
            return Err(Error::msg("Email and master password are required"));
        }
        let api_key = match (req.client_id.as_deref().map(str::trim), req.client_secret.as_deref().map(str::trim)) {
            (Some(id), Some(secret)) if !id.is_empty() && !secret.is_empty() => Some((id.to_string(), secret.to_string())),
            (Some(id), _) if !id.is_empty() => return Err(Error::msg("API key client secret is required")),
            _ => None,
        };
        let kdf = Api::new(&server).prelogin(&email).await?;
        let master_key = derive_key(&req.password, &email, kdf).await?;
        let hash = crypto::master_password_hash(&master_key, &req.password);
        self.pending = Some(Pending { server, email, kdf, master_key, hash, api_key });
        self.attempt(None, None).await
    }

    pub async fn login_two_factor(&mut self, provider: u8, code: &str, remember: bool) -> Result<LoginOutcome> {
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        self.attempt(Some((provider, code, remember)), None).await
    }

    pub async fn login_new_device(&mut self, otp: &str) -> Result<LoginOutcome> {
        self.attempt(None, Some(otp.trim().to_string())).await
    }

    pub async fn send_two_factor_email(&self) -> Result<()> {
        let p = self.pending.as_ref().ok_or_else(|| Error::msg("Start the login again"))?;
        Api::new(&p.server).send_email_login(&p.email, &p.hash, &self.state.device_id).await
    }

    async fn attempt(&mut self, two_factor: Option<(u8, String, bool)>, otp: Option<String>) -> Result<LoginOutcome> {
        let p = self.pending.as_ref().ok_or_else(|| Error::msg("Start the login again"))?;
        let api = Api::new(&p.server);
        let device = Device { id: &self.state.device_id };
        let mut form = match &p.api_key {
            Some((id, secret)) => Api::api_key_form(&device, id, secret),
            None => Api::password_form(&device, &p.email, &p.hash),
        };
        let mut used_remember = false;
        match &two_factor {
            Some((provider, code, remember)) => {
                form.push(("twoFactorProvider", provider.to_string()));
                form.push(("twoFactorToken", code.clone()));
                form.push(("twoFactorRemember", if *remember { "1" } else { "0" }.into()));
            }
            None if p.api_key.is_none() => {
                if let Some(token) = self.state.remember.get(&p.email) {
                    form.push(("twoFactorProvider", "5".into()));
                    form.push(("twoFactorToken", token.clone()));
                    used_remember = true;
                }
            }
            None => {}
        }
        if let Some(o) = otp {
            form.push(("newDeviceOtp", o));
        }
        let email = p.email.clone();
        let auth_email = p.api_key.is_none().then_some(email.as_str());
        match api.token(form, auth_email).await? {
            TokenOutcome::TwoFactor(providers) => {
                if used_remember && self.state.remember.remove(&email).is_some() {
                    self.save_state()?;
                }
                Ok(LoginOutcome::TwoFactor { providers })
            }
            TokenOutcome::NewDeviceOtp => Ok(LoginOutcome::NewDevice),
            TokenOutcome::Success(json) => {
                self.finish_login(json, two_factor.is_some_and(|t| t.2))?;
                Ok(LoginOutcome::Success)
            }
        }
    }

    fn finish_login(&mut self, json: Value, remember: bool) -> Result<()> {
        let p = self.pending.take().ok_or_else(|| Error::msg("Start the login again"))?;
        let grant = Grant::new(&json, p.server, p.email, p.kdf, p.api_key)?;
        let user_key = crypto::decrypt_user_key(&grant.enc_user_key, &p.master_key)?;
        if remember {
            if let Some(t) = str_of(&json, "TwoFactorToken") {
                self.state.remember.insert(grant.email.clone(), t);
            }
        }
        self.store_login(grant, user_key)
    }

    /// Persist a successful login and unlock the vault.
    fn store_login(&mut self, grant: Grant, user_key: SymKey) -> Result<()> {
        self.state.account = Some(Account {
            server: grant.server,
            email: grant.email,
            name: None,
            kdf: grant.kdf,
            user_key: grant.enc_user_key,
            private_key: grant.private_key,
            tokens: crypto::encrypt_str(&serde_json::to_string(&grant.tokens)?, &user_key)?,
            quick_unlock: None,
        });
        let _ = fs::remove_file(self.dir.join(CACHE_FILE));
        self.save_state()?;
        self.open_session(user_key, grant.tokens, Cache::default());
        Ok(())
    }

    // ---------- passkey login ----------

    /// Log in with a passkey. If the passkey cannot decrypt the vault, the result
    /// is `MasterPassword` and `login_passkey_password` finishes the job.
    pub async fn login_passkey(&mut self, server: &str, authenticator: impl Authenticator) -> Result<LoginOutcome> {
        self.lock();
        let server = api::normalize_server(server)?;
        let api = Api::new(&server);
        let challenge = api.passkey_options().await?;
        let invalid = || Error::msg("The server sent invalid passkey options");
        let token = str_of(&challenge, "token").ok_or_else(invalid)?;
        let request = passkey::assertion_request(&server, ci(&challenge, "options").ok_or_else(invalid)?)?;
        let (request, assertion) = tokio::task::spawn_blocking(move || {
            let assertion = authenticator.get_assertion(&request);
            (request, assertion)
        })
        .await
        .map_err(|e| Error::msg(e.to_string()))?;
        let assertion = assertion?;

        let device = Device { id: &self.state.device_id };
        let form = Api::passkey_form(&device, &token, &passkey::device_response(&request, &assertion));
        let outcome = api.token(form, None).await.map_err(|e| match e {
            // All that Bitwarden and Vaultwarden say about a passkey they don't accept
            Error::Msg(m) if m == "invalid_grant" || m.starts_with("Invalid credential") => Error::msg(PASSKEY_REJECTED),
            e => e,
        })?;
        let TokenOutcome::Success(json) = outcome else {
            return Err(Error::msg("The server asked for further verification, which passkey login does not support"));
        };
        let access = str_of(&json, "access_token").ok_or_else(|| Error::msg("No access token returned"))?;
        let email = passkey::token_email(&access)?;
        let default_kdf = Kdf { kind: 0, iterations: 600_000, memory: None, parallelism: None };
        let kdf = match kdf_of(&json, default_kdf) {
            Some(kdf) => kdf,
            None => api.prelogin(&email).await?,
        };
        let grant = Grant::new(&json, server, email, kdf, None)?;

        let prf_option = ci(&json, "UserDecryptionOptions").and_then(|o| ci(o, "WebAuthnPrfOption"));
        let user_key = prf_option.zip(assertion.prf.as_ref()).and_then(|(option, prf)| {
            let key = passkey::unwrap_user_key(option, prf).ok()?;
            // A stale wrapped key must not open a session in which nothing decrypts.
            if let Some(private_key) = &grant.private_key {
                crypto::decrypt_private_key(private_key, &key).ok()?;
            }
            Some(key)
        });
        match user_key {
            Some(key) => {
                self.store_login(grant, key)?;
                Ok(LoginOutcome::Success)
            }
            None => {
                let email = grant.email.clone();
                self.pending_passkey = Some(grant);
                Ok(LoginOutcome::MasterPassword { email })
            }
        }
    }

    pub async fn login_passkey_password(&mut self, password: &str) -> Result<()> {
        let restart = || Error::msg("Start the login again");
        let grant = self.pending_passkey.as_ref().ok_or_else(restart)?;
        let master_key = derive_key(password, &grant.email, grant.kdf).await?;
        let user_key = crypto::decrypt_user_key(&grant.enc_user_key, &master_key)?;
        let grant = self.pending_passkey.take().ok_or_else(restart)?;
        self.store_login(grant, user_key)
    }

    fn open_session(&mut self, user_key: SymKey, tokens: Tokens, cache: Cache) {
        let private_key = self
            .state
            .account
            .as_ref()
            .and_then(|a| a.private_key.as_deref())
            .and_then(|k| crypto::decrypt_private_key(k, &user_key).ok());
        let mut s = Session {
            user_key,
            private_key,
            org_keys: HashMap::new(),
            orgs: vec![],
            folders: vec![],
            tokens,
            cache,
            summaries: vec![],
            reprompt_ok: HashSet::new(),
            id: self.sessions,
            edits: 0,
        };
        self.sessions += 1;
        s.rebuild();
        self.session = Some(s);
    }

    pub async fn unlock(&mut self, password: &str) -> Result<()> {
        let acc = self.account()?.clone();
        let mk = derive_key(password, &acc.email, acc.kdf).await?;
        let user_key = crypto::decrypt_user_key(&acc.user_key, &mk)?;
        let tokens: Tokens = crypto::decrypt_str(&acc.tokens, &user_key)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let cache = self.load_cache();
        self.open_session(user_key, tokens, cache);
        Ok(())
    }

    // ---------- quick unlock ----------
    // The system dialogs are shown by the caller, so that the vault is not held
    // while the user looks at them.

    /// Names this installation to the system's key store.
    pub fn device_id(&self) -> &str {
        &self.state.device_id
    }

    /// The vault key, to be protected by Windows Hello or Touch ID.
    pub fn user_key_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(self.session()?.user_key.to_bytes())
    }

    /// Store what protecting `key` produced.
    pub fn enable_quick_unlock(&mut self, key: &[u8], stored: String) -> Result<()> {
        // The account may have changed while the dialog was open
        if *self.user_key_bytes()? != key {
            return Err(Error::msg("The account changed. Try again."));
        }
        self.state.account.as_mut().ok_or(Error::NotLoggedIn)?.quick_unlock = Some(stored);
        self.save_state()
    }

    pub fn disable_quick_unlock(&mut self) -> Result<()> {
        if let Some(acc) = self.state.account.as_mut() {
            acc.quick_unlock = None;
        }
        self.save_state()
    }

    pub fn quick_unlock_data(&self) -> Result<String> {
        self.account()?.quick_unlock.clone().ok_or_else(|| Error::msg("Quick unlock is not turned on"))
    }

    /// Unlock with the key that Windows Hello or Touch ID released.
    pub fn unlock_with_user_key(&mut self, key: &[u8]) -> Result<()> {
        let acc = self.account()?;
        if acc.quick_unlock.is_none() {
            return Err(Error::msg("Quick unlock is not turned on"));
        }
        let user_key = SymKey::from_bytes(key)?;
        // The tokens are encrypted with the current key, so this tells a stale one apart
        let tokens: Option<Tokens> = crypto::decrypt_str(&acc.tokens, &user_key).ok().and_then(|s| serde_json::from_str(&s).ok());
        let stale_private_key = acc.private_key.as_deref().is_some_and(|k| crypto::decrypt_private_key(k, &user_key).is_err());
        let Some(tokens) = tokens.filter(|_| !stale_private_key) else {
            self.disable_quick_unlock()?;
            return Err(Error::msg("The vault key has changed. Unlock with your master password."));
        };
        let cache = self.load_cache();
        self.open_session(user_key, tokens, cache);
        Ok(())
    }

    async fn verify_password(&self, password: &str) -> Result<()> {
        let acc = self.account()?;
        let mk = derive_key(password, &acc.email, acc.kdf).await?;
        crypto::decrypt_user_key(&acc.user_key, &mk).map(|_| ())
    }

    pub fn lock(&mut self) {
        self.session = None;
        self.pending = None;
        self.pending_passkey = None;
    }

    pub fn logout(&mut self) -> Result<()> {
        self.lock();
        self.state.account = None;
        let _ = fs::remove_file(self.dir.join(CACHE_FILE));
        self.save_state()
    }

    // ---------- tokens & sync ----------

    fn set_tokens(&mut self, tokens: Tokens) -> Result<()> {
        let s = self.session.as_mut().ok_or(Error::Locked)?;
        let enc = crypto::encrypt_str(&serde_json::to_string(&tokens)?, &s.user_key)?;
        s.tokens = tokens;
        self.state.account.as_mut().ok_or(Error::NotLoggedIn)?.tokens = enc;
        self.save_state()
    }

    async fn refresh_tokens(&mut self) -> Result<String> {
        let server = self.account()?.server.clone();
        let old = self.session()?.tokens.clone();
        let api = Api::new(&server);
        let json = match &old.api_key {
            Some((id, secret)) => {
                let form = Api::api_key_form(&Device { id: &self.state.device_id }, id, secret);
                match api.token(form, None).await {
                    Ok(TokenOutcome::Success(j)) => j,
                    _ => return Err(Error::SessionExpired),
                }
            }
            None => api.refresh(old.refresh.as_deref().ok_or(Error::SessionExpired)?).await?,
        };
        let tokens = Tokens {
            access: str_of(&json, "access_token").ok_or(Error::SessionExpired)?,
            refresh: str_of(&json, "refresh_token").or(old.refresh),
            expiry: now_secs() + ci(&json, "expires_in").and_then(Value::as_u64).unwrap_or(3600),
            api_key: old.api_key,
        };
        let access = tokens.access.clone();
        self.set_tokens(tokens)?;
        Ok(access)
    }

    async fn access_token(&mut self) -> Result<String> {
        let t = &self.session()?.tokens;
        if !t.access.is_empty() && t.expiry > now_secs() + 60 {
            return Ok(t.access.clone());
        }
        self.refresh_tokens().await
    }

    async fn call(&mut self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let api = Api::new(&self.account()?.server);
        let token = self.access_token().await?;
        match api.call(method.clone(), path, &token, body).await {
            Err(Error::Unauthorized) => {
                let token = self.refresh_tokens().await?;
                api.call(method, path, &token, body).await
            }
            r => r,
        }
    }

    /// Download everything while holding the vault. A shared vault uses [`sync_shared`].
    pub async fn sync(&mut self) -> Result<VaultView> {
        let mut request = self.begin_sync(false).await?;
        request.known = None;
        let download = match request.download(&mut |_| {}).await {
            Err(Error::Unauthorized) => {
                request = self.begin_sync(true).await?;
                request.known = None;
                request.download(&mut |_| {}).await?
            }
            r => r?,
        };
        self.finish_sync(request, download, &mut |_| {})?.ok_or_else(|| Error::msg("The vault changed during the sync"))
    }

    pub async fn begin_sync(&mut self, refresh: bool) -> Result<SyncRequest> {
        let api = Api::new(&self.account()?.server);
        let token = if refresh { self.refresh_tokens().await? } else { self.access_token().await? };
        let s = self.session()?;
        Ok(SyncRequest { api, token, session: s.id, edits: s.edits, known: s.cache.revision })
    }

    /// Apply a downloaded sync. `None` if items changed since the request, as
    /// the download may predate the change.
    pub fn finish_sync(&mut self, request: SyncRequest, download: Download, progress: &mut (dyn FnMut(SyncProgress) + Send)) -> Result<Option<VaultView>> {
        // Locked, or logged in again, while downloading
        let s = self.session.as_ref().filter(|s| s.id == request.session).ok_or(Error::Locked)?;
        if s.edits != request.edits {
            return Ok(None);
        }
        let Some(raw) = download.raw else {
            self.session_mut()?.cache.last_sync = now_secs();
            return self.view().map(Some);
        };
        let raw = camelize(raw);
        let take = |k: &str| raw.get(k).and_then(Value::as_array).cloned().unwrap_or_default();
        let cache = Cache { profile: raw.get("profile").cloned().unwrap_or(Value::Null), folders: take("folders"), ciphers: take("ciphers"), last_sync: now_secs(), revision: download.revision };
        if let Some(acc) = self.state.account.as_mut() {
            if let Some(k) = cache.profile.get("key").and_then(Value::as_str) {
                acc.user_key = k.to_string();
            }
            if let Some(k) = cache.profile.get("privateKey").and_then(Value::as_str) {
                acc.private_key = Some(k.to_string());
            }
            acc.name = cache.profile.get("name").and_then(Value::as_str).map(String::from);
        }
        self.save_state()?;
        let s = self.session_mut()?;
        s.cache = cache;
        s.rebuild_with(&mut |done, total| progress(SyncProgress::Decrypting { done, total }));
        self.save_cache()?;
        self.view().map(Some)
    }

    // ---------- reading ----------

    pub fn view(&self) -> Result<VaultView> {
        let s = self.session()?;
        Ok(VaultView { items: s.summaries.clone(), folders: s.folders.clone(), organizations: s.orgs.clone(), last_sync: s.cache.last_sync, warnings: vec![], backup: None })
    }

    pub fn detail(&self, id: &str) -> Result<ItemDetail> {
        let s = self.session()?;
        let (c, key) = s.cipher(id)?;
        let rows = Session::rows(&c, &key)
            .into_iter()
            .map(|mut r| {
                if r.secret {
                    r.value = None;
                }
                r
            })
            .collect();
        Ok(ItemDetail {
            id: c.id.clone(),
            kind: c.kind,
            name: s.summarize(s.find_raw(id)?).name,
            favorite: c.favorite.unwrap_or(false),
            deleted: c.deleted_date.is_some(),
            reprompt: c.reprompt == Some(1) && !s.reprompt_ok.contains(&c.id),
            editable: c.edit != Some(false),
            folder_id: c.folder_id.clone(),
            organization_id: c.organization_id.clone(),
            revision_date: c.revision_date.clone(),
            creation_date: c.creation_date.clone(),
            password_history: c.password_history.as_ref().map_or(0, Vec::len),
            rows,
            servers: vec![],
        })
    }

    /// The plaintext value of one field. For TOTP this is the current code.
    pub fn field_value(&self, id: &str, field: &str) -> Result<Zeroizing<String>> {
        let s = self.session()?;
        let (c, key) = s.cipher(id)?;
        let row = Session::rows(&c, &key).into_iter().find(|r| r.key == field).ok_or_else(|| Error::msg("Field not found"))?;
        if row.secret {
            s.check_reprompt(&c)?;
        }
        let value = Zeroizing::new(row.value.unwrap_or_default());
        if row.kind == "totp" {
            return Ok(Zeroizing::new(Totp::parse(&value)?.generate(now_secs()).code));
        }
        Ok(value)
    }

    pub fn totp(&self, id: &str) -> Result<TotpCode> {
        let s = self.session()?;
        let (c, key) = s.cipher(id)?;
        s.check_reprompt(&c)?;
        let secret = c.login.as_ref().and_then(|l| dec(&l.totp, &key)).ok_or_else(|| Error::msg("No TOTP configured"))?;
        Ok(Totp::parse(&secret)?.generate(now_secs()))
    }

    pub async fn unlock_reprompt(&mut self, id: &str, password: &str) -> Result<()> {
        self.verify_password(password).await?;
        self.session_mut()?.reprompt_ok.insert(id.to_string());
        Ok(())
    }

    pub fn edit_data(&self, id: &str) -> Result<EditItem> {
        let s = self.session()?;
        let (c, key) = s.cipher(id)?;
        s.check_reprompt(&c)?;
        let d = |v: &Option<String>| dec(v, &key).unwrap_or_default();
        let login = c.login.as_ref();
        Ok(EditItem {
            id: Some(c.id.clone()),
            kind: c.kind,
            name: d(&c.name),
            notes: d(&c.notes),
            favorite: c.favorite.unwrap_or(false),
            folder_id: c.folder_id.clone(),
            username: login.map(|l| d(&l.username)).unwrap_or_default(),
            password: login.map(|l| d(&l.password)).unwrap_or_default(),
            totp: login.map(|l| d(&l.totp)).unwrap_or_default(),
            uris: login.and_then(|l| l.uris.as_ref()).into_iter().flatten().map(|u| d(&u.uri)).collect(),
            fields: c
                .fields
                .iter()
                .flatten()
                .map(|f| EditField { name: d(&f.name), value: d(&f.value), kind: f.kind.unwrap_or(0), linked_id: f.linked_id })
                .collect(),
        })
    }

    // ---------- writing ----------

    pub async fn save_item(&mut self, item: EditItem) -> Result<String> {
        if item.name.trim().is_empty() {
            return Err(Error::msg("Name is required"));
        }
        let s = self.session()?;
        let (key, mut body, old) = match &item.id {
            Some(id) => {
                let raw = s.find_raw(id)?;
                let c = Cipher::deserialize(raw)?;
                if c.edit == Some(false) {
                    return Err(Error::msg("You don't have permission to edit this item"));
                }
                s.check_reprompt(&c)?;
                const KEEP: [&str; 15] = [
                    "type", "organizationId", "folderId", "favorite", "reprompt", "key", "name", "notes", "fields",
                    "passwordHistory", "login", "card", "identity", "secureNote", "sshKey",
                ];
                let mut body = json!({});
                for k in KEEP {
                    if let Some(v) = raw.get(k) {
                        body[k] = v.clone();
                    }
                }
                body["lastKnownRevisionDate"] = raw.get("revisionDate").cloned().unwrap_or(Value::Null);
                (s.item_key(&c)?, body, Some(c))
            }
            None => {
                if item.kind != LOGIN && item.kind != SECURE_NOTE {
                    return Err(Error::msg("Only logins and secure notes can be created"));
                }
                (s.user_key.clone(), json!({ "type": item.kind, "organizationId": null, "reprompt": 0 }), None)
            }
        };
        let enc = |v: &str| -> Result<Value> {
            Ok(if v.is_empty() { Value::Null } else { Value::String(crypto::encrypt_str(v, &key)?) })
        };
        body["encryptedFor"] = s.user_id();
        body["name"] = enc(item.name.trim())?;
        body["notes"] = enc(&item.notes)?;
        body["favorite"] = item.favorite.into();
        body["folderId"] = item.folder_id.clone().filter(|f| !f.is_empty()).map_or(Value::Null, Value::String);

        let kind = old.as_ref().map_or(item.kind, |c| c.kind);
        if kind == LOGIN {
            let mut login = body.get("login").cloned().filter(Value::is_object).unwrap_or_else(|| json!({}));
            let old_login = old.as_ref().and_then(|c| c.login.as_ref());
            let old_pw_enc = old_login.and_then(|l| l.password.clone()).filter(|p| !p.is_empty());
            let old_pw = old_login.and_then(|l| dec(&l.password, &key));
            if let (Some(enc_pw), Some(plain)) = (old_pw_enc, old_pw) {
                if plain != item.password {
                    let mut history = body.get("passwordHistory").and_then(Value::as_array).cloned().unwrap_or_default();
                    history.insert(0, json!({ "password": enc_pw, "lastUsedDate": iso_now() }));
                    history.truncate(5);
                    body["passwordHistory"] = Value::Array(history);
                    login["passwordRevisionDate"] = iso_now().into();
                }
            }
            login["username"] = enc(&item.username)?;
            login["password"] = enc(&item.password)?;
            login["totp"] = enc(item.totp.trim())?;
            let old_uris = login.get("uris").and_then(Value::as_array).cloned().unwrap_or_default();
            let mut uris = Vec::new();
            for (i, u) in item.uris.iter().map(|u| u.trim()).filter(|u| !u.is_empty()).enumerate() {
                let m = old_uris.get(i).and_then(|o| o.get("match")).cloned().unwrap_or(Value::Null);
                uris.push(json!({ "uri": enc(u)?, "uriChecksum": enc(&crypto::sha256_b64(u.as_bytes()))?, "match": m }));
            }
            login["uris"] = if uris.is_empty() { Value::Null } else { Value::Array(uris) };
            body["login"] = login;
        }
        if kind == SECURE_NOTE && body.get("secureNote").is_none_or(Value::is_null) {
            body["secureNote"] = json!({ "type": 0 });
        }
        let mut fields = Vec::new();
        for f in &item.fields {
            if f.name.trim().is_empty() && f.value.is_empty() {
                continue;
            }
            fields.push(json!({ "name": enc(f.name.trim())?, "value": enc(&f.value)?, "type": f.kind, "linkedId": f.linked_id }));
        }
        body["fields"] = if fields.is_empty() { Value::Null } else { Value::Array(fields) };

        let resp = match &item.id {
            Some(id) => self.call(Method::PUT, &format!("/ciphers/{id}"), Some(&body)).await?,
            None => self.call(Method::POST, "/ciphers", Some(&body)).await?,
        };
        let id = str_of(&resp, "id").ok_or_else(|| Error::msg("Unexpected server response"))?;
        let s = self.session_mut()?;
        s.upsert(resp);
        s.edits += 1;
        s.rebuild();
        self.save_cache()?;
        Ok(id)
    }

    pub async fn delete_item(&mut self, id: &str, permanent: bool) -> Result<()> {
        self.session()?.find_raw(id)?;
        if permanent {
            self.call(Method::DELETE, &format!("/ciphers/{id}"), None).await?;
            self.session_mut()?.cache.ciphers.retain(|c| c.get("id").and_then(Value::as_str) != Some(id));
        } else {
            self.call(Method::PUT, &format!("/ciphers/{id}/delete"), None).await?;
            let s = self.session_mut()?;
            if let Some(c) = s.cache.ciphers.iter_mut().find(|c| c.get("id").and_then(Value::as_str) == Some(id)) {
                c["deletedDate"] = iso_now().into();
            }
        }
        let s = self.session_mut()?;
        s.edits += 1;
        s.rebuild();
        self.save_cache()
    }

    pub async fn restore_item(&mut self, id: &str) -> Result<()> {
        let resp = self.call(Method::PUT, &format!("/ciphers/{id}/restore"), None).await?;
        let s = self.session_mut()?;
        if resp.is_object() {
            s.upsert(resp);
        } else if let Some(c) = s.cache.ciphers.iter_mut().find(|c| c.get("id").and_then(Value::as_str) == Some(id)) {
            c["deletedDate"] = Value::Null;
        }
        s.edits += 1;
        s.rebuild();
        self.save_cache()
    }

    pub async fn create_folder(&mut self, name: &str) -> Result<String> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::msg("Folder name is required"));
        }
        let body = json!({ "name": crypto::encrypt_str(name, &self.session()?.user_key)? });
        let resp = camelize(self.call(Method::POST, "/folders", Some(&body)).await?);
        let id = str_of(&resp, "id").ok_or_else(|| Error::msg("Unexpected server response"))?;
        let s = self.session_mut()?;
        s.cache.folders.push(resp);
        s.edits += 1;
        s.rebuild();
        self.save_cache()?;
        Ok(id)
    }
}
