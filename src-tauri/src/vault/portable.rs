//! Items in a form that can move between accounts, and the parts of an account
//! that mirroring needs (see `crate::mirror`).

use super::*;

/// Where an item's content lives in a cipher.
const CONTENT: [&str; 11] =
    ["name", "notes", "favorite", "reprompt", "fields", "passwordHistory", "login", "card", "identity", "secureNote", "sshKey"];
/// The second account's user key.
const LINKED_FILE: &str = "linked.key";
/// Marks a value that is encrypted on the server.
const ENC: &str = "$enc";

/// What mirroring needs to know about an item.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: String,
    /// Hash of the decrypted content. Empty if the item cannot be mirrored.
    pub content: String,
    pub trashed: bool,
    pub revision: String,
}

impl Entry {
    /// Organization items, and items that cannot be read, stay where they are.
    pub fn mirrorable(&self) -> bool {
        !self.content.is_empty()
    }

    pub fn state(&self) -> String {
        format!("{}{}", if self.trashed { "-" } else { "+" }, self.content)
    }
}

/// A decrypted item, ready to be encrypted for another account.
pub struct Portable {
    kind: u8,
    folder: Option<String>,
    data: Map<String, Value>,
    pub trashed: bool,
}

impl Portable {
    pub fn rename(&mut self, suffix: &str) {
        let name = self.data.get("name").map(plain).and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
        self.data.insert("name".into(), json!({ ENC: format!("{name} {suffix}") }));
    }

    /// Hash of what the item says, however a server happens to spell it.
    pub fn content(&self) -> String {
        let mut c = Map::new();
        c.insert("type".into(), self.kind.into());
        c.insert("folder".into(), self.folder.clone().into());
        for key in ["name", "notes", "favorite", "card", "identity", "sshKey", "fields"] {
            c.insert(key.into(), self.data.get(key).map(plain).unwrap_or_default());
        }
        c.insert("reprompt".into(), (self.data.get("reprompt").and_then(Value::as_u64) == Some(1)).into());
        if let Some(login) = self.data.get("login").map(plain) {
            for key in ["username", "password", "totp", "fido2Credentials"] {
                c.insert(key.into(), login.get(key).cloned().unwrap_or_default());
            }
            let uris: Vec<Value> = login
                .get("uris")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|u| json!({ "uri": u.get("uri"), "match": u.get("match") }))
                .collect();
            c.insert("uris".into(), uris.into());
        }
        crypto::sha256_b64(prune(Value::Object(c)).to_string().as_bytes())
    }
}

/// Drop everything that means the same as being absent.
fn prune(v: Value) -> Value {
    let empty = |v: &Value| match v {
        Value::Null | Value::Bool(false) => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        Value::Number(_) | Value::Bool(true) => false,
    };
    match v {
        Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k, prune(v))).filter(|(_, v)| !empty(v)).collect()),
        Value::Array(a) => Value::Array(a.into_iter().map(prune).collect()),
        other => other,
    }
}

/// The value without the encryption marks.
fn plain(v: &Value) -> Value {
    match v {
        Value::Object(m) => match m.get(ENC) {
            Some(s) => s.clone(),
            None => Value::Object(m.iter().map(|(k, v)| (k.clone(), plain(v))).collect()),
        },
        Value::Array(a) => Value::Array(a.iter().map(plain).collect()),
        other => other.clone(),
    }
}

/// `2.iv|ct|mac`, or the old forms without a MAC. Dates and the like have no `|`.
fn is_enc_string(s: &str) -> bool {
    s.contains('|') && (s.starts_with("2.") || s.starts_with("0.") || !s.contains('.'))
}

fn open(v: &Value, key: &SymKey) -> Result<Value> {
    Ok(match v {
        Value::String(s) if s.starts_with("7.") => return Err(Error::Crypto),
        Value::String(s) if is_enc_string(s) => json!({ ENC: crypto::decrypt_str(s, key)? }),
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| Ok((k.clone(), open(v, key)?))).collect::<Result<_>>()?),
        Value::Array(a) => Value::Array(a.iter().map(|v| open(v, key)).collect::<Result<_>>()?),
        other => other.clone(),
    })
}

fn seal(v: &Value, key: &SymKey) -> Result<Value> {
    Ok(match v {
        Value::Object(m) => match m.get(ENC).and_then(Value::as_str) {
            Some(s) => Value::String(crypto::encrypt_str(s, key)?),
            None => Value::Object(m.iter().map(|(k, v)| Ok((k.clone(), seal(v, key)?))).collect::<Result<_>>()?),
        },
        Value::Array(a) => Value::Array(a.iter().map(|v| seal(v, key)).collect::<Result<_>>()?),
        other => other.clone(),
    })
}

fn id_of(v: &Value) -> Option<&str> {
    v.get("id").and_then(Value::as_str)
}

impl Session {
    /// Whose key encrypts what is written. Newer Vaultwarden servers refuse
    /// an item that does not say.
    pub(super) fn user_id(&self) -> Value {
        self.cache.profile.get("id").cloned().unwrap_or(Value::Null)
    }

    fn portable(&self, raw: &Value) -> Result<Portable> {
        let c = Cipher::deserialize(raw)?;
        if c.organization_id.is_some() || !(LOGIN..=SSH_KEY).contains(&c.kind) {
            return Err(Error::msg("This item cannot be copied"));
        }
        let key = self.item_key(&c)?;
        let mut data = Map::new();
        for k in CONTENT {
            if let Some(v) = raw.get(k).filter(|v| !v.is_null()) {
                data.insert(k.into(), open(v, &key)?);
            }
        }
        let folder = c.folder_id.as_ref().and_then(|id| self.folders.iter().find(|f| &f.id == id)).map(|f| f.name.clone());
        Ok(Portable { kind: c.kind, folder, data, trashed: c.deleted_date.is_some() })
    }

    fn entry(&self, raw: &Value) -> Option<Entry> {
        Some(Entry {
            id: id_of(raw)?.to_string(),
            content: self.portable(raw).map(|p| p.content()).unwrap_or_default(),
            trashed: raw.get("deletedDate").is_some_and(|d| !d.is_null()),
            revision: str_of(raw, "revisionDate").unwrap_or_default(),
        })
    }

    /// Update one item's summary. Rebuilding all of them for every copied item
    /// would take far too long on a large vault.
    fn changed(&mut self, id: &str) {
        self.edits += 1;
        self.summaries.retain(|s| s.id != id);
        if let Ok(raw) = self.find_raw(id) {
            let summary = self.summarize(raw);
            let name = summary.name.to_lowercase();
            let at = self.summaries.partition_point(|s| s.name.to_lowercase() <= name);
            self.summaries.insert(at, summary);
        }
    }
}

impl Vault {
    /// Unlocked, and holding what the server had at some point.
    pub fn has_synced(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.cache.last_sync > 0)
    }

    pub fn entries(&self) -> Result<Vec<Entry>> {
        let s = self.session()?;
        Ok(s.cache.ciphers.iter().filter_map(|c| s.entry(c)).collect())
    }

    pub fn entry(&self, id: &str) -> Option<Entry> {
        let s = self.session.as_ref()?;
        s.entry(s.find_raw(id).ok()?)
    }

    pub fn export(&self, id: &str) -> Result<Portable> {
        let s = self.session()?;
        s.portable(s.find_raw(id)?)
    }

    /// The folder with this name, made if there is none.
    pub async fn folder_named(&mut self, name: &str) -> Result<String> {
        match self.session()?.folders.iter().find(|f| f.name == name) {
            Some(f) => Ok(f.id.clone()),
            None => self.create_folder(name).await,
        }
    }

    pub fn folder_name(&self, id: &str) -> Option<String> {
        self.session.as_ref()?.folders.iter().find(|f| f.id == id).map(|f| f.name.clone())
    }

    /// Create an item from `p`, or make the item `id` like it. Call
    /// [`Vault::save_changes`] afterwards.
    pub async fn put_portable(&mut self, id: Option<&str>, p: &Portable) -> Result<String> {
        let old = match id {
            Some(id) => Some(self.entry(id).ok_or_else(|| Error::msg("Item not found"))?),
            None => None,
        };
        // Only the trash differs: leave the content alone
        if let Some(old) = old.as_ref().filter(|old| old.content == p.content()) {
            self.set_trashed(&old.id, p.trashed).await?;
            return Ok(old.id.clone());
        }
        if let Some(old) = old.as_ref().filter(|old| old.trashed) {
            self.set_trashed(&old.id, false).await?;
        }
        let folder = match &p.folder {
            Some(name) => Some(self.folder_named(name).await?),
            None => None,
        };
        let s = self.session()?;
        let mut body = json!({ "type": p.kind, "organizationId": null, "encryptedFor": s.user_id() });
        let key = match id {
            Some(id) => {
                let raw = s.find_raw(id)?;
                if let Some(k) = raw.get("key") {
                    body["key"] = k.clone();
                }
                body["lastKnownRevisionDate"] = raw.get("revisionDate").cloned().unwrap_or(Value::Null);
                s.item_key(&Cipher::deserialize(raw)?)?
            }
            None => s.user_key.clone(),
        };
        for k in CONTENT {
            body[k] = match p.data.get(k) {
                Some(v) => seal(v, &key)?,
                None => Value::Null,
            };
        }
        body["favorite"] = (p.data.get("favorite").and_then(Value::as_bool) == Some(true)).into();
        body["reprompt"] = p.data.get("reprompt").and_then(Value::as_u64).unwrap_or(0).into();
        body["folderId"] = folder.map_or(Value::Null, Value::String);
        let resp = match id {
            Some(id) => self.call(Method::PUT, &format!("/ciphers/{id}"), Some(&body)).await?,
            None => self.call(Method::POST, "/ciphers", Some(&body)).await?,
        };
        let new_id = str_of(&resp, "id").or_else(|| str_of(&resp, "Id")).ok_or_else(|| Error::msg("Unexpected server response"))?;
        let s = self.session_mut()?;
        s.upsert(resp);
        s.changed(&new_id);
        if p.trashed {
            self.set_trashed(&new_id, true).await?;
        }
        Ok(new_id)
    }

    /// Move to or out of the trash, if it isn't there already.
    pub async fn set_trashed(&mut self, id: &str, trashed: bool) -> Result<()> {
        let entry = self.entry(id).ok_or_else(|| Error::msg("Item not found"))?;
        if entry.trashed == trashed {
            return Ok(());
        }
        let action = if trashed { "delete" } else { "restore" };
        let resp = self.call(Method::PUT, &format!("/ciphers/{id}/{action}"), None).await?;
        let s = self.session_mut()?;
        if resp.is_object() {
            s.upsert(resp);
        }
        if let Some(c) = s.cache.ciphers.iter_mut().find(|c| id_of(c) == Some(id)) {
            c["deletedDate"] = if trashed { iso_now().into() } else { Value::Null };
        }
        s.changed(id);
        Ok(())
    }

    /// Write the cache to disk.
    pub fn save_changes(&self) -> Result<()> {
        self.save_cache()
    }

    /// Tells this session from earlier ones.
    pub fn session_id(&self) -> Option<u64> {
        self.session.as_ref().map(|s| s.id)
    }

    // ---------- the second account ----------

    /// Open a vault whose key is already known, as the first account keeps the second's.
    pub fn open_with_key(&mut self, key: &[u8]) -> Result<()> {
        let user_key = SymKey::from_bytes(key)?;
        let acc = self.account()?;
        let tokens: Tokens = crypto::decrypt_str(&acc.tokens, &user_key)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .ok_or_else(|| Error::msg("The vault key has changed. Add the account again."))?;
        let cache = self.load_cache();
        self.open_session(user_key, tokens, cache);
        Ok(())
    }

    /// Keep another account's vault key, encrypted with this one's. It has a
    /// file of its own: an older Litewarden sharing this folder rewrites the
    /// state, and would drop a field it does not know.
    pub fn set_linked_key(&mut self, key: Option<&[u8]>) -> Result<()> {
        match key {
            Some(key) => self.write_private(LINKED_FILE, crypto::encrypt(key, &self.session()?.user_key)?.as_bytes()),
            None => {
                self.remove_file(LINKED_FILE);
                Ok(())
            }
        }
    }

    pub fn linked_key(&self) -> Option<Zeroizing<Vec<u8>>> {
        let enc = fs::read_to_string(self.dir.join(LINKED_FILE)).ok()?;
        crypto::decrypt(&enc, &self.session.as_ref()?.user_key).ok()
    }

    /// Write a file that only this vault's key opens.
    pub fn write_sealed(&self, name: &str, text: &str) -> Result<()> {
        self.write_private(name, crypto::encrypt_str(text, &self.session()?.user_key)?.as_bytes())
    }

    pub fn read_sealed(&self, name: &str) -> Option<String> {
        let enc = fs::read_to_string(self.dir.join(name)).ok()?;
        crypto::decrypt_str(&enc, &self.session.as_ref()?.user_key).ok()
    }

    pub fn remove_file(&self, name: &str) {
        let _ = fs::remove_file(self.dir.join(name));
    }

    pub async fn check_password(&self, password: &str) -> Result<()> {
        self.verify_password(password).await
    }

    /// Show a protected item, after the password was checked.
    pub fn allow_reprompt(&mut self, id: &str) -> Result<()> {
        self.session_mut()?.reprompt_ok.insert(id.to_string());
        Ok(())
    }
}
