//! Encrypted server models (as returned by /sync, camelCased) and the
//! decrypted view models sent to the UI.

use serde::{Deserialize, Serialize};

pub const LOGIN: u8 = 1;
pub const SECURE_NOTE: u8 = 2;
pub const CARD: u8 = 3;
pub const IDENTITY: u8 = 4;
pub const SSH_KEY: u8 = 5;

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct Cipher {
    pub id: String,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    #[serde(rename = "type")]
    pub kind: u8,
    pub name: Option<String>,
    pub notes: Option<String>,
    pub favorite: Option<bool>,
    pub reprompt: Option<u8>,
    pub edit: Option<bool>,
    pub key: Option<String>,
    pub login: Option<Login>,
    pub card: Option<Card>,
    pub identity: Option<Identity>,
    pub ssh_key: Option<SshKey>,
    pub fields: Option<Vec<Field>>,
    pub password_history: Option<Vec<PasswordHistory>>,
    pub revision_date: Option<String>,
    pub creation_date: Option<String>,
    pub deleted_date: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct Login {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Option<Vec<LoginUri>>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct LoginUri {
    pub uri: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct Card {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct Identity {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct SshKey {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub key_fingerprint: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct Field {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<u8>,
    pub linked_id: Option<u32>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct PasswordHistory {
    pub password: Option<String>,
    pub last_used_date: Option<String>,
}

// ---------- view models ----------

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ItemSummary {
    pub id: String,
    pub kind: u8,
    pub name: String,
    pub subtitle: String,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub favorite: bool,
    pub deleted: bool,
    pub reprompt: bool,
    pub has_totp: bool,
    pub uris: Vec<String>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NamedRef {
    pub id: String,
    pub name: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VaultView {
    pub items: Vec<ItemSummary>,
    pub folders: Vec<NamedRef>,
    pub organizations: Vec<NamedRef>,
    pub last_sync: u64,
    /// Trouble with one of two accounts that did not stop the rest.
    pub warnings: Vec<String>,
    /// How the last backup between two accounts went, since unlocking.
    pub backup: Option<Backup>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Backup {
    /// Why the accounts may differ. `None`: they agree.
    pub error: Option<String>,
    pub at: u64,
    /// Items that are never copied.
    pub skipped: usize,
    /// How long each account's transfers took, the first account's first.
    pub servers: Vec<Transfer>,
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Transfer {
    pub host: String,
    /// The last sync's download. `None`: it did not arrive, or was not needed.
    pub download_ms: Option<u64>,
    /// The last sync found nothing new to download.
    pub unchanged: bool,
    /// Time spent writing to this server in the last backup.
    pub upload_ms: u64,
    /// Changes written to it in that time.
    pub uploaded: usize,
}

/// One displayable field of an item. Secret values are withheld from the UI
/// until explicitly revealed or copied.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub key: String,
    pub label: String,
    pub value: Option<String>,
    pub secret: bool,
    /// text | password | uri | totp | multiline | boolean
    pub kind: &'static str,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ItemDetail {
    pub id: String,
    pub kind: u8,
    pub name: String,
    pub favorite: bool,
    pub deleted: bool,
    pub reprompt: bool,
    pub editable: bool,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub revision_date: Option<String>,
    pub creation_date: Option<String>,
    pub password_history: usize,
    pub rows: Vec<Row>,
    /// The servers holding the item, when two accounts are signed in.
    pub servers: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct EditField {
    pub name: String,
    pub value: String,
    pub kind: u8,
    pub linked_id: Option<u32>,
}

/// Plaintext item used by the editor (logins and secure notes are fully
/// editable; other types keep their type-specific data untouched).
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct EditItem {
    pub id: Option<String>,
    pub kind: u8,
    pub name: String,
    pub notes: String,
    pub favorite: bool,
    pub folder_id: Option<String>,
    pub username: String,
    pub password: String,
    pub totp: String,
    pub uris: Vec<String>,
    pub fields: Vec<EditField>,
}
