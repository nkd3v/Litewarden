//! Up to two accounts, say bitwarden.com and a Vaultwarden server, that back
//! each other up.
//!
//! Both are shown as one vault. Items missing from one are copied to the other,
//! and changes made on either are carried over. Which items belong together,
//! and what each looked like when they last agreed, is kept in a file encrypted
//! with the first account's key. That tells a change on one side from a change
//! on the other, and a deleted item from a new one.
//!
//! Nothing is destroyed here: an item deleted for good elsewhere only moves to
//! the other account's trash, and if both copies changed, the older one is kept
//! as a separate item.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Mutex, MutexGuard};

use crate::error::{Error, Result};
use crate::models::{Backup, EditItem, ItemDetail, NamedRef, Transfer, VaultView};
use crate::totp::TotpCode;
use crate::util::now_secs;
use crate::vault::{sync_shared, Entry, LoginOutcome, Status, SyncProgress, Vault};

const LINKS_FILE: &str = "mirror.json";
/// Marks the ids of the second account's items, folders and organizations.
const SECOND: &str = "2:";
/// Save after this many copies, so that an interrupted run loses little.
const CHECKPOINT: usize = 20;
/// Stop a run after this many failures in a row (offline, rate limit).
const GIVE_UP: usize = 3;
/// More linked items than this vanishing at once, and most of them, is not
/// believed: a server was probably reset or restored from an old backup.
const MASS_LOSS: usize = 10;

/// Two items that are copies of each other, and their state when last made equal.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Link {
    pub ids: [String; 2],
    pub states: [String; 2],
}

#[derive(Debug, PartialEq)]
pub enum Action {
    /// Create on the other side.
    Copy { from: usize, entry: Entry },
    /// Make the partner like this one.
    Push { from: usize, entry: Entry, other: Entry },
    /// Both changed: `from` is newer; keep the older as a separate item.
    Conflict { from: usize, entry: Entry, other: Entry },
    /// The partner was deleted for good.
    Trash { side: usize, entry: Entry },
}

impl Action {
    /// The account it writes to.
    fn target(&self) -> usize {
        match self {
            Action::Copy { from, .. } | Action::Push { from, .. } | Action::Conflict { from, .. } => 1 - from,
            Action::Trash { side, .. } => *side,
        }
    }
}

#[derive(Default, Debug)]
pub struct Plan {
    /// Links that stay as they are, or only needed their state noted.
    pub links: Vec<Link>,
    pub actions: Vec<Action>,
    pub warning: Option<String>,
}

fn link(a: &Entry, b: &Entry) -> Link {
    Link { ids: [a.id.clone(), b.id.clone()], states: [a.state(), b.state()] }
}

/// Work out what it takes to make two accounts agree.
pub fn plan(entries: [&[Entry]; 2], links: &[Link]) -> Plan {
    let by_id: [HashMap<&str, &Entry>; 2] = entries.map(|e| e.iter().map(|e| (e.id.as_str(), e)).collect());
    let mut plan = Plan::default();
    let mut used: [HashSet<&str>; 2] = Default::default();

    let mut lost = [0; 2];
    for l in links {
        for side in 0..2 {
            lost[side] += usize::from(!by_id[side].contains_key(l.ids[side].as_str()));
        }
    }
    let distrust = lost.map(|n| n > MASS_LOSS && n * 2 > links.len());

    for l in links {
        match [0, 1].map(|side| by_id[side].get(l.ids[side].as_str()).copied()) {
            [Some(a), Some(b)] => {
                used[0].insert(&a.id);
                used[1].insert(&b.id);
                if !a.mirrorable() || !b.mirrorable() {
                    plan.links.push(l.clone());
                    continue;
                }
                let changed = [a.state() != l.states[0], b.state() != l.states[1]];
                if a.state() == b.state() {
                    plan.links.push(link(a, b));
                    continue;
                }
                plan.links.push(l.clone());
                let (from, conflict) = match changed {
                    [true, false] => (0, false),
                    [false, true] => (1, false),
                    [true, true] => (usize::from(b.revision > a.revision), true),
                    // As the servers spelled them after the last copy
                    [false, false] => continue,
                };
                let (entry, other) = if from == 0 { (a.clone(), b.clone()) } else { (b.clone(), a.clone()) };
                plan.actions.push(if conflict { Action::Conflict { from, entry, other } } else { Action::Push { from, entry, other } });
            }
            [Some(a), None] | [None, Some(a)] => {
                let side = usize::from(!by_id[0].contains_key(l.ids[0].as_str()));
                if distrust[1 - side] {
                    used[side].insert(&a.id);
                    plan.links.push(l.clone());
                    plan.warning = Some("Many items vanished from one server, so deletions were not copied. Check that server.".into());
                } else if a.mirrorable() && a.state() == l.states[side] {
                    used[side].insert(&a.id);
                    if !a.trashed {
                        // Kept until the item is in the trash, in case that fails
                        plan.links.push(l.clone());
                        plan.actions.push(Action::Trash { side, entry: a.clone() });
                    }
                }
                // Otherwise it changed since: it is unlinked again, and copied back below
            }
            [None, None] => {}
        }
    }

    // Items that are the same on both sides belong together
    let [used_a, used_b] = &mut used;
    let mut free: HashMap<String, VecDeque<&Entry>> = HashMap::new();
    for e in entries[1].iter().filter(|e| e.mirrorable() && !used_b.contains(e.id.as_str())) {
        free.entry(e.state()).or_default().push_back(e);
    }
    let mut copies = Vec::new();
    for a in entries[0].iter().filter(|e| e.mirrorable() && !used_a.contains(e.id.as_str())) {
        match free.get_mut(&a.state()).and_then(VecDeque::pop_front) {
            Some(b) => {
                used_b.insert(&b.id);
                plan.links.push(link(a, b));
            }
            None if !a.trashed => copies.push(Action::Copy { from: 0, entry: a.clone() }),
            None => {}
        }
    }
    for b in entries[1].iter().filter(|e| e.mirrorable() && !e.trashed && !used_b.contains(e.id.as_str())) {
        copies.push(Action::Copy { from: 1, entry: b.clone() });
    }
    plan.actions.extend(copies);
    plan
}

/// The second account, as the UI shows it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Second {
    pub email: String,
    pub server: String,
    pub unlocked: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountsStatus {
    #[serde(flatten)]
    pub first: Status,
    pub second: Option<Second>,
}

pub struct Accounts {
    vaults: [Mutex<Vault>; 2],
    /// The login screen is adding the second account.
    adding: AtomicBool,
    /// Both accounts have synced since unlocking, so their differences are current.
    fresh: AtomicBool,
    /// Held while mirroring.
    mirroring: Mutex<()>,
    /// Something changed that the running mirror may not have seen.
    dirty: AtomicBool,
    warnings: std::sync::Mutex<Vec<String>>,
    /// How many items were last reported as not backed up.
    skipped: AtomicUsize,
    backup: std::sync::Mutex<Option<Backup>>,
    transfers: std::sync::Mutex<[Transfer; 2]>,
}

/// Which account an id from the UI belongs to, and the id there.
fn route(id: &str) -> (usize, &str) {
    match id.strip_prefix(SECOND) {
        Some(raw) => (1, raw),
        None => (0, id),
    }
}

fn ui_id(side: usize, raw: &str) -> String {
    if side == 0 {
        raw.to_string()
    } else {
        format!("{SECOND}{raw}")
    }
}

fn host(v: &Vault) -> String {
    let server = v.status().server.unwrap_or_default();
    url::Url::parse(&server).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or(server)
}

fn load_links(first: &Vault) -> Vec<Link> {
    first.read_sealed(LINKS_FILE).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_links(first: &Vault, links: &[Link]) -> Result<()> {
    first.write_sealed(LINKS_FILE, &serde_json::to_string(links)?)
}

/// The id of an item's copy in the other account.
fn partner(first: &Vault, second: &Vault, side: usize, id: &str) -> Option<String> {
    let both = [first, second];
    if !both[1 - side].is_unlocked() {
        return None;
    }
    let links = load_links(first);
    if let Some(l) = links.iter().find(|l| l.ids[side] == id) {
        return both[1 - side].entry(&l.ids[1 - side]).map(|e| e.id);
    }
    // Not mirrored yet, but already the same on both
    let state = both[side].entry(id).filter(Entry::mirrorable)?.state();
    both[1 - side]
        .entries()
        .ok()?
        .into_iter()
        .find(|e| e.mirrorable() && e.state() == state && !links.iter().any(|l| l.ids[1 - side] == e.id))
        .map(|e| e.id)
}

/// The id the merged view uses for one of the second account's folders.
fn merged_folder(first: &Vault, second: &Vault, id: Option<String>) -> Option<String> {
    let id = id?;
    let name = second.folder_name(&id)?;
    let same = first.view().ok().and_then(|v| v.folders.into_iter().find(|f| f.name == name));
    Some(same.map_or_else(|| ui_id(1, &id), |f| f.id))
}

fn merge(first: &Vault, second: &Vault) -> Result<VaultView> {
    let mut view = first.view()?;
    let Ok(other) = second.view() else { return Ok(view) };

    let links = load_links(first);
    let ids: HashSet<String> = view.items.iter().map(|i| i.id.clone()).collect();
    let linked: [HashSet<&str>; 2] = [0, 1].map(|s| links.iter().map(|l| l.ids[s].as_str()).collect());
    // The second account's copies of items already shown
    let mut hidden: HashSet<String> = links.iter().filter(|l| ids.contains(&l.ids[0])).map(|l| l.ids[1].clone()).collect();
    if other.items.iter().any(|i| !linked[1].contains(i.id.as_str())) {
        let mut shown: HashMap<String, usize> = HashMap::new();
        for e in first.entries()?.iter().filter(|e| e.mirrorable() && !linked[0].contains(e.id.as_str())) {
            *shown.entry(e.state()).or_default() += 1;
        }
        for i in other.items.iter().filter(|i| !linked[1].contains(i.id.as_str())) {
            let Some(e) = second.entry(&i.id).filter(Entry::mirrorable) else { continue };
            if let Some(n) = shown.get_mut(&e.state()).filter(|n| **n > 0) {
                *n -= 1;
                hidden.insert(e.id);
            }
        }
    }

    let folder_ids: HashMap<&str, String> = other
        .folders
        .iter()
        .map(|f| {
            let same = view.folders.iter().find(|a| a.name == f.name);
            (f.id.as_str(), same.map_or_else(|| ui_id(1, &f.id), |a| a.id.clone()))
        })
        .collect();
    for mut item in other.items.into_iter().filter(|i| !hidden.contains(&i.id)) {
        item.id = ui_id(1, &item.id);
        item.folder_id = item.folder_id.and_then(|f| folder_ids.get(f.as_str()).cloned());
        item.organization_id = item.organization_id.map(|o| ui_id(1, &o));
        view.items.push(item);
    }
    view.items.sort_by_cached_key(|i| i.name.to_lowercase());
    for f in &other.folders {
        let id = &folder_ids[f.id.as_str()];
        if !view.folders.iter().any(|a| &a.id == id) {
            view.folders.push(NamedRef { id: id.clone(), name: f.name.clone() });
        }
    }
    view.folders.sort_by_key(|f| f.name.to_lowercase());
    view.organizations.extend(other.organizations.into_iter().map(|o| NamedRef { id: ui_id(1, &o.id), name: o.name }));
    view.last_sync = view.last_sync.max(other.last_sync);
    Ok(view)
}

impl Accounts {
    pub fn load(dir: PathBuf) -> Result<Self> {
        let second = Vault::load(dir.join("second"))?;
        Ok(Accounts {
            vaults: [Mutex::new(Vault::load(dir)?), Mutex::new(second)],
            adding: AtomicBool::new(false),
            fresh: AtomicBool::new(false),
            mirroring: Mutex::new(()),
            dirty: AtomicBool::new(false),
            warnings: Default::default(),
            skipped: AtomicUsize::new(0),
            backup: Default::default(),
            transfers: Default::default(),
        })
    }

    /// The first account, which holds the settings and the lock.
    pub fn first(&self) -> &Mutex<Vault> {
        &self.vaults[0]
    }

    pub fn second(&self) -> &Mutex<Vault> {
        &self.vaults[1]
    }

    /// Always in this order, so that nothing deadlocks.
    async fn both(&self) -> (MutexGuard<'_, Vault>, MutexGuard<'_, Vault>) {
        let first = self.vaults[0].lock().await;
        (first, self.vaults[1].lock().await)
    }

    fn warn(&self, message: impl Into<String>) {
        let message = message.into();
        let mut warnings = self.warnings.lock().unwrap_or_else(|e| e.into_inner());
        if !warnings.contains(&message) {
            warnings.push(message);
        }
    }

    fn backup(&self) -> Option<Backup> {
        self.backup.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_backup(&self, backup: Option<Backup>) {
        *self.backup.lock().unwrap_or_else(|e| e.into_inner()) = backup;
    }

    fn transfers(&self) -> std::sync::MutexGuard<'_, [Transfer; 2]> {
        self.transfers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Forget the result and the times, as when the accounts change.
    fn reset_backup(&self) {
        self.set_backup(None);
        *self.transfers() = Default::default();
    }

    /// Note how a backup went; no error means it went well.
    fn record(&self, error: Option<String>) {
        let servers = self.transfers().iter().filter(|t| !t.host.is_empty()).cloned().collect();
        self.set_backup(Some(Backup { error, at: now_secs(), skipped: self.skipped.load(Ordering::SeqCst), servers }));
    }

    fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut *self.warnings.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub async fn status(&self) -> AccountsStatus {
        let (first, second) = self.both().await;
        let first = first.status();
        let other = second.status();
        let second = match (other.email, other.server) {
            (Some(email), Some(server)) if first.email.is_some() => Some(Second { email, server, unlocked: second.is_unlocked() }),
            _ => None,
        };
        AccountsStatus { first, second }
    }

    // ---------- login ----------

    /// The account the login screen is signing in to.
    pub fn login_target(&self) -> &Mutex<Vault> {
        &self.vaults[usize::from(self.adding.load(Ordering::SeqCst))]
    }

    /// The login screen now signs in to the second account.
    pub async fn begin_add(&self) -> Result<()> {
        let (mut first, mut second) = self.both().await;
        if !first.is_unlocked() {
            return Err(Error::Locked);
        }
        forget_second(&mut first, &mut second)?;
        self.fresh.store(false, Ordering::SeqCst);
        self.reset_backup();
        self.adding.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub async fn cancel_add(&self) -> Result<()> {
        if self.adding.swap(false, Ordering::SeqCst) {
            let (mut first, mut second) = self.both().await;
            forget_second(&mut first, &mut second)?;
        }
        Ok(())
    }

    /// Call with the result of every login step.
    pub async fn after_login(&self, outcome: &LoginOutcome) -> Result<()> {
        if *outcome != LoginOutcome::Success {
            return Ok(());
        }
        let (mut first, mut second) = self.both().await;
        if !self.adding.swap(false, Ordering::SeqCst) {
            // A new first account starts alone
            self.fresh.store(false, Ordering::SeqCst);
            return forget_second(&mut first, &mut second);
        }
        let account = |v: &Vault| (v.status().server, v.status().email);
        if account(&first) == account(&second) {
            forget_second(&mut first, &mut second)?;
            return Err(Error::msg("That is the account you are already signed in to"));
        }
        let key = second.user_key_bytes()?;
        first.set_linked_key(Some(&key))
    }

    /// Open the second account with the key the first one keeps.
    pub async fn open_second(&self) {
        let (first, mut second) = self.both().await;
        if second.status().state == "loggedOut" {
            return;
        }
        let opened = match first.linked_key() {
            Some(key) => second.open_with_key(&key),
            // Left over from an interrupted login
            None => second.logout(),
        };
        if let Err(e) = opened {
            let message = format!("{}: {e}", host(&second));
            self.record(Some(message.clone()));
            self.warn(message);
        }
    }

    pub async fn lock(&self) {
        self.fresh.store(false, Ordering::SeqCst);
        self.skipped.store(0, Ordering::SeqCst);
        self.reset_backup();
        let adding = self.adding.swap(false, Ordering::SeqCst);
        let (mut first, mut second) = self.both().await;
        if adding {
            let _ = forget_second(&mut first, &mut second);
        }
        first.lock();
        second.lock();
    }

    /// Log out of both.
    pub async fn logout(&self) -> Result<()> {
        self.reset_backup();
        self.adding.store(false, Ordering::SeqCst);
        self.fresh.store(false, Ordering::SeqCst);
        let (mut first, mut second) = self.both().await;
        forget_second(&mut first, &mut second)?;
        first.logout()
    }

    /// Log out of the second account. Nothing is deleted on either server.
    pub async fn remove_second(&self) -> Result<()> {
        self.reset_backup();
        self.fresh.store(false, Ordering::SeqCst);
        let (mut first, mut second) = self.both().await;
        forget_second(&mut first, &mut second)
    }

    // ---------- reading ----------

    pub async fn view(&self) -> Result<VaultView> {
        let (first, second) = self.both().await;
        let mut view = merge(&first, &second)?;
        view.backup = self.backup();
        Ok(view)
    }

    /// The view, with what went wrong since the last one reported.
    pub async fn report(&self) -> Result<VaultView> {
        let mut view = self.view().await?;
        view.warnings = self.take_warnings();
        Ok(view)
    }

    /// The account an item is in, and its id there.
    async fn item<'a, 'b>(&'a self, id: &'b str) -> (MutexGuard<'a, Vault>, usize, &'b str) {
        let (side, raw) = route(id);
        (self.vaults[side].lock().await, side, raw)
    }

    pub async fn detail(&self, id: &str) -> Result<ItemDetail> {
        let (first, second) = self.both().await;
        let (side, raw) = route(id);
        let vault = if side == 0 { &first } else { &second };
        let mut d = vault.detail(raw)?;
        d.id = id.to_string();
        if side == 1 {
            d.folder_id = merged_folder(&first, &second, d.folder_id);
            d.organization_id = d.organization_id.map(|o| ui_id(1, &o));
        }
        if second.is_unlocked() {
            d.servers.push(host(vault));
            if partner(&first, &second, side, raw).is_some() {
                d.servers.push(host(if side == 0 { &second } else { &first }));
            }
        }
        Ok(d)
    }

    pub async fn field_value(&self, id: &str, field: &str) -> Result<zeroize::Zeroizing<String>> {
        let (v, _, raw) = self.item(id).await;
        v.field_value(raw, field)
    }

    pub async fn totp(&self, id: &str) -> Result<TotpCode> {
        let (v, _, raw) = self.item(id).await;
        v.totp(raw)
    }

    pub async fn unlock_reprompt(&self, id: &str, password: &str) -> Result<()> {
        // Always the password that unlocks the app
        self.vaults[0].lock().await.check_password(password).await?;
        let (mut v, _, raw) = self.item(id).await;
        v.allow_reprompt(raw)
    }

    pub async fn edit_data(&self, id: &str) -> Result<EditItem> {
        let (first, second) = self.both().await;
        let (side, raw) = route(id);
        let mut item = if side == 0 { first.edit_data(raw)? } else { second.edit_data(raw)? };
        item.id = Some(id.to_string());
        if side == 1 {
            item.folder_id = merged_folder(&first, &second, item.folder_id);
        }
        Ok(item)
    }

    // ---------- writing ----------

    pub async fn save_item(&self, mut item: EditItem) -> Result<String> {
        let side = item.id.as_deref().map_or(0, |id| route(id).0);
        item.id = item.id.map(|id| route(&id).1.to_string());
        let id = {
            let (mut first, mut second) = self.both().await;
            // The folder may be one of the other account's
            if let Some((from, folder)) = item.folder_id.as_deref().filter(|f| !f.is_empty()).map(route) {
                if from != side {
                    let name = if from == 0 { first.folder_name(folder) } else { second.folder_name(folder) };
                    let vault = if side == 0 { &mut first } else { &mut second };
                    item.folder_id = match name {
                        Some(name) => Some(vault.folder_named(&name).await?),
                        None => None,
                    };
                } else {
                    item.folder_id = Some(folder.to_string());
                }
            }
            let vault = if side == 0 { &mut first } else { &mut second };
            ui_id(side, &vault.save_item(item).await?)
        };
        self.mirror_write().await;
        Ok(id)
    }

    pub async fn delete_item(&self, id: &str, permanent: bool) -> Result<()> {
        let (side, raw) = route(id);
        {
            let (mut first, mut second) = self.both().await;
            let copy = if permanent { partner(&first, &second, side, raw) } else { None };
            let (own, other) = if side == 0 { (&mut first, &mut second) } else { (&mut second, &mut first) };
            own.delete_item(raw, permanent).await?;
            if let Some(copy) = copy {
                // If this fails, the next sync moves the copy to the trash
                if let Err(e) = other.delete_item(&copy, true).await {
                    self.warn(format!("Not yet deleted on {}: {e}", host(other)));
                }
            }
        }
        self.mirror_write().await;
        Ok(())
    }

    pub async fn restore_item(&self, id: &str) -> Result<()> {
        {
            let (mut v, _, raw) = self.item(id).await;
            v.restore_item(raw).await?;
        }
        self.mirror_write().await;
        Ok(())
    }

    /// New folders go to the first account; the second gets them with their items.
    pub async fn create_folder(&self, name: &str) -> Result<String> {
        self.vaults[0].lock().await.create_folder(name).await
    }

    // ---------- sync ----------

    /// Sync what is signed in. With two accounts, each is shown as soon as it
    /// has arrived, and their differences are copied once both have.
    pub async fn sync(&self, progress: &mut (dyn FnMut(SyncProgress) + Send)) -> Result<VaultView> {
        if !self.vaults[1].lock().await.is_unlocked() {
            let mut view = sync_shared(&self.vaults[0], progress).await?;
            view.warnings = self.take_warnings();
            return Ok(view);
        }
        self.fresh.store(false, Ordering::SeqCst);

        let (tx, mut rx) = mpsc::unbounded_channel::<(usize, Option<SyncProgress>)>();
        let download = |side: usize, tx: mpsc::UnboundedSender<(usize, Option<SyncProgress>)>| async move {
            // From asking until the last byte, leaving out the decrypting
            let (mut asked, mut took, mut unchanged) = (Instant::now(), None, false);
            let mut report = |p| {
                match p {
                    SyncProgress::Requesting => (asked, unchanged) = (Instant::now(), false),
                    SyncProgress::Unchanged => unchanged = true,
                    SyncProgress::Downloading { .. } => took = Some(asked.elapsed().as_millis() as u64),
                    _ => {}
                }
                let _ = tx.send((side, Some(p)));
            };
            let result = sync_shared(&self.vaults[side], &mut report).await;
            {
                let name = host(&*self.vaults[side].lock().await);
                let transfer = &mut self.transfers()[side];
                transfer.host = name;
                transfer.download_ms = took.filter(|_| result.is_ok());
                transfer.unchanged = unchanged && result.is_ok();
            }
            if result.is_ok() {
                if let Ok(view) = self.view().await {
                    let _ = tx.send((side, Some(SyncProgress::Partial { view })));
                }
            }
            let _ = tx.send((side, None));
            result.map(drop)
        };
        let forward = async {
            // Two sets of progress would flicker: show the first account's while it runs
            let mut first_done = false;
            while let Some((side, p)) = rx.recv().await {
                match p {
                    Some(p) if side == 0 || first_done || matches!(p, SyncProgress::Partial { .. }) => progress(p),
                    None if side == 0 => first_done = true,
                    _ => {}
                }
            }
        };
        let (a, b, ()) = tokio::join!(download(0, tx.clone()), download(1, tx), forward);

        let failed = [a.err(), b.err()];
        if failed.iter().all(Option::is_some) {
            return Err(failed.into_iter().flatten().next().expect("both failed"));
        }
        if !self.vaults[0].lock().await.is_unlocked() {
            return Err(Error::Locked);
        }
        let ok = failed.iter().all(Option::is_none);
        for (side, e) in failed.into_iter().enumerate() {
            if let Some(e) = e {
                let name = host(&*self.vaults[side].lock().await);
                let message = format!("Sync with {name} failed: {e}");
                self.record(Some(message.clone()));
                self.warn(message);
            }
        }
        if ok {
            self.fresh.store(true, Ordering::SeqCst);
            self.mirror(progress).await;
        }
        self.report().await
    }

    /// Carry a change over to the other account. If a mirror is running, it
    /// makes another pass.
    async fn mirror_write(&self) {
        self.mirror(&mut |_| {}).await;
    }

    async fn mirror(&self, progress: &mut (dyn FnMut(SyncProgress) + Send)) {
        self.dirty.store(true, Ordering::SeqCst);
        while self.dirty.load(Ordering::SeqCst) && self.fresh.load(Ordering::SeqCst) {
            let Ok(_running) = self.mirroring.try_lock() else { return };
            for transfer in self.transfers().iter_mut() {
                (transfer.upload_ms, transfer.uploaded) = (0, 0);
            }
            while self.dirty.swap(false, Ordering::SeqCst) {
                match self.mirror_pass(progress).await {
                    Ok(error) => self.record(error),
                    // Locking stops a run; that is not worth a warning
                    Err(Error::Locked) => return,
                    Err(e) => {
                        let message = format!("Backup not finished: {e}");
                        self.record(Some(message.clone()));
                        self.warn(message);
                        return;
                    }
                }
            }
        }
    }

    /// Returns why some items could not be copied, if the rest were.
    async fn mirror_pass(&self, progress: &mut (dyn FnMut(SyncProgress) + Send)) -> Result<Option<String>> {
        let (sessions, mut links, actions) = {
            let (first, second) = self.both().await;
            if !first.has_synced() || !second.has_synced() {
                return Ok(Some("Waiting for both accounts to sync".into()));
            }
            let entries = [first.entries()?, second.entries()?];
            let plan = plan([&entries[0], &entries[1]], &load_links(&first));
            if let Some(w) = &plan.warning {
                self.warn(w.clone());
            }
            save_links(&first, &plan.links)?;
            let skipped = entries.iter().flatten().filter(|e| !e.mirrorable() && !e.trashed).count();
            // Said once, not after every change
            if self.skipped.swap(skipped, Ordering::SeqCst) != skipped && skipped > 0 {
                self.warn(format!("{skipped} items are not backed up (organization items, or ones Litewarden cannot read)"));
            }
            ([first.session_id(), second.session_id()], plan.links, plan.actions)
        };

        let total = actions.len();
        let mut failures = 0;
        let mut failed = 0;
        let mut last_error = String::new();
        for (done, action) in actions.into_iter().enumerate() {
            progress(SyncProgress::Mirroring { done, total });
            // Held for one item at a time, so that locking need not wait for all
            let (mut first, mut second) = self.both().await;
            if [first.session_id(), second.session_id()] != sessions {
                return Err(Error::Locked);
            }
            let target = action.target();
            let started = Instant::now();
            let result = apply(&mut first, &mut second, &mut links, action, &self.dirty).await;
            {
                let transfer = &mut self.transfers()[target];
                transfer.upload_ms += started.elapsed().as_millis() as u64;
                transfer.uploaded += usize::from(result.is_ok());
            }
            let last = done + 1 == total;
            failures = if result.is_ok() { 0 } else { failures + 1 };
            if last || failures >= GIVE_UP || (done + 1) % CHECKPOINT == 0 {
                // The caches first: a link to an item the cache lacks would look like a deletion
                first.save_changes()?;
                second.save_changes()?;
                save_links(&first, &links)?;
            }
            if let Err(e) = result {
                if failures >= GIVE_UP {
                    return Err(e);
                }
                failed += 1;
                last_error = e.to_string();
                self.warn(format!("An item was not backed up: {e}"));
            }
        }
        if total > 0 {
            progress(SyncProgress::Mirroring { done: total, total });
            let (first, second) = self.both().await;
            first.save_changes()?;
            second.save_changes()?;
            save_links(&first, &links)?;
        }
        Ok((failed > 0).then(|| format!("{failed} item{} not copied: {last_error}", if failed == 1 { "" } else { "s" })))
    }
}

fn forget_second(first: &mut Vault, second: &mut Vault) -> Result<()> {
    second.logout()?;
    first.remove_file(LINKS_FILE);
    first.set_linked_key(None)
}

/// Carry out one planned action, unless the items changed since it was planned.
async fn apply(first: &mut Vault, second: &mut Vault, links: &mut Vec<Link>, action: Action, again: &AtomicBool) -> Result<()> {
    let both = [first, second];
    let current = |v: &Vault, e: &Entry| v.entry(&e.id).as_ref() == Some(e);
    match action {
        Action::Copy { from, entry } => {
            if !current(both[from], &entry) || links.iter().any(|l| l.ids[from] == entry.id) {
                return Ok(());
            }
            let item = both[from].export(&entry.id)?;
            let id = both[1 - from].put_portable(None, &item).await?;
            note(&both, links, from, &entry.id, &id);
        }
        Action::Push { from, entry, other } => {
            if !current(both[from], &entry) || !current(both[1 - from], &other) {
                return Ok(());
            }
            let item = both[from].export(&entry.id)?;
            both[1 - from].put_portable(Some(&other.id), &item).await?;
            note(&both, links, from, &entry.id, &other.id);
        }
        Action::Conflict { from, entry, other } => {
            if !current(both[from], &entry) || !current(both[1 - from], &other) {
                return Ok(());
            }
            let item = both[from].export(&entry.id)?;
            if !other.trashed && other.content != entry.content {
                let name = host(both[1 - from]);
                let mut older = both[1 - from].export(&other.id)?;
                older.rename(&format!("(conflict from {name})"));
                both[1 - from].put_portable(None, &older).await?;
                // The next pass copies it across
                again.store(true, Ordering::SeqCst);
            }
            both[1 - from].put_portable(Some(&other.id), &item).await?;
            note(&both, links, from, &entry.id, &other.id);
        }
        Action::Trash { side, entry } => {
            if !current(both[side], &entry) {
                return Ok(());
            }
            both[side].set_trashed(&entry.id, true).await?;
            links.retain(|l| l.ids[side] != entry.id);
        }
    }
    Ok(())
}

/// Record that two items are now copies of each other.
fn note(both: &[&mut Vault; 2], links: &mut Vec<Link>, from: usize, id: &str, other: &str) {
    let ids = if from == 0 { [id, other] } else { [other, id] };
    links.retain(|l| l.ids[0] != ids[0] && l.ids[1] != ids[1]);
    if let (Some(a), Some(b)) = (both[0].entry(ids[0]), both[1].entry(ids[1])) {
        links.push(link(&a, &b));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(id: &str, content: &str, trashed: bool) -> Entry {
        Entry { id: id.into(), content: content.into(), trashed, revision: "1".into() }
    }

    fn l(a: &Entry, b: &Entry) -> Link {
        link(a, b)
    }

    #[test]
    fn matches_equal_items_and_copies_the_rest() {
        let a = [e("a1", "same", false), e("a2", "only-a", false), e("a3", "old", true), e("a4", "", false)];
        let b = [e("b1", "same", false), e("b2", "only-b", false)];
        let p = plan([&a, &b], &[]);
        assert_eq!(p.links, [l(&a[0], &b[0])]);
        assert_eq!(p.actions, [Action::Copy { from: 0, entry: a[1].clone() }, Action::Copy { from: 1, entry: b[1].clone() }]);
    }

    #[test]
    fn tells_which_side_changed() {
        let (a, b) = (e("a", "v1", false), e("b", "v1", false));
        let links = [l(&a, &b)];
        let changed = e("b", "v2", false);
        let p = plan([std::slice::from_ref(&a), std::slice::from_ref(&changed)], &links);
        assert_eq!(p.actions, [Action::Push { from: 1, entry: changed.clone(), other: a.clone() }]);

        let mine = Entry { revision: "2".into(), ..e("a", "v3", false) };
        let p = plan([std::slice::from_ref(&mine), std::slice::from_ref(&changed)], &links);
        assert_eq!(p.actions, [Action::Conflict { from: 0, entry: mine, other: changed }]);

        let p = plan([&[a], &[b]], &links);
        assert!(p.actions.is_empty() && p.links == links);
    }

    #[test]
    fn deletions() {
        let (a, b) = (e("a", "v1", false), e("b", "v1", false));
        let links = [l(&a, &b)];
        // Deleted for good on one side: the other goes to the trash
        let p = plan([std::slice::from_ref(&a), &[]], &links);
        assert_eq!(p.actions, [Action::Trash { side: 0, entry: a.clone() }]);
        // Unless it was edited meanwhile: the edit wins
        let edited = e("a", "v2", false);
        let p = plan([std::slice::from_ref(&edited), &[]], &links);
        assert_eq!(p.actions, [Action::Copy { from: 0, entry: edited }]);
        // Gone from both
        let p = plan([&[], &[]], &links);
        assert!(p.actions.is_empty() && p.links.is_empty());
    }

    #[test]
    fn a_server_that_lost_everything_deletes_nothing() {
        let a: Vec<Entry> = (0..20).map(|i| e(&format!("a{i}"), &format!("c{i}"), false)).collect();
        let links: Vec<Link> = a.iter().enumerate().map(|(i, a)| l(a, &e(&format!("b{i}"), &a.content, false))).collect();
        let p = plan([&a, &[]], &links);
        assert!(p.actions.is_empty() && p.warning.is_some());
        assert_eq!(p.links, links);
    }
}
