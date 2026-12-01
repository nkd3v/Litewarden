//! Tauri IPC commands. Thin wrappers around [`Vault`] plus clipboard handling.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tauri::ipc::Channel;
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_opener::OpenerExt;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::crypto::sha256_b64;
use crate::error::{Error, Result};
use crate::generator::{self, PasswordOptions};
use crate::mirror::{Accounts, AccountsStatus};
use crate::models::{EditItem, ItemDetail, VaultView};
use crate::passkey::hybrid::{self, Bluetooth, PhoneAuthenticator, Progress};
use crate::passkey::{self, PlatformAuthenticator};
use crate::quick_unlock::{Protector, SystemProtector};
use crate::totp::TotpCode;
use crate::util::now_secs;
use crate::vault::{LoginOutcome, LoginRequest, Settings, SyncProgress};

pub struct AppState {
    pub accounts: Accounts,
    pub clip: Arc<Clip>,
    pub last_activity: AtomicU64,
    /// Cancels the phone login in progress.
    phone_login: Mutex<Option<watch::Sender<bool>>>,
}

impl AppState {
    pub fn new(accounts: Accounts) -> Self {
        AppState {
            accounts,
            clip: Arc::new(Clip::default()),
            last_activity: AtomicU64::new(now_secs()),
            phone_login: Mutex::default(),
        }
    }

    fn touch(&self) {
        self.last_activity.store(now_secs(), Ordering::Relaxed);
    }

    fn phone_login(&self) -> MutexGuard<'_, Option<watch::Sender<bool>>> {
        self.phone_login.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Clipboard access. The instance is kept alive because on Linux (X11/Wayland)
/// the copied data is only served while it exists.
#[derive(Default)]
pub struct Clip {
    cb: Mutex<Option<arboard::Clipboard>>,
    generation: AtomicU64,
}

impl Clip {
    fn with<T>(&self, f: impl FnOnce(&mut arboard::Clipboard) -> std::result::Result<T, arboard::Error>) -> Result<T> {
        let mut guard = self.cb.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(arboard::Clipboard::new().map_err(|e| Error::msg(format!("Clipboard unavailable: {e}")))?);
        }
        f(guard.as_mut().expect("initialised")).map_err(|e| Error::msg(format!("Clipboard error: {e}")))
    }

    fn set_secret(&self, text: &str) -> Result<()> {
        self.with(|cb| {
            let set = cb.set();
            #[cfg(windows)]
            let set = {
                use arboard::SetExtWindows;
                set.exclude_from_history().exclude_from_cloud()
            };
            #[cfg(target_os = "macos")]
            let set = {
                use arboard::SetExtApple;
                set.exclude_from_history()
            };
            #[cfg(all(unix, not(target_os = "macos")))]
            let set = {
                use arboard::SetExtLinux;
                set.exclude_from_history()
            };
            set.text(text.to_string())
        })
    }

    /// Copy and schedule clearing, unless the user copied something else meanwhile.
    fn copy(self: &Arc<Self>, text: &str, clear_after: u32) -> Result<()> {
        self.set_secret(text)?;
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        if clear_after > 0 {
            let clip = Arc::clone(self);
            let expected = sha256_b64(text.as_bytes());
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(clear_after as u64)).await;
                if clip.generation.load(Ordering::SeqCst) == generation {
                    let _ = clip.with(|cb| match cb.get_text() {
                        Ok(cur) if sha256_b64(cur.as_bytes()) == expected => cb.clear(),
                        _ => Ok(()),
                    });
                }
            });
        }
        Ok(())
    }
}

type S<'a> = State<'a, AppState>;

async fn logged_in(st: &AppState, outcome: LoginOutcome) -> Result<LoginOutcome> {
    st.accounts.after_login(&outcome).await?;
    Ok(outcome)
}

/// The login screen signs in to a second account, kept as a backup of the first.
#[tauri::command]
pub async fn add_account(st: S<'_>) -> Result<()> {
    st.touch();
    st.accounts.begin_add().await
}

#[tauri::command]
pub async fn cancel_add_account(st: S<'_>) -> Result<()> {
    st.accounts.cancel_add().await
}

#[tauri::command]
pub async fn remove_second_account(st: S<'_>) -> Result<()> {
    st.touch();
    st.accounts.remove_second().await
}

#[tauri::command]
pub async fn status(st: S<'_>) -> Result<AccountsStatus> {
    // The UI asks this when it starts over, for example after a reload. A phone
    // login it no longer shows must not keep the vault busy, and a second
    // account it no longer asks about is not being added.
    st.phone_login().take();
    st.accounts.cancel_add().await?;
    Ok(st.accounts.status().await)
}

#[tauri::command]
pub async fn login(st: S<'_>, request: LoginRequest) -> Result<LoginOutcome> {
    st.touch();
    let outcome = st.accounts.login_target().lock().await.login(request).await?;
    logged_in(&st, outcome).await
}

#[tauri::command]
pub async fn login_two_factor(st: S<'_>, provider: u8, code: String, remember: bool) -> Result<LoginOutcome> {
    st.touch();
    let outcome = st.accounts.login_target().lock().await.login_two_factor(provider, &code, remember).await?;
    logged_in(&st, outcome).await
}

#[tauri::command]
pub async fn login_new_device(st: S<'_>, otp: String) -> Result<LoginOutcome> {
    st.touch();
    let outcome = st.accounts.login_target().lock().await.login_new_device(&otp).await?;
    logged_in(&st, outcome).await
}

#[tauri::command]
pub async fn send_two_factor_email(st: S<'_>) -> Result<()> {
    st.accounts.login_target().lock().await.send_two_factor_email().await
}

#[tauri::command]
pub fn passkey_available() -> bool {
    passkey::available()
}

#[tauri::command]
pub async fn login_passkey(window: WebviewWindow, st: S<'_>, server: String) -> Result<LoginOutcome> {
    st.touch();
    let authenticator = PlatformAuthenticator::new(&window)?;
    let outcome = st.accounts.login_target().lock().await.login_passkey(&server, authenticator).await?;
    logged_in(&st, outcome).await
}

#[tauri::command]
pub fn passkey_phone_available() -> bool {
    hybrid::available()
}

/// Log in with a passkey on a phone. `progress` receives the QR code to show,
/// then what the phone is doing.
#[tauri::command]
pub async fn login_passkey_phone(st: S<'_>, server: String, progress: Channel<Progress>) -> Result<LoginOutcome> {
    st.touch();
    let (cancel, cancelled) = watch::channel(false);
    // Dropping the sender of an earlier attempt cancels it
    *st.phone_login() = Some(cancel);
    let authenticator = PhoneAuthenticator::new(Bluetooth, cancelled, move |p| {
        let _ = progress.send(p);
    });
    let outcome = st.accounts.login_target().lock().await.login_passkey(&server, authenticator).await?;
    logged_in(&st, outcome).await
}

/// Does not wait for the vault, which a pending phone login holds.
#[tauri::command]
pub fn cancel_passkey_phone(st: S<'_>) {
    if let Some(cancel) = st.phone_login().take() {
        let _ = cancel.send(true);
    }
}

#[tauri::command]
pub async fn login_passkey_password(st: S<'_>, password: String) -> Result<()> {
    let password = Zeroizing::new(password);
    st.touch();
    st.accounts.login_target().lock().await.login_passkey_password(&password).await?;
    st.accounts.after_login(&LoginOutcome::Success).await
}

#[tauri::command]
pub async fn unlock(st: S<'_>, password: String) -> Result<()> {
    let password = Zeroizing::new(password);
    st.touch();
    st.accounts.first().lock().await.unlock(&password).await?;
    st.accounts.open_second().await;
    Ok(())
}

/// Runs a call that may wait on a system dialog away from the async threads.
async fn system<T: Send + 'static>(f: impl FnOnce(SystemProtector) -> T + Send + 'static) -> Result<T> {
    tauri::async_runtime::spawn_blocking(move || f(SystemProtector)).await.map_err(|e| Error::msg(e.to_string()))
}

/// "Windows Hello" or "Touch ID", if this computer can do it.
#[tauri::command]
pub async fn quick_unlock_name() -> Result<Option<&'static str>> {
    system(|p| p.name()).await
}

#[tauri::command]
pub async fn enable_quick_unlock(st: S<'_>) -> Result<()> {
    st.touch();
    let (id, key) = {
        let v = st.accounts.first().lock().await;
        (v.device_id().to_string(), v.user_key_bytes()?)
    };
    let (key, stored) = system(move |p| {
        let stored = p.protect(&id, &key);
        (key, stored)
    })
    .await?;
    st.touch();
    st.accounts.first().lock().await.enable_quick_unlock(&key, stored?)
}

#[tauri::command]
pub async fn disable_quick_unlock(st: S<'_>) -> Result<()> {
    st.touch();
    let id = {
        let mut v = st.accounts.first().lock().await;
        v.disable_quick_unlock()?;
        v.device_id().to_string()
    };
    system(move |p| p.remove(&id)).await
}

#[tauri::command]
pub async fn quick_unlock(st: S<'_>) -> Result<()> {
    st.touch();
    let (id, stored) = {
        let v = st.accounts.first().lock().await;
        (v.device_id().to_string(), v.quick_unlock_data()?)
    };
    let key = system(move |p| p.unprotect(&id, &stored)).await??;
    st.touch();
    st.accounts.first().lock().await.unlock_with_user_key(&key)?;
    st.accounts.open_second().await;
    Ok(())
}

#[tauri::command]
pub async fn lock(st: S<'_>) -> Result<()> {
    st.accounts.lock().await;
    Ok(())
}

#[tauri::command]
pub async fn logout(st: S<'_>) -> Result<()> {
    let (id, enabled) = {
        let v = st.accounts.first().lock().await;
        (v.device_id().to_string(), v.status().quick_unlock)
    };
    st.accounts.logout().await?;
    if enabled {
        system(move |p| p.remove(&id)).await?;
    }
    Ok(())
}

#[tauri::command]
pub async fn sync(st: S<'_>, progress: Channel<SyncProgress>) -> Result<VaultView> {
    st.touch();
    let mut report = move |p| {
        let _ = progress.send(p);
    };
    st.accounts.sync(&mut report).await
}

#[tauri::command]
pub async fn vault_view(st: S<'_>) -> Result<VaultView> {
    st.touch();
    st.accounts.report().await
}

#[tauri::command]
pub async fn item_detail(st: S<'_>, id: String) -> Result<ItemDetail> {
    st.touch();
    st.accounts.detail(&id).await
}

#[tauri::command]
pub async fn reveal_field(st: S<'_>, id: String, field: String) -> Result<String> {
    st.touch();
    Ok(st.accounts.field_value(&id, &field).await?.to_string())
}

#[tauri::command]
pub async fn copy_field(st: S<'_>, id: String, field: String) -> Result<()> {
    st.touch();
    let value = st.accounts.field_value(&id, &field).await?;
    let secs = st.accounts.first().lock().await.settings().clipboard_seconds;
    st.clip.copy(&value, secs)
}

#[tauri::command]
pub async fn copy_text(st: S<'_>, text: String) -> Result<()> {
    let text = Zeroizing::new(text);
    let secs = st.accounts.first().lock().await.settings().clipboard_seconds;
    st.clip.copy(&text, secs)
}

#[tauri::command]
pub async fn get_totp(st: S<'_>, id: String) -> Result<TotpCode> {
    st.accounts.totp(&id).await
}

#[tauri::command]
pub async fn unlock_reprompt(st: S<'_>, id: String, password: String) -> Result<()> {
    let password = Zeroizing::new(password);
    st.touch();
    st.accounts.unlock_reprompt(&id, &password).await
}

#[tauri::command]
pub async fn edit_item(st: S<'_>, id: String) -> Result<EditItem> {
    st.touch();
    st.accounts.edit_data(&id).await
}

#[tauri::command]
pub async fn save_item(st: S<'_>, item: EditItem) -> Result<String> {
    st.touch();
    st.accounts.save_item(item).await
}

#[tauri::command]
pub async fn delete_item(st: S<'_>, id: String, permanent: bool) -> Result<()> {
    st.touch();
    st.accounts.delete_item(&id, permanent).await
}

#[tauri::command]
pub async fn restore_item(st: S<'_>, id: String) -> Result<()> {
    st.touch();
    st.accounts.restore_item(&id).await
}

#[tauri::command]
pub async fn create_folder(st: S<'_>, name: String) -> Result<String> {
    st.touch();
    st.accounts.create_folder(&name).await
}

#[tauri::command]
pub fn generate_password(options: PasswordOptions) -> Result<String> {
    generator::generate_password(&options)
}

#[tauri::command]
pub async fn save_settings(st: S<'_>, settings: Settings) -> Result<()> {
    st.accounts.first().lock().await.set_settings(settings)
}

#[tauri::command]
pub fn touch(st: S<'_>) {
    st.touch();
}

#[tauri::command]
pub fn open_url(app: AppHandle, url: String) -> Result<()> {
    let url = url.trim();
    let url = if url.contains("://") { url.to_string() } else { format!("https://{url}") };
    let parsed = url::Url::parse(&url).map_err(|_| Error::msg("Invalid URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Error::msg("Only http(s) links can be opened"));
    }
    app.opener().open_url(parsed.as_str(), None::<&str>).map_err(|e| Error::msg(e.to_string()))
}
