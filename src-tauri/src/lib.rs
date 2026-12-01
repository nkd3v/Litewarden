pub mod api;
mod commands;
pub mod crypto;
pub mod error;
pub mod generator;
pub mod mirror;
pub mod models;
pub mod passkey;
pub mod quick_unlock;
pub mod totp;
pub mod util;
pub mod vault;

use std::sync::atomic::Ordering;
use std::time::Duration;

use tauri::{Emitter, Manager};

use commands::AppState;

/// Background task that locks the vault after the configured idle time.
fn spawn_auto_lock(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let st = app.state::<AppState>();
            let idle = util::now_secs().saturating_sub(st.last_activity.load(Ordering::Relaxed));
            let (minutes, unlocked) = {
                let vault = st.accounts.first().lock().await;
                (vault.settings().lock_minutes as u64, vault.is_unlocked())
            };
            if unlocked && minutes > 0 && idle >= minutes * 60 {
                st.accounts.lock().await;
                let _ = app.emit("vault-locked", ());
            }
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            app.manage(AppState::new(mirror::Accounts::load(dir)?));
            spawn_auto_lock(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::status,
            commands::login,
            commands::login_two_factor,
            commands::login_new_device,
            commands::send_two_factor_email,
            commands::passkey_available,
            commands::login_passkey,
            commands::login_passkey_password,
            commands::passkey_phone_available,
            commands::login_passkey_phone,
            commands::cancel_passkey_phone,
            commands::unlock,
            commands::quick_unlock_name,
            commands::enable_quick_unlock,
            commands::disable_quick_unlock,
            commands::quick_unlock,
            commands::lock,
            commands::logout,
            commands::sync,
            commands::vault_view,
            commands::item_detail,
            commands::reveal_field,
            commands::copy_field,
            commands::copy_text,
            commands::get_totp,
            commands::unlock_reprompt,
            commands::edit_item,
            commands::save_item,
            commands::delete_item,
            commands::restore_item,
            commands::create_folder,
            commands::generate_password,
            commands::save_settings,
            commands::touch,
            commands::open_url,
            commands::add_account,
            commands::cancel_add_account,
            commands::remove_second_account,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Litewarden");
}
