//! Windows Hello. A Hello key (kept in the TPM where there is one) signs a stored
//! challenge once the user enters their PIN or uses face or fingerprint. The
//! signature is deterministic, and the key derived from it encrypts the vault key.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::RngCore;
use sha2::Sha256;
use windows::core::HSTRING;
use windows::Security::Credentials::{KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialRetrievalResult, KeyCredentialStatus};
use windows::Storage::Streams::{DataReader, DataWriter};
use windows_sys::core::w;
use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow};
use zeroize::{Zeroize, Zeroizing};

use super::Protector;
use crate::crypto::{self, SymKey};
use crate::error::{Error, Result};

const AGAIN: &str = "Unlock with your master password, then turn Windows Hello off and on again in Settings.";

pub struct SystemProtector;

fn failed(e: windows::core::Error) -> Error {
    Error::msg(format!("Windows Hello failed: {}", e.message()))
}

fn check(status: KeyCredentialStatus) -> Result<()> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => Err(Error::msg("Windows Hello was cancelled")),
        KeyCredentialStatus::NotFound => Err(Error::msg(format!("Windows Hello no longer has the key. {AGAIN}"))),
        KeyCredentialStatus::SecurityDeviceLocked => Err(Error::msg("Windows Hello is locked after too many attempts. Try again later.")),
        status => Err(Error::msg(format!("Windows Hello failed (status {})", status.0))),
    }
}

fn key_name(id: &str) -> HSTRING {
    // Windows refuses a slash here with "The parameter is incorrect"
    HSTRING::from(format!("Litewarden-{id}"))
}

/// The Hello dialog belongs to another process and often opens behind the app.
/// Brings it to the front while this value exists.
struct Foreground(Arc<AtomicBool>);

impl Foreground {
    fn new() -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        std::thread::spawn(move || {
            for _ in 0..50 {
                std::thread::sleep(Duration::from_millis(100));
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                // SAFETY: a lookup by class name; the handle is only passed back to Windows.
                unsafe {
                    let dialog = FindWindowW(w!("Credential Dialog Xaml Host"), std::ptr::null());
                    if !dialog.is_null() {
                        SetForegroundWindow(dialog);
                        break;
                    }
                }
            }
        });
        Foreground(done)
    }
}

impl Drop for Foreground {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn credential(result: KeyCredentialRetrievalResult) -> Result<KeyCredential> {
    check(result.Status().map_err(failed)?)?;
    result.Credential().map_err(failed)
}

/// Ask the user to verify, and derive the wrapping key from the signature.
fn wrapping_key(key: &KeyCredential, challenge: &[u8]) -> Result<SymKey> {
    let writer = DataWriter::new().map_err(failed)?;
    writer.WriteBytes(challenge).map_err(failed)?;
    let data = writer.DetachBuffer().map_err(failed)?;

    let _front = Foreground::new();
    let result = key.RequestSignAsync(&data).and_then(|op| op.join()).map_err(failed)?;
    check(result.Status().map_err(failed)?)?;
    let buffer = result.Result().map_err(failed)?;
    let mut signature = Zeroizing::new(vec![0; buffer.Length().map_err(failed)? as usize]);
    DataReader::FromBuffer(&buffer).and_then(|r| r.ReadBytes(&mut signature)).map_err(failed)?;

    let mut bytes = Zeroizing::new([0u8; 64]);
    hkdf::Hkdf::<Sha256>::new(Some(challenge), &signature)
        .expand(b"litewarden quick unlock", &mut *bytes)
        .expect("valid length");
    let key = SymKey::from_bytes(&*bytes);
    signature.zeroize();
    key
}

impl Protector for SystemProtector {
    fn name(&self) -> Option<&'static str> {
        // False until the user has set up a PIN
        let supported = KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join());
        supported.unwrap_or(false).then_some("Windows Hello")
    }

    fn protect(&self, id: &str, secret: &[u8]) -> Result<String> {
        let key = {
            let _front = Foreground::new();
            let created = KeyCredentialManager::RequestCreateAsync(&key_name(id), KeyCredentialCreationOption::ReplaceExisting)
                .and_then(|op| op.join())
                .map_err(failed)?;
            credential(created)?
        };
        let mut challenge = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge);
        let wrapped = crypto::encrypt(secret, &wrapping_key(&key, &challenge)?)?;
        Ok(format!("{}:{wrapped}", B64.encode(challenge)))
    }

    fn unprotect(&self, id: &str, stored: &str) -> Result<Zeroizing<Vec<u8>>> {
        let damaged = || Error::msg(format!("The Windows Hello data is damaged. {AGAIN}"));
        let (challenge, wrapped) = stored.split_once(':').ok_or_else(damaged)?;
        let challenge = B64.decode(challenge).map_err(|_| damaged())?;
        let opened = KeyCredentialManager::OpenAsync(&key_name(id)).and_then(|op| op.join()).map_err(failed)?;
        let key = wrapping_key(&credential(opened)?, &challenge)?;
        crypto::decrypt(wrapped, &key).map_err(|_| damaged())
    }

    fn remove(&self, id: &str) {
        let _ = KeyCredentialManager::DeleteAsync(&key_name(id)).and_then(|op| op.join());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shows the Windows Hello dialog, so it is not part of the normal test run:
    /// `cargo test hello -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn hello_round_trip() {
        let p = SystemProtector;
        assert_eq!(p.name(), Some("Windows Hello"));
        let stored = p.protect("test", &[7; 64]).unwrap();
        assert_eq!(*p.unprotect("test", &stored).unwrap(), [7; 64]);
        p.remove("test");
    }
}
