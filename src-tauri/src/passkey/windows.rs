//! Passkeys through the Windows WebAuthn API (Windows Hello and security keys).
//!
//! `webauthn.dll` is loaded at run time so that Litewarden still starts on
//! Windows editions that do not ship it.

use std::sync::OnceLock;

use windows_sys::core::{s, w, HRESULT, PCWSTR};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Networking::WindowsWebServices::*;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use zeroize::{Zeroize, Zeroizing};

use super::{Assertion, AssertionRequest, Authenticator};
use crate::error::{Error, Result};

/// The first API version that can evaluate the PRF extension during an assertion.
const API_VERSION_PRF: u32 = 4;

type GetVersion = unsafe extern "system" fn() -> u32;
type GetAssertion = unsafe extern "system" fn(
    HWND,
    PCWSTR,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    *mut *mut WEBAUTHN_ASSERTION,
) -> HRESULT;
type FreeAssertion = unsafe extern "system" fn(*const WEBAUTHN_ASSERTION);

struct WebAuthn {
    version: u32,
    get_assertion: GetAssertion,
    free_assertion: FreeAssertion,
}

fn webauthn() -> Option<&'static WebAuthn> {
    static API: OnceLock<Option<WebAuthn>> = OnceLock::new();
    API.get_or_init(|| {
        // SAFETY: the library is loaded from System32 only and never unloaded, and
        // each symbol is cast to its signature from `webauthn.h`.
        unsafe {
            let dll = LoadLibraryExW(w!("webauthn.dll"), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if dll.is_null() {
                return None;
            }
            type Symbol = unsafe extern "system" fn() -> isize;
            let version = std::mem::transmute::<Symbol, GetVersion>(GetProcAddress(dll, s!("WebAuthNGetApiVersionNumber"))?);
            Some(WebAuthn {
                version: version(),
                get_assertion: std::mem::transmute::<Symbol, GetAssertion>(GetProcAddress(dll, s!("WebAuthNAuthenticatorGetAssertion"))?),
                free_assertion: std::mem::transmute::<Symbol, FreeAssertion>(GetProcAddress(dll, s!("WebAuthNFreeAssertion"))?),
            })
        }
    })
    .as_ref()
}

pub fn available() -> bool {
    webauthn().is_some()
}

/// Shows the Windows passkey dialog on top of the given window.
pub struct PlatformAuthenticator {
    window: isize,
}

impl PlatformAuthenticator {
    pub fn new(window: &tauri::WebviewWindow) -> Result<Self> {
        Ok(PlatformAuthenticator { window: window.hwnd()?.0 as isize })
    }
}

/// Frees the assertion that Windows allocated.
struct Owned {
    api: &'static WebAuthn,
    ptr: *mut WEBAUTHN_ASSERTION,
}

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `ptr` came from `get_assertion` and is freed exactly once.
            unsafe { (self.api.free_assertion)(self.ptr) }
        }
    }
}

/// # Safety
/// `ptr` must be null or point to `len` readable bytes.
unsafe fn copy(ptr: *const u8, len: u32) -> Vec<u8> {
    if ptr.is_null() {
        Vec::new()
    } else {
        std::slice::from_raw_parts(ptr, len as usize).to_vec()
    }
}

fn describe(hr: HRESULT) -> String {
    match hr as u32 {
        // NTE_USER_CANCELLED, HRESULT_FROM_WIN32(ERROR_CANCELLED)
        0x8009_0036 | 0x8007_04C7 => "Passkey login was cancelled".into(),
        // NTE_NOT_FOUND
        0x8009_0011 => "No passkey for this server was found".into(),
        // HRESULT_FROM_WIN32(ERROR_TIMEOUT)
        0x8007_05B4 => "Timed out waiting for the passkey".into(),
        code => format!("Windows could not use the passkey (error 0x{code:08X})"),
    }
}

impl Authenticator for PlatformAuthenticator {
    fn get_assertion(&self, request: &AssertionRequest) -> Result<Assertion> {
        let api = webauthn().ok_or_else(|| Error::msg("This version of Windows does not support passkeys"))?;
        let rp_id: Vec<u16> = request.rp_id.encode_utf16().chain([0]).collect();
        let mut client_data_json = request.client_data_json.clone();
        let client_data = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: client_data_json.len() as u32,
            pbClientDataJSON: client_data_json.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };

        let mut prf_input = request.prf_input;
        let mut salt = WEBAUTHN_HMAC_SECRET_SALT { cbFirst: prf_input.len() as u32, pbFirst: prf_input.as_mut_ptr(), ..Default::default() };
        let mut salts = WEBAUTHN_HMAC_SECRET_SALT_VALUES { pGlobalHmacSalt: &mut salt, ..Default::default() };
        let mut options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
            dwTimeoutMilliseconds: request.timeout_ms,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            ..Default::default()
        };
        if api.version >= API_VERSION_PRF {
            options.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6;
            options.pHmacSecretSaltValues = &mut salts;
        }

        let mut result = Owned { api, ptr: std::ptr::null_mut() };
        // SAFETY: every pointer refers to a local that outlives this blocking call.
        let hr = unsafe { (api.get_assertion)(self.window as HWND, rp_id.as_ptr(), &client_data, &options, &mut result.ptr) };
        if hr < 0 {
            return Err(Error::Msg(describe(hr)));
        }
        // SAFETY: on success Windows returns a valid assertion that lives until freed.
        // Fields newer than `dwVersion` are not read.
        unsafe {
            let a = result.ptr.as_ref().ok_or_else(|| Error::msg("Windows returned no passkey response"))?;
            let mut prf = None;
            if a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 {
                if let Some(out) = a.pHmacSecret.as_ref() {
                    if out.cbFirst == 32 && !out.pbFirst.is_null() {
                        let bytes = std::slice::from_raw_parts_mut(out.pbFirst, 32);
                        let mut key = Zeroizing::new([0u8; 32]);
                        key.copy_from_slice(bytes);
                        bytes.zeroize();
                        prf = Some(key);
                    }
                }
            }
            Ok(Assertion {
                credential_id: copy(a.Credential.pbId, a.Credential.cbId),
                authenticator_data: copy(a.pbAuthenticatorData, a.cbAuthenticatorData),
                signature: copy(a.pbSignature, a.cbSignature),
                user_handle: copy(a.pbUserId, a.cbUserId),
                prf,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn loads_the_system_library() {
        assert!(super::webauthn().is_some_and(|api| api.version >= 1));
    }
}
