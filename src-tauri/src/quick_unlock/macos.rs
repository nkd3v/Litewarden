//! Touch ID. The vault key is a data protection keychain item that macOS only
//! releases after a fingerprint check. Adding or removing a fingerprint
//! invalidates it.
//!
//! The data protection keychain is only open to signed apps with a keychain
//! access group entitlement, so unsigned builds cannot turn this on.

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{class, msg_send};
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::passwords::{
    delete_generic_password_options, generic_password, set_generic_password_options, AccessControlOptions, PasswordOptions,
};
use zeroize::Zeroizing;

use super::Protector;
use crate::error::{Error, Result};

#[link(name = "LocalAuthentication", kind = "framework")]
extern "C" {}

/// `LAPolicyDeviceOwnerAuthenticationWithBiometrics`
const BIOMETRICS: isize = 1;
const SERVICE: &str = "app.litewarden.desktop.unlock";
/// What the keychain item holds is the key itself; the vault only records that it exists.
const STORED: &str = "keychain";

const USER_CANCELED: i32 = -128;
const ITEM_NOT_FOUND: i32 = -25300;
const MISSING_ENTITLEMENT: i32 = -34018;

pub struct SystemProtector;

fn item(id: &str) -> PasswordOptions {
    let mut options = PasswordOptions::new_generic_password(SERVICE, id);
    options.use_protected_keychain();
    options
}

fn failed(e: security_framework::base::Error) -> Error {
    Error::msg(match e.code() {
        USER_CANCELED => "Touch ID was cancelled".into(),
        ITEM_NOT_FOUND => "The Touch ID key is gone, which happens when fingerprints change. Unlock with your master password, \
            then turn Touch ID off and on again in Settings."
            .into(),
        MISSING_ENTITLEMENT => "This build of Litewarden is not signed for Touch ID (keychain access group entitlement missing)".into(),
        code => format!("Touch ID failed (keychain error {code})"),
    })
}

impl Protector for SystemProtector {
    fn name(&self) -> Option<&'static str> {
        // SAFETY: `+[LAContext new]` returns an owned object, and
        // `canEvaluatePolicy:error:` accepts a null error pointer.
        let can: bool = unsafe {
            let context: Option<Retained<AnyObject>> = msg_send![class!(LAContext), new];
            let Some(context) = context else { return None };
            msg_send![&*context, canEvaluatePolicy: BIOMETRICS, error: std::ptr::null_mut::<*mut AnyObject>()]
        };
        can.then_some("Touch ID")
    }

    fn protect(&self, id: &str, secret: &[u8]) -> Result<String> {
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            AccessControlOptions::BIOMETRY_CURRENT_SET.bits(),
        )
        .map_err(failed)?;
        let mut options = item(id);
        options.set_access_control(access);
        self.remove(id);
        set_generic_password_options(secret, options).map_err(failed)?;
        Ok(STORED.into())
    }

    fn unprotect(&self, id: &str, _stored: &str) -> Result<Zeroizing<Vec<u8>>> {
        // macOS shows the Touch ID prompt itself
        generic_password(item(id)).map(Zeroizing::new).map_err(failed)
    }

    fn remove(&self, id: &str) {
        let _ = delete_generic_password_options(item(id));
    }
}
