//! Unlocking a locked vault with Windows Hello or Touch ID.
//!
//! The vault key is handed to the operating system in a form it only gives back
//! after verifying the user. A "yes, that's them" dialog in front of a key that
//! is readable anyway would not protect anything, so neither platform does that.

use zeroize::Zeroizing;

use crate::error::Result;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use self::windows::SystemProtector;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use self::macos::SystemProtector;

#[cfg(not(any(windows, target_os = "macos")))]
mod unsupported;
#[cfg(not(any(windows, target_os = "macos")))]
pub use self::unsupported::SystemProtector;

/// Something that keeps a secret until the user proves who they are.
/// Every call blocks, possibly on a system dialog.
pub trait Protector {
    /// What to call it, or `None` if this computer cannot do it.
    fn name(&self) -> Option<&'static str>;

    /// Protect `secret` for the vault `id`. The returned text is stored with the
    /// vault, and is useless without the user's PIN, face or fingerprint.
    fn protect(&self, id: &str, secret: &[u8]) -> Result<String>;

    fn unprotect(&self, id: &str, stored: &str) -> Result<Zeroizing<Vec<u8>>>;

    /// Forget whatever `protect` created. Failures don't matter: without the
    /// stored text it opens nothing.
    fn remove(&self, id: &str);
}
