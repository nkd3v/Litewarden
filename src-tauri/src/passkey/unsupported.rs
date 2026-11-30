//! Platforms without a passkey implementation yet.

use super::{Assertion, AssertionRequest, Authenticator};
use crate::error::{Error, Result};

const MESSAGE: &str = "Passkey login is only available on Windows for now";

pub fn available() -> bool {
    false
}

pub struct PlatformAuthenticator;

impl PlatformAuthenticator {
    pub fn new(_window: &tauri::WebviewWindow) -> Result<Self> {
        Err(Error::msg(MESSAGE))
    }
}

impl Authenticator for PlatformAuthenticator {
    fn get_assertion(&self, _request: &AssertionRequest) -> Result<Assertion> {
        Err(Error::msg(MESSAGE))
    }
}
