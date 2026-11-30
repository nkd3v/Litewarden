use zeroize::Zeroizing;

use super::Protector;
use crate::error::{Error, Result};

pub struct SystemProtector;

fn unsupported() -> Error {
    Error::msg("Quick unlock is not supported on this system")
}

impl Protector for SystemProtector {
    fn name(&self) -> Option<&'static str> {
        None
    }

    fn protect(&self, _id: &str, _secret: &[u8]) -> Result<String> {
        Err(unsupported())
    }

    fn unprotect(&self, _id: &str, _stored: &str) -> Result<Zeroizing<Vec<u8>>> {
        Err(unsupported())
    }

    fn remove(&self, _id: &str) {}
}
