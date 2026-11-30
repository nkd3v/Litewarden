use std::any::Any;

use tokio::sync::mpsc::UnboundedSender;

use super::Scanner;
use crate::error::{Error, Result};

/// The PC's Bluetooth radio, which is only used on Windows so far.
pub struct Bluetooth;

impl Scanner for Bluetooth {
    fn scan(&self, _: UnboundedSender<Result<Vec<u8>>>) -> Result<Box<dyn Any>> {
        Err(Error::msg("Logging in with a phone is not supported on this system yet"))
    }
}
