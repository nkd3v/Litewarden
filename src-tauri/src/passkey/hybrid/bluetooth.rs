//! Listening for Bluetooth Low Energy advertisements with the Windows Runtime.

use std::any::Any;

use tokio::sync::mpsc::UnboundedSender;
use windows::Devices::Bluetooth::Advertisement::{
    BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher, BluetoothLEAdvertisementWatcherStoppedEventArgs,
    BluetoothLEScanningMode,
};
use windows::Devices::Bluetooth::BluetoothError;
use windows::Foundation::TypedEventHandler;
use windows::Storage::Streams::DataReader;

use super::Scanner;
use crate::error::{Error, Result};

/// "Service data, 16-bit UUID" advertisement section.
const SERVICE_DATA: u8 = 0x16;
/// The FIDO Alliance's UUID, and the one Google used before it was assigned.
const FIDO_UUIDS: [u16; 2] = [0xFFF9, 0xFDE2];

/// The PC's Bluetooth radio.
pub struct Bluetooth;

struct Watcher(BluetoothLEAdvertisementWatcher);

impl Drop for Watcher {
    fn drop(&mut self) {
        let _ = self.0.Stop();
    }
}

fn unavailable(e: impl std::fmt::Display) -> Error {
    Error::msg(format!("Bluetooth is not available. Turn it on and try again. ({e})"))
}

impl Scanner for Bluetooth {
    fn scan(&self, found: UnboundedSender<Result<Vec<u8>>>) -> Result<Box<dyn Any>> {
        start(found).map(|w| Box::new(w) as Box<dyn Any>)
    }
}

fn start(found: UnboundedSender<Result<Vec<u8>>>) -> Result<Watcher> {
    let watcher = Watcher(BluetoothLEAdvertisementWatcher::new().map_err(unavailable)?);
    watcher.0.SetScanningMode(BluetoothLEScanningMode::Active).map_err(unavailable)?;

    let adverts = found.clone();
    watcher
        .0
        .Received(&TypedEventHandler::<_, BluetoothLEAdvertisementReceivedEventArgs>::new(move |_, args| {
            if let Some(args) = args.as_ref() {
                for section in args.Advertisement()?.DataSections()? {
                    if section.DataType()? != SERVICE_DATA {
                        continue;
                    }
                    let buffer = section.Data()?;
                    let mut data = vec![0; buffer.Length()? as usize];
                    DataReader::FromBuffer(&buffer)?.ReadBytes(&mut data)?;
                    if data.len() > 2 && FIDO_UUIDS.contains(&u16::from_le_bytes([data[0], data[1]])) {
                        let _ = adverts.send(Ok(data.split_off(2)));
                    }
                }
            }
            Ok(())
        }))
        .map_err(unavailable)?;

    // Windows stops the watcher when the radio is off or missing
    watcher
        .0
        .Stopped(&TypedEventHandler::<_, BluetoothLEAdvertisementWatcherStoppedEventArgs>::new(move |_, args| {
            if let Some(args) = args.as_ref() {
                let error = args.Error()?;
                if error != BluetoothError::Success {
                    let _ = found.send(Err(unavailable(format!("Windows Bluetooth error {}", error.0))));
                }
            }
            Ok(())
        }))
        .map_err(unavailable)?;

    watcher.0.Start().map_err(unavailable)?;
    Ok(watcher)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs a radio, so it is not part of the normal test run:
    /// `cargo test radio -- --ignored`
    #[test]
    #[ignore]
    fn radio_starts_listening() {
        let (found, mut adverts) = tokio::sync::mpsc::unbounded_channel();
        let watcher = start(found).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(2));
        assert_eq!(watcher.0.Status().unwrap().0, 1, "the watcher is not running");
        while let Ok(advert) = adverts.try_recv() {
            advert.unwrap();
        }
    }
}
