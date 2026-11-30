//! Passkeys on a phone: the user scans a QR code, as in a web browser.
//!
//! Windows only offers this in its own passkey dialog from Windows 11 22H2, so
//! Litewarden implements the transport itself. Bluetooth proves that the phone
//! is nearby; the data goes through the relay server the phone picks, end to end
//! encrypted.

mod protocol;

#[cfg(windows)]
mod bluetooth;
#[cfg(windows)]
pub use self::bluetooth::Bluetooth;

#[cfg(not(windows))]
mod unsupported;
#[cfg(not(windows))]
pub use self::unsupported::Bluetooth;

use std::any::Any;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{header, HeaderValue};
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use zeroize::Zeroizing;

use self::protocol::{invalid, QrKeys, MESSAGE_CTAP, MESSAGE_SHUTDOWN};
use super::{Assertion, AssertionRequest, Authenticator};
use crate::error::{Error, Result};
use crate::util::now_secs;

/// Fetching a phone, scanning and unlocking it takes longer than touching a key.
const MIN_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_REDIRECTS: usize = 5;
/// The largest message Noise allows.
const MAX_MESSAGE: usize = 65535;

pub fn available() -> bool {
    cfg!(windows)
}

/// Hears the Bluetooth advertisements by which a phone shows that it is nearby.
pub trait Scanner: Send + 'static {
    /// Send the FIDO service data of every advertisement to `found`, until the
    /// returned value is dropped.
    fn scan(&self, found: mpsc::UnboundedSender<Result<Vec<u8>>>) -> Result<Box<dyn Any>>;
}

/// What the user interface should show.
#[derive(Serialize, Clone, Debug)]
#[serde(tag = "stage", rename_all = "camelCase")]
pub enum Progress {
    /// A QR code of `size` × `size` modules, row by row; `1` is dark.
    Scan { url: String, size: usize, modules: String },
    /// The phone was found.
    Connecting,
    /// The phone is asking its user to confirm.
    Confirm,
}

fn qr_code(url: String) -> Result<Progress> {
    let code = qrcode::QrCode::new(url.as_bytes()).map_err(|e| Error::msg(format!("Could not make the QR code: {e}")))?;
    let modules = code.to_colors().iter().map(|c| if *c == qrcode::Color::Dark { '1' } else { '0' }).collect();
    Ok(Progress::Scan { url, size: code.width(), modules })
}

pub struct PhoneAuthenticator<S> {
    scanner: S,
    progress: Box<dyn Fn(Progress) + Send>,
    cancel: watch::Receiver<bool>,
    relay: Option<String>,
}

impl<S: Scanner> PhoneAuthenticator<S> {
    /// `cancel` aborts the login when it becomes `true` or its sender is dropped.
    pub fn new(scanner: S, cancel: watch::Receiver<bool>, progress: impl Fn(Progress) + Send + 'static) -> Self {
        PhoneAuthenticator { scanner, progress: Box::new(progress), cancel, relay: None }
    }

    /// Use this server, such as `ws://127.0.0.1:1234`, whichever relay the
    /// phone names. For tests.
    pub fn with_relay(mut self, base_url: impl Into<String>) -> Self {
        self.relay = Some(base_url.into());
        self
    }

    async fn exchange(&self, request: &AssertionRequest) -> Result<Assertion> {
        let keys = QrKeys::generate();

        // Listen before showing the code, so a missing radio is reported at once
        let (found, mut adverts) = mpsc::unbounded_channel();
        let scan = self.scanner.scan(found)?;
        (self.progress)(qr_code(keys.url(now_secs())?)?);
        let advert = loop {
            let data = adverts.recv().await.ok_or_else(|| Error::msg("Bluetooth stopped listening"))??;
            if let Some(advert) = keys.read_advert(&data) {
                break advert;
            }
        };
        drop(scan);

        (self.progress)(Progress::Connecting);
        let base = self.relay.clone().unwrap_or_else(|| format!("wss://{}", advert.tunnel_domain));
        let socket = connect(format!("{base}{}", keys.tunnel_path(&advert))).await?;
        let mut channel = Channel::open(socket, &keys, &keys.psk(&advert)).await?;

        let with_prf = protocol::supports_prf(&channel.receive().await?)?;
        channel.send(protocol::get_assertion_message(request, with_prf)?).await?;
        (self.progress)(Progress::Confirm);

        let response = loop {
            match channel.receive().await?.split_first() {
                Some((&MESSAGE_CTAP, response)) => break Zeroizing::new(response.to_vec()),
                Some((&MESSAGE_SHUTDOWN, _)) | None => return Err(Error::msg("The phone ended the connection")),
                // Information for connecting again without a QR code, which we don't do
                Some(_) => {}
            }
        };
        // A courtesy that lets the phone report success; the login does not depend on it
        let _ = channel.send(vec![MESSAGE_SHUTDOWN]).await;
        protocol::parse_assertion(&response)
    }
}

impl<S: Scanner> Authenticator for PhoneAuthenticator<S> {
    /// Must be called on a blocking thread of a Tokio runtime.
    fn get_assertion(&self, request: &AssertionRequest) -> Result<Assertion> {
        let mut cancel = self.cancel.clone();
        let timeout = MIN_TIMEOUT.max(Duration::from_millis(request.timeout_ms.into()));
        tokio::runtime::Handle::current().block_on(async {
            tokio::select! {
                biased;
                _ = async { cancel.wait_for(|c| *c).await.is_ok() } => Err(Error::msg("Passkey login was cancelled")),
                result = tokio::time::timeout(timeout, self.exchange(request)) => {
                    result.map_err(|_| Error::msg("Timed out waiting for the phone"))?
                }
            }
        })
    }
}

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn relay_error(e: impl std::fmt::Display) -> Error {
    Error::msg(format!("Could not reach the phone through the relay server: {e}"))
}

async fn connect(mut url: String) -> Result<Socket> {
    for _ in 0..=MAX_REDIRECTS {
        let mut request = url.as_str().into_client_request().map_err(relay_error)?;
        request.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static("fido.cable"));
        match tokio_tungstenite::connect_async(request).await {
            Ok((socket, _)) => return Ok(socket),
            Err(tungstenite::Error::Http(response)) if response.status().is_redirection() => {
                let target = response.headers().get(header::LOCATION).and_then(|l| l.to_str().ok());
                let current = url::Url::parse(&url).map_err(relay_error)?;
                let next = target.and_then(|t| current.join(t).ok()).filter(|n| n.scheme() == current.scheme());
                url = next.ok_or_else(|| relay_error("invalid redirect"))?.into();
            }
            Err(e) => return Err(relay_error(e)),
        }
    }
    Err(relay_error("too many redirects"))
}

/// The encrypted channel to the phone, through the relay.
struct Channel {
    socket: Socket,
    noise: snow::TransportState,
}

impl Channel {
    async fn open(mut socket: Socket, keys: &QrKeys, psk: &[u8; 32]) -> Result<Self> {
        let failed = |_: snow::Error| Error::msg("Could not set up an encrypted connection to the phone");
        let private_key = keys.private_key();
        let mut handshake = snow::Builder::new(protocol::NOISE_PATTERN.parse().map_err(failed)?)
            .prologue(&protocol::NOISE_PROLOGUE)
            .and_then(|b| b.local_private_key(&private_key))
            .and_then(|b| b.psk(0, psk))
            .and_then(|b| b.build_initiator())
            .map_err(failed)?;

        let mut buffer = vec![0; MAX_MESSAGE];
        let length = handshake.write_message(&[], &mut buffer).map_err(failed)?;
        send_frame(&mut socket, buffer[..length].to_vec()).await?;
        let reply = receive_frame(&mut socket).await?;
        handshake.read_message(&reply, &mut buffer).map_err(failed)?;
        Ok(Channel { socket, noise: handshake.into_transport_mode().map_err(failed)? })
    }

    async fn send(&mut self, message: Vec<u8>) -> Result<()> {
        let message = protocol::pad(message);
        let mut buffer = vec![0; MAX_MESSAGE];
        let length = self.noise.write_message(&message, &mut buffer).map_err(|_| Error::Crypto)?;
        buffer.truncate(length);
        send_frame(&mut self.socket, buffer).await
    }

    async fn receive(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        let frame = receive_frame(&mut self.socket).await?;
        let mut buffer = vec![0; MAX_MESSAGE];
        let length = self.noise.read_message(&frame, &mut buffer).map_err(|_| invalid())?;
        buffer.truncate(length);
        // The message may hold the PRF result, which decrypts the vault
        Ok(Zeroizing::new(protocol::unpad(buffer)?))
    }
}

async fn send_frame(socket: &mut Socket, data: Vec<u8>) -> Result<()> {
    socket.send(Message::Binary(data.into())).await.map_err(relay_error)
}

async fn receive_frame(socket: &mut Socket) -> Result<Vec<u8>> {
    while let Some(message) = socket.next().await {
        match message.map_err(relay_error)? {
            Message::Binary(data) => return Ok(data.into()),
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => break,
            _ => return Err(invalid()),
        }
    }
    Err(Error::msg("The phone ended the connection"))
}
