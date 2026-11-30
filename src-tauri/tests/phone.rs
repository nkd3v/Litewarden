//! The phone passkey flow against a software phone: it reads the QR code,
//! "advertises" over a fake radio, and answers through a local relay, written
//! from the phone's side of the protocol.

use std::any::Any;
use std::sync::{Arc, Mutex};

use aes::cipher::{BlockEncrypt, KeyInit};
use ciborium::Value;
use futures_util::{SinkExt, StreamExt};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use litewarden_lib::error::{Error, Result};
use litewarden_lib::passkey::hybrid::{PhoneAuthenticator, Progress, Scanner};
use litewarden_lib::passkey::{Assertion, AssertionRequest, Authenticator};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;

const PRF_INPUT: [u8; 32] = [9; 32];
const PRF_RESULT: [u8; 32] = [42; 32];
/// Routing ID chosen by the phone.
const ROUTING_ID: [u8; 3] = [0xAB, 0x01, 0xEF];

#[derive(Clone, Copy, Default)]
struct Behaviour {
    prf: bool,
    /// CTAP status to answer with.
    status: u8,
    /// Never answer the request.
    silent: bool,
}

#[derive(Default)]
struct Radio {
    found: Option<mpsc::UnboundedSender<Result<Vec<u8>>>>,
    listening: bool,
}

#[derive(Clone, Default)]
struct FakeRadio(Arc<Mutex<Radio>>);

struct Listening(FakeRadio);

impl Drop for Listening {
    fn drop(&mut self) {
        self.0 .0.lock().unwrap().listening = false;
    }
}

impl Scanner for FakeRadio {
    fn scan(&self, found: mpsc::UnboundedSender<Result<Vec<u8>>>) -> Result<Box<dyn Any>> {
        let mut radio = self.0.lock().unwrap();
        radio.found = Some(found);
        radio.listening = true;
        Ok(Box::new(Listening(self.clone())))
    }
}

struct NoRadio;

impl Scanner for NoRadio {
    fn scan(&self, _: mpsc::UnboundedSender<Result<Vec<u8>>>) -> Result<Box<dyn Any>> {
        Err(Error::msg("Bluetooth is off"))
    }
}

fn digit_decode(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .chunks(17)
        .flat_map(|chunk| {
            let length = [0, 3, 5, 8, 10, 13, 15, 17].iter().position(|&d| d == chunk.len()).unwrap();
            let n: u64 = std::str::from_utf8(chunk).unwrap().parse().unwrap();
            n.to_le_bytes()[..length].to_vec()
        })
        .collect()
}

fn derive(secret: &[u8], salt: &[u8], purpose: u8, out: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(salt), secret).expand(&[purpose, 0, 0, 0], out).unwrap();
}

fn get(map: &Value, key: impl Into<Value>) -> &Value {
    let key = key.into();
    &map.as_map().unwrap().iter().find(|(k, _)| *k == key).unwrap_or_else(|| panic!("no {key:?}")).1
}

fn map(entries: Vec<(Value, Value)>) -> Value {
    Value::Map(entries)
}

fn cbor(value: &Value) -> Vec<u8> {
    let mut out = vec![];
    ciborium::into_writer(value, &mut out).unwrap();
    out
}

fn pad(mut message: Vec<u8>) -> Vec<u8> {
    let zeros = 31 - message.len() % 32;
    message.extend(std::iter::repeat_n(0, zeros));
    message.push(zeros as u8);
    message
}

/// Scan the QR code, advertise, and serve one connection on the relay.
async fn phone(url: String, radio: FakeRadio, relay: TcpListener, behaviour: Behaviour) {
    let qr: Value = ciborium::from_reader(&digit_decode(url.strip_prefix("FIDO:/").unwrap())[..]).unwrap();
    let public_key = get(&qr, 0).as_bytes().unwrap().clone();
    let secret = get(&qr, 1).as_bytes().unwrap().clone();
    assert_eq!((public_key.len(), secret.len()), (33, 16));
    assert_eq!(get(&qr, 5).as_text(), Some("ga"));
    // The phone expects the uncompressed form in the handshake
    let public_key = p256::PublicKey::from_sec1_bytes(&public_key).unwrap();
    let public_key = p256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(&public_key, false);

    // Advertisement: zero, nonce, routing ID, relay domain 0
    let mut plaintext = [0u8; 16];
    plaintext[1..11].fill(5);
    plaintext[11..14].copy_from_slice(&ROUTING_ID);
    let mut key = [0u8; 64];
    derive(&secret, &[], 1, &mut key);
    let mut block = aes::Block::clone_from_slice(&plaintext);
    aes::Aes256::new_from_slice(&key[..32]).unwrap().encrypt_block(&mut block);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key[32..]).unwrap();
    mac.update(&block);
    let advert = [&block[..], &mac.finalize().into_bytes()[..4]].concat();
    {
        let radio = radio.0.lock().unwrap();
        assert!(radio.listening, "the QR code was shown before listening");
        let found = radio.found.as_ref().unwrap();
        found.send(Ok(vec![1; 20])).unwrap(); // somebody else's phone
        found.send(Ok(advert)).unwrap();
    }

    let mut tunnel_id = [0u8; 16];
    derive(&secret, &[], 2, &mut tunnel_id);
    let tunnel_id: String = tunnel_id.iter().map(|b| format!("{b:02X}")).collect();
    let (stream, _) = relay.accept().await.unwrap();
    #[allow(clippy::result_large_err)]
    let check = |request: &Request, mut response: Response| {
        assert_eq!(request.uri().path(), format!("/cable/connect/AB01EF/{tunnel_id}"));
        let protocol = request.headers()["Sec-WebSocket-Protocol"].clone();
        assert_eq!(protocol, "fido.cable");
        response.headers_mut().insert("Sec-WebSocket-Protocol", protocol);
        Ok(response)
    };
    let mut socket = tokio_tungstenite::accept_hdr_async(stream, check).await.unwrap();

    let mut psk = [0u8; 32];
    derive(&secret, &plaintext, 3, &mut psk);
    let builder = snow::Builder::new("Noise_KNpsk0_P256_AESGCM_SHA256".parse().unwrap());
    let own = builder.generate_keypair().unwrap();
    let mut noise = builder
        .prologue(&[1])
        .unwrap()
        .local_private_key(&own.private)
        .unwrap()
        .remote_public_key(public_key.as_bytes())
        .unwrap()
        .psk(0, &psk)
        .unwrap()
        .build_responder()
        .unwrap();
    let mut buffer = vec![0; 65535];
    let first = socket.next().await.unwrap().unwrap().into_data();
    noise.read_message(&first, &mut buffer).unwrap();
    let n = noise.write_message(&[], &mut buffer).unwrap();
    socket.send(Message::binary(buffer[..n].to_vec())).await.unwrap();
    let mut noise = noise.into_transport_mode().unwrap();
    let mut seal = |message: Vec<u8>, noise: &mut snow::TransportState| {
        let n = noise.write_message(&pad(message), &mut buffer).unwrap();
        Message::binary(buffer[..n].to_vec())
    };

    let extensions = if behaviour.prf { vec!["prf".into()] } else { vec![] };
    let get_info = map(vec![(1.into(), Value::Array(vec!["FIDO_2_1".into()])), (2.into(), Value::Array(extensions))]);
    let hello = cbor(&map(vec![(1.into(), Value::Bytes(cbor(&get_info)))]));
    socket.send(seal(hello, &mut noise)).await.unwrap();

    let frame = socket.next().await.unwrap().unwrap().into_data();
    let mut buffer = vec![0; 65535];
    let n = noise.read_message(&frame, &mut buffer).unwrap();
    let message = &buffer[..n - usize::from(buffer[n - 1]) - 1];
    assert_eq!(&message[..2], &[1, 0x02], "expected getAssertion");
    let request: Value = ciborium::from_reader(&message[2..]).unwrap();
    assert_eq!(get(&request, 1).as_text(), Some("vault.example.com"));
    assert_eq!(get(&request, 2).as_bytes().unwrap()[..], Sha256::digest(b"client data")[..]);
    assert_eq!(get(get(&request, 5), "uv"), &Value::Bool(true));
    let keys: Vec<_> = request.as_map().unwrap().iter().map(|(k, _)| k.clone()).collect();
    if behaviour.prf {
        let salt = Sha256::new().chain_update(b"WebAuthn PRF\0").chain_update(PRF_INPUT).finalize();
        assert_eq!(get(get(get(&request, 4), "prf"), "eval"), &map(vec![("first".into(), Value::Bytes(salt.to_vec()))]));
        assert_eq!(keys, [1.into(), 2.into(), 4.into(), 5.into()]);
    } else {
        assert_eq!(keys, [1.into(), 2.into(), 5.into()]);
    }

    if behaviour.silent {
        // Wait for the PC to give up
        while let Some(Ok(_)) = socket.next().await {}
        return;
    }
    // An update message, which the PC ignores
    socket.send(seal(vec![2, 0xA0], &mut noise)).await.unwrap();
    let mut response = vec![1, behaviour.status];
    if behaviour.status == 0 {
        let bytes = |s: &str| Value::Bytes(s.into());
        let mut body = vec![
            (1.into(), map(vec![("id".into(), bytes("credential-1")), ("type".into(), "public-key".into())])),
            (2.into(), bytes("authenticator-data")),
            (3.into(), bytes("signature")),
            (4.into(), map(vec![("id".into(), bytes("user-1"))])),
        ];
        if behaviour.prf {
            let results = map(vec![("first".into(), Value::Bytes(PRF_RESULT.to_vec()))]);
            body.push((8.into(), map(vec![("prf".into(), map(vec![("results".into(), results)]))])));
        }
        response.extend(cbor(&map(body)));
    }
    socket.send(seal(response, &mut noise)).await.unwrap();
    // The PC says goodbye
    if let Some(Ok(Message::Binary(frame))) = socket.next().await {
        let mut buffer = vec![0; 65535];
        let n = noise.read_message(&frame, &mut buffer).unwrap();
        assert_eq!(buffer[..n - usize::from(buffer[n - 1]) - 1], [0]);
    }
}

fn request() -> AssertionRequest {
    AssertionRequest {
        rp_id: "vault.example.com".into(),
        client_data_json: b"client data".to_vec(),
        prf_input: PRF_INPUT,
        timeout_ms: 60_000,
    }
}

/// Run a login in which a phone scans the code as soon as it is shown.
async fn login(behaviour: Behaviour, cancel_on_confirm: bool) -> (Result<Assertion>, Vec<&'static str>) {
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("ws://{}", relay.local_addr().unwrap());
    let radio = FakeRadio::default();
    let (cancel, cancelled) = watch::channel(false);
    let stages = Arc::new(Mutex::new(vec![]));
    let phone_task = Arc::new(Mutex::new(None));

    let authenticator = {
        let (radio, stages, phone_task) = (radio.clone(), stages.clone(), phone_task.clone());
        let relay = Mutex::new(Some(relay));
        let runtime = tokio::runtime::Handle::current();
        PhoneAuthenticator::new(radio.clone(), cancelled, move |progress| {
            stages.lock().unwrap().push(match progress {
                Progress::Scan { url, size, modules } => {
                    assert_eq!(modules.len(), size * size);
                    let relay = relay.lock().unwrap().take().unwrap();
                    *phone_task.lock().unwrap() = Some(runtime.spawn(phone(url, radio.clone(), relay, behaviour)));
                    "scan"
                }
                Progress::Connecting => "connecting",
                Progress::Confirm => {
                    // The closure owns the sender: dropping it would cancel too
                    cancel.send(cancel_on_confirm).unwrap();
                    "confirm"
                }
            });
        })
        .with_relay(base)
    };

    let result = tokio::task::spawn_blocking(move || {
        let result = authenticator.get_assertion(&request());
        // Dropped only now, together with the cancel sender
        drop(authenticator);
        result
    })
    .await
    .unwrap();
    let task = phone_task.lock().unwrap().take().unwrap();
    task.await.expect("the phone found a protocol error");
    assert!(!radio.0.lock().unwrap().listening, "still listening");
    let stages = stages.lock().unwrap().clone();
    (result, stages)
}

#[tokio::test(flavor = "multi_thread")]
async fn signs_in_and_returns_the_prf_result() {
    let (result, stages) = login(Behaviour { prf: true, ..Default::default() }, false).await;
    let a = result.unwrap();
    assert_eq!(a.credential_id, b"credential-1");
    assert_eq!(a.authenticator_data, b"authenticator-data");
    assert_eq!(a.signature, b"signature");
    assert_eq!(a.user_handle, b"user-1");
    assert_eq!(a.prf.as_deref(), Some(&PRF_RESULT));
    assert_eq!(stages, ["scan", "connecting", "confirm"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn phone_without_prf() {
    let (result, _) = login(Behaviour::default(), false).await;
    assert!(result.unwrap().prf.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn phone_without_a_passkey() {
    let (result, _) = login(Behaviour { status: 0x2E, ..Default::default() }, false).await;
    assert_eq!(result.err().unwrap().to_string(), "The phone has no passkey for this server");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_while_the_phone_waits() {
    let (result, _) = login(Behaviour { silent: true, ..Default::default() }, true).await;
    assert_eq!(result.err().unwrap().to_string(), "Passkey login was cancelled");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_before_a_phone_is_found() {
    for drop_sender in [false, true] {
        let (cancel, cancelled) = watch::channel(false);
        let cancel = Mutex::new(Some(cancel));
        let authenticator = PhoneAuthenticator::new(FakeRadio::default(), cancelled, move |_| {
            let sender = cancel.lock().unwrap().take().unwrap();
            if !drop_sender {
                sender.send(true).unwrap();
            }
        });
        let result = tokio::task::spawn_blocking(move || authenticator.get_assertion(&request())).await.unwrap();
        assert_eq!(result.err().unwrap().to_string(), "Passkey login was cancelled");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_bluetooth_is_reported_without_showing_a_code() {
    let (_cancel, cancelled) = watch::channel(false);
    let authenticator = PhoneAuthenticator::new(NoRadio, cancelled, |p| panic!("unexpected {p:?}"));
    let result = tokio::task::spawn_blocking(move || authenticator.get_assertion(&request())).await.unwrap();
    assert_eq!(result.err().unwrap().to_string(), "Bluetooth is off");
}
