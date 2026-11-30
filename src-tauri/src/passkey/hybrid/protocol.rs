//! The messages of the FIDO hybrid transport (CTAP 2.2 §11.5, "caBLE"), without
//! any input or output.
//!
//! 1. The QR code gives the phone an ephemeral public key and a secret.
//! 2. The phone advertises over Bluetooth, encrypted with a key derived from the
//!    secret. This proves it is nearby and says which relay server it chose.
//! 3. Both sides connect to the relay and run a Noise handshake, so the relay
//!    only ever sees ciphertext.
//! 4. Ordinary CTAP2 commands travel inside that channel.

use ciborium::Value;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::passkey::{Assertion, AssertionRequest};

/// Relay servers with a short identifier, run by Google (0) and Apple (1).
const KNOWN_TUNNEL_DOMAINS: [&str; 2] = ["cable.ua5v.com", "cable.auth.com"];

pub const NOISE_PATTERN: &str = "Noise_KNpsk0_P256_AESGCM_SHA256";
/// Noise prologue of a connection that started with a QR code.
pub const NOISE_PROLOGUE: [u8; 1] = [1];

// Types of the messages inside the encrypted channel
pub const MESSAGE_SHUTDOWN: u8 = 0;
pub const MESSAGE_CTAP: u8 = 1;

const CTAP_GET_ASSERTION: u8 = 0x02;
const PADDING: usize = 32;

#[derive(Clone, Copy)]
enum Purpose {
    AdvertKey = 1,
    TunnelId = 2,
    Psk = 3,
}

fn derive<const N: usize>(secret: &[u8], salt: &[u8], purpose: Purpose) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    Hkdf::<Sha256>::new(Some(salt), secret).expand(&[purpose as u8, 0, 0, 0], out.as_mut_slice()).expect("output length is valid");
    out
}

/// The single-use keys behind one QR code.
pub struct QrKeys {
    private_key: p256::SecretKey,
    secret: Zeroizing<[u8; 16]>,
}

impl QrKeys {
    pub fn generate() -> Self {
        let mut secret = Zeroizing::new([0u8; 16]);
        OsRng.fill_bytes(secret.as_mut_slice());
        QrKeys { private_key: p256::SecretKey::random(&mut OsRng), secret }
    }

    pub fn private_key(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.private_key.to_bytes().to_vec())
    }

    /// The `FIDO:/` URL that the QR code holds.
    pub fn url(&self, unix_time: u64) -> Result<String> {
        let public_key = self.private_key.public_key().to_encoded_point(true);
        let contents = map([
            (0.into(), Value::Bytes(public_key.as_bytes().to_vec())),
            (1.into(), Value::Bytes(self.secret.to_vec())),
            (2.into(), (KNOWN_TUNNEL_DOMAINS.len() as u64).into()),
            (3.into(), unix_time.into()),
            // A passkey is going to be used, not created
            (5.into(), "ga".into()),
        ]);
        Ok(format!("FIDO:/{}", digit_encode(&to_cbor(&contents)?)))
    }

    /// Decrypt a Bluetooth advertisement. `None` if it is not for this QR code.
    pub fn read_advert(&self, service_data: &[u8]) -> Option<Advert> {
        use aes::cipher::{BlockDecrypt, KeyInit};

        // Anything after the first 20 bytes concerns transports we don't use
        let (ciphertext, tag) = service_data.get(..20)?.split_at(16);
        let key = derive::<64>(self.secret.as_slice(), &[], Purpose::AdvertKey);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key[32..]).ok()?;
        mac.update(ciphertext);
        mac.verify_truncated_left(tag).ok()?;

        let mut block = aes::Block::clone_from_slice(ciphertext);
        aes::Aes256::new_from_slice(&key[..32]).ok()?.decrypt_block(&mut block);
        // Layout: a zero byte, a 10 byte nonce, a 3 byte routing ID, the relay server
        let plaintext: [u8; 16] = block.into();
        if plaintext[0] != 0 {
            return None;
        }
        Some(Advert {
            plaintext,
            routing_id: [plaintext[11], plaintext[12], plaintext[13]],
            tunnel_domain: tunnel_domain(u16::from_le_bytes([plaintext[14], plaintext[15]]))?,
        })
    }

    /// Path on the relay server where the phone is waiting.
    pub fn tunnel_path(&self, advert: &Advert) -> String {
        let tunnel_id = derive::<16>(self.secret.as_slice(), &[], Purpose::TunnelId);
        format!("/cable/connect/{}/{}", hex(&advert.routing_id), hex(tunnel_id.as_slice()))
    }

    /// Noise pre-shared key. Only someone who saw both the QR code and the
    /// advertisement can compute it.
    pub fn psk(&self, advert: &Advert) -> Zeroizing<[u8; 32]> {
        derive::<32>(self.secret.as_slice(), &advert.plaintext, Purpose::Psk)
    }
}

pub struct Advert {
    plaintext: [u8; 16],
    routing_id: [u8; 3],
    pub tunnel_domain: String,
}

/// Relay servers without a short identifier get a domain derived from a number.
fn tunnel_domain(encoded: u16) -> Option<String> {
    if encoded < 256 {
        return KNOWN_TUNNEL_DOMAINS.get(usize::from(encoded)).map(|d| d.to_string());
    }
    let mut input = b"caBLEv2 tunnel server domain".to_vec();
    input.extend_from_slice(&encoded.to_le_bytes());
    input.push(0);
    let digest = Sha256::digest(&input);
    let mut n = u64::from_le_bytes(digest[..8].try_into().ok()?);
    let tld = [".com", ".org", ".net", ".info"][(n & 3) as usize];
    n >>= 2;
    let mut domain = String::from("cable.");
    while n != 0 {
        domain.push(char::from(b"abcdefghijklmnopqrstuvwxyz234567"[(n & 31) as usize]));
        n >>= 5;
    }
    domain.push_str(tld);
    Some(domain)
}

/// QR codes store digits compactly, so bytes travel as decimal numbers: 17
/// digits for each 7 bytes, and fewer for a shorter last group.
fn digit_encode(data: &[u8]) -> String {
    const DIGITS: [usize; 8] = [0, 3, 5, 8, 10, 13, 15, 17];
    data.chunks(7)
        .map(|chunk| {
            let mut n = [0u8; 8];
            n[..chunk.len()].copy_from_slice(chunk);
            format!("{:0width$}", u64::from_le_bytes(n), width = DIGITS[chunk.len()])
        })
        .collect()
}

/// Pad a message before encryption to hide its length. The last byte counts the
/// zero bytes before it.
pub fn pad(mut message: Vec<u8>) -> Vec<u8> {
    let length = message.len();
    let padded = (length / PADDING + 1) * PADDING;
    message.resize(padded, 0);
    message[padded - 1] = (padded - length - 1) as u8;
    message
}

pub fn unpad(mut message: Vec<u8>) -> Result<Vec<u8>> {
    let zeros = usize::from(*message.last().ok_or_else(invalid)?);
    let length = message.len().checked_sub(zeros + 1).ok_or_else(invalid)?;
    message.truncate(length);
    Ok(message)
}

/// Whether the phone offers the `prf` extension, according to the message it
/// sends right after the handshake.
pub fn supports_prf(hello: &[u8]) -> Result<bool> {
    let hello = from_cbor(hello)?;
    let get_info = get(&hello, 1).and_then(Value::as_bytes).ok_or_else(invalid)?;
    let get_info = from_cbor(get_info)?;
    let extensions = get(&get_info, 2).and_then(Value::as_array);
    Ok(extensions.is_some_and(|e| e.iter().any(|name| name.as_text() == Some("prf"))))
}

/// The salt a WebAuthn client derives from a PRF input.
fn prf_salt(input: &[u8]) -> [u8; 32] {
    Sha256::new().chain_update(b"WebAuthn PRF\0").chain_update(input).finalize().into()
}

/// The CTAP message asking the phone to sign with a passkey of its choosing.
pub fn get_assertion_message(request: &AssertionRequest, with_prf: bool) -> Result<Vec<u8>> {
    let mut parameters =
        vec![(1.into(), request.rp_id.as_str().into()), (2.into(), Value::Bytes(Sha256::digest(&request.client_data_json).to_vec()))];
    if with_prf {
        let eval = map([("first".into(), Value::Bytes(prf_salt(&request.prf_input).to_vec()))]);
        parameters.push((4.into(), map([("prf".into(), map([("eval".into(), eval)]))])));
    }
    // Require user verification
    parameters.push((5.into(), map([("uv".into(), true.into())])));

    let mut message = vec![MESSAGE_CTAP, CTAP_GET_ASSERTION];
    message.extend(to_cbor(&Value::Map(parameters))?);
    Ok(message)
}

/// Parse the phone's answer: a CTAP status byte followed by CBOR.
pub fn parse_assertion(response: &[u8]) -> Result<Assertion> {
    let (&status, body) = response.split_first().ok_or_else(invalid)?;
    match status {
        0 => {}
        // CTAP2_ERR_OPERATION_DENIED, CTAP2_ERR_KEEPALIVE_CANCEL
        0x27 | 0x2D => return Err(Error::msg("Passkey login was cancelled on the phone")),
        // CTAP2_ERR_NO_CREDENTIALS
        0x2E => return Err(Error::msg("The phone has no passkey for this server")),
        // CTAP2_ERR_USER_ACTION_TIMEOUT, CTAP2_ERR_ACTION_TIMEOUT
        0x2F | 0x3A => return Err(Error::msg("Timed out waiting for the phone")),
        code => return Err(Error::msg(format!("The phone could not use the passkey (error 0x{code:02X})"))),
    }
    let body = from_cbor(body)?;
    let bytes = |v: Option<&Value>| v.and_then(Value::as_bytes).filter(|b| !b.is_empty()).cloned().ok_or_else(invalid);
    let prf = get(&body, 8)
        .and_then(|outputs| get(outputs, "prf"))
        .and_then(|prf| get(prf, "results"))
        .and_then(|results| get(results, "first"))
        .and_then(Value::as_bytes)
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .map(Zeroizing::new);
    Ok(Assertion {
        credential_id: bytes(get(&body, 1).and_then(|c| get(c, "id")))?,
        authenticator_data: bytes(get(&body, 2))?,
        signature: bytes(get(&body, 3))?,
        user_handle: bytes(get(&body, 4).and_then(|u| get(u, "id")))?,
        prf,
    })
}

pub fn invalid() -> Error {
    Error::msg("The phone sent an invalid response")
}

fn map<const N: usize>(entries: [(Value, Value); N]) -> Value {
    Value::Map(entries.into())
}

fn get(map: &Value, key: impl Into<Value>) -> Option<&Value> {
    let key = key.into();
    map.as_map()?.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn to_cbor(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|e| Error::msg(e.to_string()))?;
    Ok(out)
}

fn from_cbor(data: &[u8]) -> Result<Value> {
    ciborium::from_reader(data).map_err(|_| invalid())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn digits() {
        assert_eq!(digit_encode(b"hello world"), "335311851610699281684828783");
        assert_eq!(digit_encode(&[]), "");
        assert_eq!(digit_encode(&[255]), "255");
        assert_eq!(digit_encode(&[0; 7]), "0".repeat(17));
    }

    #[test]
    fn key_derivation_matches_a_published_vector() {
        let secret = from_hex("00112233445566778899aabbccddeeff");
        let expected = from_hex(
            "efafab5b2c84a11c80e3ad0770353138b414a859ccd3afcc99e3d3250dba6508\
             4ede8e38e75432617c0ccae1ffe5d8143df0db0cd6d296f489419cd6411ee505",
        );
        assert_eq!(derive::<64>(&secret, &[], Purpose::AdvertKey).as_slice(), expected);
    }

    #[test]
    fn tunnel_domains() {
        assert_eq!(tunnel_domain(0).as_deref(), Some("cable.ua5v.com"));
        assert_eq!(tunnel_domain(1).as_deref(), Some("cable.auth.com"));
        assert_eq!(tunnel_domain(2), None);
        let derived = tunnel_domain(266).unwrap();
        assert!(derived.starts_with("cable.") && derived.len() > "cable..com".len(), "{derived}");
    }

    #[test]
    fn padding() {
        for length in [0, 1, 31, 32, 33, 500] {
            let padded = pad(vec![7; length]);
            assert!(padded.len() > length && padded.len() % PADDING == 0);
            assert_eq!(unpad(padded).unwrap(), vec![7; length]);
        }
        assert!(unpad(vec![]).is_err());
        assert!(unpad(vec![0, 2]).is_err());
    }

    #[test]
    fn unrelated_advertisements_are_ignored() {
        let keys = QrKeys::generate();
        for data in [&[][..], &[0; 19], &[0; 20], &[7; 24]] {
            assert!(keys.read_advert(data).is_none());
        }
    }

    #[test]
    fn phone_errors() {
        let message = |status| parse_assertion(&[status]).err().unwrap().to_string();
        assert!(message(0x2E).contains("no passkey"));
        assert!(message(0x27).contains("cancelled"));
        assert!(message(0x01).contains("0x01"));
        assert!(parse_assertion(&[]).is_err());
        assert!(parse_assertion(&[0, 0xA0]).is_err());
    }
}
