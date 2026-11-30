//! Bitwarden-compatible cryptography.
//!
//! * Master key: PBKDF2-SHA256 (salt = email) or Argon2id (salt = SHA-256(email)).
//! * Master password hash sent to the server: PBKDF2-SHA256(master key, password, 1).
//! * Stretched master key: HKDF-Expand-SHA256(master key, "enc" / "mac").
//! * EncString type 2: AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC), `2.iv|ct|mac`.
//! * EncString types 3/4 (and legacy 5/6): RSA-OAEP with SHA-256 / SHA-1.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rsa::{pkcs8::DecodePrivateKey, Oaep, RsaPrivateKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// A symmetric key: 32 bytes for AES plus an optional 32-byte HMAC key.
#[derive(Clone)]
pub struct SymKey {
    enc: [u8; 32],
    mac: Option<[u8; 32]>,
}

impl Drop for SymKey {
    fn drop(&mut self) {
        self.enc.zeroize();
        if let Some(m) = self.mac.as_mut() {
            m.zeroize();
        }
    }
}

impl SymKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut enc = [0u8; 32];
        match b.len() {
            64 => {
                let mut mac = [0u8; 32];
                enc.copy_from_slice(&b[..32]);
                mac.copy_from_slice(&b[32..]);
                Ok(SymKey { enc, mac: Some(mac) })
            }
            32 => {
                enc.copy_from_slice(b);
                Ok(SymKey { enc, mac: None })
            }
            _ => Err(Error::Crypto),
        }
    }

    pub fn generate() -> Self {
        let mut b = Zeroizing::new([0u8; 64]);
        rand::rngs::OsRng.fill_bytes(&mut *b);
        SymKey::from_bytes(&*b).expect("64 bytes")
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&self.enc);
        if let Some(m) = &self.mac {
            v.extend_from_slice(m);
        }
        Zeroizing::new(v)
    }
}

/// Key derivation parameters as reported by the server's prelogin endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Kdf {
    /// 0 = PBKDF2-SHA256, 1 = Argon2id
    pub kind: u8,
    pub iterations: u32,
    /// Argon2 memory in MiB
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
}

pub fn derive_master_key(password: &str, email: &str, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>> {
    let email = email.trim().to_lowercase();
    let mut out = Zeroizing::new([0u8; 32]);
    match kdf.kind {
        0 => {
            // Refuse weak parameters so a malicious server can't downgrade the KDF.
            if kdf.iterations < 5_000 {
                return Err(Error::msg("Server requested insecure PBKDF2 iterations"));
            }
            pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), email.as_bytes(), kdf.iterations, &mut *out);
        }
        1 => {
            let memory = kdf.memory.unwrap_or(64);
            let parallelism = kdf.parallelism.unwrap_or(4);
            if kdf.iterations < 2 || memory < 16 || parallelism < 1 {
                return Err(Error::msg("Server requested insecure Argon2 parameters"));
            }
            let salt = Sha256::digest(email.as_bytes());
            let params = argon2::Params::new(memory * 1024, kdf.iterations, parallelism, Some(32))
                .map_err(|e| Error::msg(format!("Invalid Argon2 parameters: {e}")))?;
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password_into(password.as_bytes(), &salt, &mut *out)
                .map_err(|e| Error::msg(format!("Argon2 failed: {e}")))?;
        }
        k => return Err(Error::msg(format!("Unsupported KDF type {k}"))),
    }
    Ok(out)
}

/// The hash the server uses to authenticate the user (never the master key itself).
pub fn master_password_hash(master_key: &[u8; 32], password: &str) -> String {
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(master_key, password.as_bytes(), 1, &mut *out);
    B64.encode(*out)
}

pub fn stretch(master_key: &[u8; 32]) -> SymKey {
    let hk = hkdf::Hkdf::<Sha256>::from_prk(master_key).expect("32-byte PRK");
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    hk.expand(b"enc", &mut enc).expect("valid length");
    hk.expand(b"mac", &mut mac).expect("valid length");
    SymKey { enc, mac: Some(mac) }
}

/// Decrypt the account's user key ("protected symmetric key") with the master key.
pub fn decrypt_user_key(enc_user_key: &str, master_key: &[u8; 32]) -> Result<SymKey> {
    let key = if enc_type(enc_user_key) == 0 {
        // Very old accounts: user key encrypted directly with the master key, no MAC.
        SymKey { enc: *master_key, mac: None }
    } else {
        stretch(master_key)
    };
    let bytes = decrypt(enc_user_key, &key).map_err(|_| Error::InvalidPassword)?;
    SymKey::from_bytes(&bytes)
}

fn enc_type(s: &str) -> u8 {
    match s.split_once('.') {
        Some((t, _)) => t.parse().unwrap_or(255),
        None => 0,
    }
}

pub fn decrypt(s: &str, key: &SymKey) -> Result<Zeroizing<Vec<u8>>> {
    let t = enc_type(s);
    let body = s.split_once('.').map(|(_, b)| b).unwrap_or(s);
    let parts: Vec<&str> = body.split('|').collect();
    match t {
        0 if parts.len() >= 2 => aes_decrypt(&key.enc, &B64.decode(parts[0])?, &B64.decode(parts[1])?),
        2 if parts.len() == 3 => {
            let iv = B64.decode(parts[0])?;
            let ct = B64.decode(parts[1])?;
            let mac = B64.decode(parts[2])?;
            let mac_key = key.mac.as_ref().ok_or(Error::Crypto)?;
            let mut m = HmacSha256::new_from_slice(mac_key).expect("any key length");
            m.update(&iv);
            m.update(&ct);
            m.verify_slice(&mac).map_err(|_| Error::Crypto)?;
            aes_decrypt(&key.enc, &iv, &ct)
        }
        7 => Err(Error::msg("This item uses XChaCha20 (type 7) encryption, which Litewarden does not support yet")),
        _ => Err(Error::Crypto),
    }
}

pub fn decrypt_str(s: &str, key: &SymKey) -> Result<String> {
    let bytes = decrypt(s, key)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::Crypto)
}

fn aes_decrypt(key: &[u8; 32], iv: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let d = Aes256CbcDec::new_from_slices(key, iv).map_err(|_| Error::Crypto)?;
    d.decrypt_padded_vec_mut::<Pkcs7>(ct).map(Zeroizing::new).map_err(|_| Error::Crypto)
}

/// Encrypt as an EncString of type 2 (AES-256-CBC, HMAC-SHA256).
pub fn encrypt(data: &[u8], key: &SymKey) -> Result<String> {
    let mac_key = key.mac.as_ref().ok_or(Error::Crypto)?;
    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    Ok(encrypt_with_iv(data, &key.enc, mac_key, &iv))
}

fn encrypt_with_iv(data: &[u8], enc: &[u8; 32], mac_key: &[u8; 32], iv: &[u8; 16]) -> String {
    let ct = Aes256CbcEnc::new_from_slices(enc, iv).expect("key/iv sizes").encrypt_padded_vec_mut::<Pkcs7>(data);
    let mut m = HmacSha256::new_from_slice(mac_key).expect("any key length");
    m.update(iv);
    m.update(&ct);
    let mac = m.finalize().into_bytes();
    format!("2.{}|{}|{}", B64.encode(iv), B64.encode(&ct), B64.encode(mac))
}

pub fn encrypt_str(s: &str, key: &SymKey) -> Result<String> {
    encrypt(s.as_bytes(), key)
}

pub fn decrypt_private_key(enc: &str, key: &SymKey) -> Result<RsaPrivateKey> {
    let der = decrypt(enc, key)?;
    RsaPrivateKey::from_pkcs8_der(&der).map_err(|_| Error::Crypto)
}

/// Decrypt an asymmetric EncString (used for organization keys).
pub fn rsa_decrypt(s: &str, pk: &RsaPrivateKey) -> Result<Zeroizing<Vec<u8>>> {
    let (t, body) = s.split_once('.').ok_or(Error::Crypto)?;
    let ct = B64.decode(body.split('|').next().unwrap_or(""))?;
    let out = match t {
        "3" | "5" => pk.decrypt(Oaep::new::<Sha256>(), &ct),
        "4" | "6" => pk.decrypt(Oaep::new::<sha1::Sha1>(), &ct),
        _ => return Err(Error::Crypto),
    }
    .map_err(|_| Error::Crypto)?;
    Ok(Zeroizing::new(out))
}

pub fn sha256_b64(data: &[u8]) -> String {
    B64.encode(Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors generated independently with Node.js `crypto` (see tests/vectors.mjs).
    const EMAIL: &str = "User@Example.com ";
    const PASSWORD: &str = "correct horse battery staple";
    const PBKDF2_MK: &str = "VdxKlOSIH/15LWy0Fz1xRXVs2V3cmyMQuw/JMRI8gkg=";
    const PBKDF2_HASH: &str = "nfEypS52oCiXbQyehOT45BcIhAJYN/5ltdzSYVXHaWg=";
    const ARGON2_MK: &str = "JgNNDq+cJjHK7D5sx/R2A77jC/PYb415lo0F+jJF9wI=";
    const STRETCHED: &str = "k97T41uTRs9kxL3q1lcjhWxFhn7zw/soaWJp/CREOUsp6v9BZ0wLuzjwn4/ePHcADgQOzA4QlHkDnGm2Wsuhtw==";
    const USER_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==";
    const ENC_USER_KEY: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|4BGQsbiMa+zkmX+qWbfoLb5vLXxcQIfB5BkJWPFSwIvZj4bZ/KwNilweSpG+OXwKzb4ud+LtoZa8VUXYczMMMIdmeJvU0n+gt00M29rOlVM=|faJWeDkH6Pqo4+MqVHQcyyeQ2u/P816VSjq/r+mXgpE=";
    const ENC_HELLO: &str = "2.ERERERERERERERERERERFQ==|/D8X+WGRkl75zbR40iNptA==|3R7sjEijJkz0hjX/EA6giCgDWpxixYgXQjKqM8snizI=";

    fn b64(s: &str) -> Vec<u8> {
        B64.decode(s).unwrap()
    }

    fn pbkdf2() -> Kdf {
        Kdf { kind: 0, iterations: 600_000, memory: None, parallelism: None }
    }

    #[test]
    fn pbkdf2_master_key_and_hash() {
        let mk = derive_master_key(PASSWORD, EMAIL, &pbkdf2()).unwrap();
        assert_eq!(B64.encode(*mk), PBKDF2_MK);
        assert_eq!(master_password_hash(&mk, PASSWORD), PBKDF2_HASH);
        assert_eq!(B64.encode(&*stretch(&mk).to_bytes()), STRETCHED);
    }

    #[test]
    fn argon2_master_key() {
        let kdf = Kdf { kind: 1, iterations: 3, memory: Some(64), parallelism: Some(4) };
        let mk = derive_master_key(PASSWORD, EMAIL, &kdf).unwrap();
        assert_eq!(B64.encode(*mk), ARGON2_MK);
    }

    #[test]
    fn rejects_weak_kdf() {
        let kdf = Kdf { kind: 0, iterations: 1, memory: None, parallelism: None };
        assert!(derive_master_key(PASSWORD, EMAIL, &kdf).is_err());
    }

    #[test]
    fn decrypts_user_key_and_strings() {
        let mk: [u8; 32] = b64(PBKDF2_MK).try_into().unwrap();
        let uk = decrypt_user_key(ENC_USER_KEY, &mk).unwrap();
        assert_eq!(B64.encode(&*uk.to_bytes()), USER_KEY);
        assert_eq!(decrypt_str(ENC_HELLO, &uk).unwrap(), "hello, vault");
        let wrong = [7u8; 32];
        assert!(matches!(decrypt_user_key(ENC_USER_KEY, &wrong), Err(Error::InvalidPassword)));
    }

    #[test]
    fn encrypt_matches_reference_and_roundtrips() {
        let uk = SymKey::from_bytes(&b64(USER_KEY)).unwrap();
        let iv: [u8; 16] = b64("ERERERERERERERERERERFQ==").try_into().unwrap();
        assert_eq!(encrypt_with_iv(b"hello, vault", &uk.enc, uk.mac.as_ref().unwrap(), &iv), ENC_HELLO);
        let s = encrypt_str("päss wörd ✓", &uk).unwrap();
        assert_eq!(decrypt_str(&s, &uk).unwrap(), "päss wörd ✓");
    }

    #[test]
    fn tampered_mac_is_rejected() {
        let uk = SymKey::from_bytes(&b64(USER_KEY)).unwrap();
        let mut parts: Vec<String> = ENC_HELLO.split('|').map(String::from).collect();
        parts[1] = "/D8X+WGRkl75zbR40iNptB==".into();
        assert!(decrypt(&parts.join("|"), &uk).is_err());
    }

    #[test]
    fn rsa_oaep_org_key() {
        let pk = RsaPrivateKey::from_pkcs8_der(&b64(include_str!("../tests/rsa_pkcs8.b64").trim())).unwrap();
        let out = rsa_decrypt(include_str!("../tests/rsa_enc_sha1.txt").trim(), &pk).unwrap();
        assert_eq!(B64.encode(&*out), USER_KEY);
        let out = rsa_decrypt(include_str!("../tests/rsa_enc_sha256.txt").trim(), &pk).unwrap();
        assert_eq!(B64.encode(&*out), USER_KEY);
    }
}
