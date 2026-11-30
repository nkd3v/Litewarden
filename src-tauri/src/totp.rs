//! TOTP (RFC 6238) for `otpauth://` URIs, bare Base32 secrets and `steam://` secrets.

use hmac::{Hmac, Mac};
use serde::Serialize;

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug)]
pub struct Totp {
    secret: Vec<u8>,
    digits: u32,
    period: u64,
    algo: Algo,
    steam: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining: u64,
}

const STEAM_CHARS: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u64, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=' && *c != '-') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u64 - 'A' as u64,
            c @ '2'..='7' => c as u64 - '2' as u64 + 26,
            _ => return None,
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

impl Totp {
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        let bad = || Error::msg("Invalid TOTP secret");
        let mut t = Totp { secret: vec![], digits: 6, period: 30, algo: Algo::Sha1, steam: false };
        let lower = input.to_ascii_lowercase();
        if lower.starts_with("otpauth://") {
            let url = url::Url::parse(input).map_err(|_| bad())?;
            for (k, v) in url.query_pairs() {
                match k.to_ascii_lowercase().as_str() {
                    "secret" => t.secret = base32_decode(&v).ok_or_else(bad)?,
                    "digits" => t.digits = v.parse().ok().filter(|d| (1..=10).contains(d)).ok_or_else(bad)?,
                    "period" => t.period = v.parse().ok().filter(|p| *p > 0).ok_or_else(bad)?,
                    "algorithm" => {
                        t.algo = match v.to_ascii_uppercase().as_str() {
                            "SHA256" => Algo::Sha256,
                            "SHA512" => Algo::Sha512,
                            _ => Algo::Sha1,
                        }
                    }
                    "encoder" if v.eq_ignore_ascii_case("steam") => t.steam = true,
                    _ => {}
                }
            }
        } else if lower.starts_with("steam://") {
            t.secret = base32_decode(&input[8..]).ok_or_else(bad)?;
            t.steam = true;
        } else {
            t.secret = base32_decode(input).ok_or_else(bad)?;
        }
        if t.secret.is_empty() {
            return Err(bad());
        }
        if t.steam {
            t.digits = 5;
        }
        Ok(t)
    }

    fn hmac(&self, msg: &[u8]) -> Vec<u8> {
        macro_rules! run {
            ($h:ty) => {{
                let mut m = Hmac::<$h>::new_from_slice(&self.secret).expect("any key length");
                m.update(msg);
                m.finalize().into_bytes().to_vec()
            }};
        }
        match self.algo {
            Algo::Sha1 => run!(sha1::Sha1),
            Algo::Sha256 => run!(sha2::Sha256),
            Algo::Sha512 => run!(sha2::Sha512),
        }
    }

    pub fn generate(&self, unix: u64) -> TotpCode {
        let counter = unix / self.period;
        let h = self.hmac(&counter.to_be_bytes());
        let off = (h[h.len() - 1] & 0x0f) as usize;
        let mut bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
        let code = if self.steam {
            (0..self.digits)
                .map(|_| {
                    let c = STEAM_CHARS[(bin as usize) % STEAM_CHARS.len()] as char;
                    bin /= STEAM_CHARS.len() as u32;
                    c
                })
                .collect()
        } else {
            let v = (bin as u64) % 10u64.pow(self.digits);
            format!("{:0width$}", v, width = self.digits as usize)
        };
        TotpCode { code, period: self.period, remaining: self.period - unix % self.period }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // Secrets are the RFC 6238 ASCII seeds, Base32-encoded.
        let sha1 = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8";
        let sha256 = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&digits=8&algorithm=SHA256";
        let sha512 = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&digits=8&algorithm=SHA512";
        assert_eq!(Totp::parse(sha1).unwrap().generate(59).code, "94287082");
        assert_eq!(Totp::parse(sha1).unwrap().generate(1111111109).code, "07081804");
        assert_eq!(Totp::parse(sha256).unwrap().generate(59).code, "46119246");
        assert_eq!(Totp::parse(sha512).unwrap().generate(59).code, "90693936");
    }

    #[test]
    fn bare_secret_and_remaining() {
        let t = Totp::parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        let c = t.generate(59);
        assert_eq!(c.code, "287082");
        assert_eq!(c.remaining, 1);
    }

    #[test]
    fn steam() {
        let c = Totp::parse("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap().generate(59);
        assert_eq!(c.code.len(), 5);
        assert!(c.code.bytes().all(|b| STEAM_CHARS.contains(&b)));
    }

    #[test]
    fn rejects_garbage() {
        assert!(Totp::parse("not a secret!").is_err());
    }
}
