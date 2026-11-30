use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use serde::Deserialize;

use crate::error::{Error, Result};

#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub special: bool,
    pub avoid_ambiguous: bool,
    pub min_numbers: usize,
    pub min_special: usize,
}

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const SPECIAL: &str = "!@#$%^&*";
const AMBIGUOUS: &str = "IlO01";

pub fn generate_password(o: &PasswordOptions) -> Result<String> {
    if !(5..=128).contains(&o.length) {
        return Err(Error::msg("Length must be between 5 and 128"));
    }
    let set = |chars: &str| -> Vec<char> {
        chars.chars().filter(|c| !o.avoid_ambiguous || !AMBIGUOUS.contains(*c)).collect()
    };
    let mut groups: Vec<(Vec<char>, usize)> = Vec::new();
    if o.uppercase {
        groups.push((set(UPPER), 1));
    }
    if o.lowercase {
        groups.push((set(LOWER), 1));
    }
    if o.numbers {
        groups.push((set(DIGITS), o.min_numbers.max(1)));
    }
    if o.special {
        groups.push((set(SPECIAL), o.min_special.max(1)));
    }
    if groups.is_empty() {
        return Err(Error::msg("Select at least one character type"));
    }
    let required: usize = groups.iter().map(|g| g.1).sum();
    if required > o.length {
        return Err(Error::msg("Minimum counts exceed the password length"));
    }

    let mut rng = OsRng;
    let all: Vec<char> = groups.iter().flat_map(|g| g.0.iter().copied()).collect();
    let mut out: Vec<char> = Vec::with_capacity(o.length);
    for (chars, min) in &groups {
        for _ in 0..*min {
            out.push(chars[rng.gen_range(0..chars.len())]);
        }
    }
    while out.len() < o.length {
        out.push(all[rng.gen_range(0..all.len())]);
    }
    out.shuffle(&mut rng);
    Ok(out.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> PasswordOptions {
        PasswordOptions {
            length: 20,
            uppercase: true,
            lowercase: true,
            numbers: true,
            special: true,
            avoid_ambiguous: true,
            min_numbers: 3,
            min_special: 2,
        }
    }

    #[test]
    fn respects_options() {
        for _ in 0..200 {
            let p = generate_password(&opts()).unwrap();
            assert_eq!(p.chars().count(), 20);
            assert!(p.chars().filter(|c| c.is_ascii_digit()).count() >= 3);
            assert!(p.chars().filter(|c| SPECIAL.contains(*c)).count() >= 2);
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
        }
    }

    #[test]
    fn rejects_bad_options() {
        let mut o = opts();
        o.length = 4;
        assert!(generate_password(&o).is_err());
        let o = PasswordOptions { uppercase: false, lowercase: false, numbers: false, special: false, ..opts() };
        assert!(generate_password(&o).is_err());
    }
}
