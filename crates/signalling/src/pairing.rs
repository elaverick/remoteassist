//! Pairing code generation and one-time redemption primitives.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Crockford's Base32 alphabet excludes I, L, O and U to reduce transcription errors.
pub const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const CODE_LENGTH: usize = 8;
pub const CODE_TTL_SECONDS: u64 = 120;

pub fn generate_code() -> String {
    let mut bytes = [0u8; 5];
    rng().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(CODE_LENGTH + 1);
    for (i, byte) in bytes.iter().enumerate() {
        let value = if i % 2 == 0 {
            byte >> 3
        } else {
            ((bytes[i - 1] & 0x07) << 2) | (byte >> 6)
        };
        out.push(CROCKFORD[value as usize] as char);
    }
    // The first pass above extracts only alternating 5-bit windows; encode the
    // complete 40-bit value explicitly to guarantee exactly eight symbols.
    let value = u64::from_be_bytes([0, 0, 0, 0, 0, bytes[0], bytes[1], bytes[2]]) << 16
        | u64::from(bytes[3]) << 8
        | u64::from(bytes[4]);
    let mut encoded = String::with_capacity(CODE_LENGTH);
    for shift in (0..8).rev() {
        let index = ((value >> (shift * 5)) & 31) as usize;
        encoded.push(CROCKFORD[index] as char);
    }
    format!("{}-{}", &encoded[..4], &encoded[4..])
}

pub fn normalize_code(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| *c != '-').collect();
    if compact.len() != CODE_LENGTH || !compact.bytes().all(|b| CROCKFORD.contains(&b)) {
        return None;
    }
    Some(format!("{}-{}", &compact[..4], &compact[4..]))
}

pub fn hash_secret(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

pub fn new_secret() -> String {
    let mut bytes = [0u8; 32];
    rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_eight_uppercase_crockford_symbols_in_two_groups() {
        for _ in 0..1000 {
            let code = generate_code();
            assert_eq!(code.len(), 9);
            assert_eq!(&code[4..5], "-");
            assert_eq!(code.chars().filter(|c| *c != '-').count(), 8);
            assert!(code.bytes().filter(|b| *b != b'-').all(|b| CROCKFORD.contains(&b)));
        }
    }

    #[test]
    fn normalizes_only_canonical_alphabet() {
        assert_eq!(normalize_code("ABCD-EFGH").as_deref(), Some("ABCD-EFGH"));
        assert_eq!(normalize_code("ABCDEFGH").as_deref(), Some("ABCD-EFGH"));
        assert_eq!(normalize_code("abcd-efgh"), None);
        assert_eq!(normalize_code("ABCI-EFGH"), None);
        assert_eq!(normalize_code("ABCO-EFGH"), None);
        assert_eq!(normalize_code("ABCDEFG"), None);
    }

    #[test]
    fn secrets_are_unique_and_hashes_match() {
        let a = new_secret();
        let b = new_secret();
        assert_ne!(a, b);
        assert!(constant_time_eq(&hash_secret(&a), &hash_secret(&a)));
        assert!(!constant_time_eq(&hash_secret(&a), &hash_secret(&b)));
    }
}
