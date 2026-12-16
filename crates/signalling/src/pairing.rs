//! Pairing code generation and one-time redemption primitives.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Crockford's Base32 alphabet excludes I, L, O and U to reduce transcription errors.
pub const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const CODE_LENGTH: usize = 8;
pub const CODE_TTL_SECONDS: u64 = 120;

/// Generate 40 random bits and encode them as eight Crockford Base32 symbols.
pub fn generate_code() -> String {
    let mut bytes = [0u8; 5];
    rng().fill_bytes(&mut bytes);

    let value = (u64::from(bytes[0]) << 32)
        | (u64::from(bytes[1]) << 24)
        | (u64::from(bytes[2]) << 16)
        | (u64::from(bytes[3]) << 8)
        | u64::from(bytes[4]);

    let mut encoded = String::with_capacity(CODE_LENGTH);
    for shift in (0..CODE_LENGTH).rev() {
        let index = ((value >> (shift * 5)) & 31) as usize;
        encoded.push(CROCKFORD[index] as char);
    }

    format!("{}-{}", &encoded[..4], &encoded[4..])
}

/// Accept either the displayed XXXX-XXXX form or the same eight symbols
/// without a separator. No case folding or ambiguous-character aliases.
pub fn normalize_code(input: &str) -> Option<String> {
    let compact = match input.len() {
        8 => input,
        9 if input.as_bytes().get(4) == Some(&b'-') => {
            let mut joined = String::with_capacity(8);
            joined.push_str(&input[..4]);
            joined.push_str(&input[5..]);
            return normalize_compact(&joined);
        }
        _ => return None,
    };
    normalize_compact(compact)
}

fn normalize_compact(compact: &str) -> Option<String> {
    if compact.len() != CODE_LENGTH || !compact.bytes().all(|byte| CROCKFORD.contains(&byte)) {
        return None;
    }
    Some(format!("{}-{}", &compact[..4], &compact[4..]))
}

/// Hash high-entropy session credentials before retaining them in memory.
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
            assert_eq!(code.chars().filter(|character| *character != '-').count(), 8);
            assert!(code.bytes().filter(|byte| *byte != b'-').all(|byte| CROCKFORD.contains(&byte)));
        }
    }

    #[test]
    fn normalizes_only_canonical_alphabet_and_separator() {
        assert_eq!(normalize_code("ABCD-EFGH").as_deref(), Some("ABCD-EFGH"));
        assert_eq!(normalize_code("ABCDEFGH").as_deref(), Some("ABCD-EFGH"));
        assert_eq!(normalize_code("ABCD--EFGH"), None);
        assert_eq!(normalize_code("ABCD-EFG-"), None);
        assert_eq!(normalize_code("abcd-efgh"), None);
        assert_eq!(normalize_code("ABCI-EFGH"), None);
        assert_eq!(normalize_code("ABCO-EFGH"), None);
        assert_eq!(normalize_code("ABCDEFG"), None);
    }

    #[test]
    fn secrets_are_unique_and_hashes_match() {
        let first = new_secret();
        let second = new_secret();
        assert_ne!(first, second);
        assert!(constant_time_eq(&hash_secret(&first), &hash_secret(&first)));
        assert!(!constant_time_eq(&hash_secret(&first), &hash_secret(&second)));
    }

    #[test]
    fn code_has_forty_bits_of_entropy() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..10_000 {
            seen.insert(generate_code());
        }
        assert_eq!(seen.len(), 10_000);
    }
}
