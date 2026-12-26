//! Independent 256-bit recovery key formatting and strict parsing (`SPEC.md §4.3`).
//!
//! - Crockford Base32 alphabet: `0123456789ABCDEFGHJKMNPQRSTVWXYZ`
//! - Canonical display format (74 ASCII chars): `APV2-XXXX-...` (14 groups of 4 chars)
//! - Prefix stripping: ONLY strip `"APV2"` when cleaned length == 60 and starts with `"APV2"`.
//!   A 56-character unprefixed key starting with `"APV2"` is NOT truncated!
//! - 24-bit SHA-256 checksum compared in constant time via `subtle::ConstantTimeEq`.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::constants::*;
use crate::error::ApateError;
use crate::rng::generate_os_random_key_32;

/// Formatted 74-character canonical recovery key wrapped in `Zeroizing<String>`.
pub type RecoveryKeyFormatted = Zeroizing<String>;

/// Computes the 24-bit recovery key checksum (`SHA-256(domain || key)[0..3]`).
fn compute_checksum(key: &[u8; KEY_LEN]) -> [u8; 3] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_RECOVERY_KEY_CHECKSUM);
    hasher.update(key);
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2]]
}

/// Generates a fresh 32-byte OS CSPRNG recovery key and returns both raw key and 74-char formatted string.
pub fn generate_recovery_key() -> Result<(Zeroizing<[u8; KEY_LEN]>, RecoveryKeyFormatted), ApateError> {
    let raw = generate_os_random_key_32()?;
    let formatted = format_recovery_key(&raw);
    Ok((raw, formatted))
}

/// Formats a 32-byte recovery key into canonical 74-character `APV2-XXXX-...` representation.
pub fn format_recovery_key(key: &[u8; KEY_LEN]) -> RecoveryKeyFormatted {
    let checksum = compute_checksum(key);
    let mut raw_35 = Zeroizing::new([0u8; 35]);
    raw_35[..32].copy_from_slice(key);
    raw_35[32..35].copy_from_slice(&checksum);

    let mut base32 = Zeroizing::new([0u8; 56]);
    for block_idx in 0..7 {
        let b = &raw_35[block_idx * 5..block_idx * 5 + 5];
        let out = &mut base32[block_idx * 8..block_idx * 8 + 8];
        out[0] = RECOVERY_KEY_ALPHABET[((b[0] >> 3) & 0x1F) as usize];
        out[1] = RECOVERY_KEY_ALPHABET[(((b[0] & 0x07) << 2) | (b[1] >> 6)) as usize];
        out[2] = RECOVERY_KEY_ALPHABET[((b[1] >> 1) & 0x1F) as usize];
        out[3] = RECOVERY_KEY_ALPHABET[(((b[1] & 0x01) << 4) | (b[2] >> 4)) as usize];
        out[4] = RECOVERY_KEY_ALPHABET[(((b[2] & 0x0F) << 1) | (b[3] >> 7)) as usize];
        out[5] = RECOVERY_KEY_ALPHABET[((b[3] >> 2) & 0x1F) as usize];
        out[6] = RECOVERY_KEY_ALPHABET[(((b[3] & 0x03) << 3) | (b[4] >> 5)) as usize];
        out[7] = RECOVERY_KEY_ALPHABET[(b[4] & 0x1F) as usize];
    }

    let mut formatted = String::with_capacity(RECOVERY_KEY_FORMATTED_LEN);
    formatted.push_str(RECOVERY_KEY_PREFIX);
    for group in 0..14 {
        formatted.push('-');
        let slice = &base32[group * 4..group * 4 + 4];
        for &ch in slice {
            formatted.push(ch as char);
        }
    }
    debug_assert_eq!(formatted.len(), RECOVERY_KEY_FORMATTED_LEN);
    Zeroizing::new(formatted)
}

#[inline]
fn decode_crockford_char(b: u8) -> Option<u8> {
    match b {
        b'0' | b'O' => Some(0),
        b'1' | b'I' | b'L' => Some(1),
        b'2'..=b'9' => Some(b - b'0'),
        b'A'..=b'H' => Some(b - b'A' + 10),
        b'J'..=b'K' => Some(b - b'J' + 18),
        b'M'..=b'N' => Some(b - b'M' + 20),
        b'P'..=b'T' => Some(b - b'P' + 22),
        b'V'..=b'Z' => Some(b - b'V' + 27),
        // Explicitly reject 'U' and any character outside the alphabet.
        _ => None,
    }
}

/// Parses a user-supplied recovery key string according to `SPEC.md §4.3`.
///
/// Any format error, disallowed character, or 24-bit checksum mismatch immediately
/// returns `AUTH_FAILED(3)` without leaking any key material.
pub fn parse_recovery_key(input: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, ApateError> {
    // Reject absurdly long inputs early to prevent allocation DoS.
    if input.len() > 1024 {
        return Err(ApateError::auth_failed(
            "recovery_key_invalid_length",
            "recovery key format is invalid",
        ));
    }

    let mut cleaned = Zeroizing::new(Vec::with_capacity(64));
    for &b in input.as_bytes() {
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | b'-' => continue,
            b'a'..=b'z' => cleaned.push(b - 32),
            _ => cleaned.push(b),
        }
    }

    let payload: &[u8] = if cleaned.len() == 60 && cleaned.starts_with(RECOVERY_KEY_PREFIX.as_bytes())
    {
        &cleaned[4..]
    } else if cleaned.len() == 56 {
        &cleaned[..]
    } else {
        return Err(ApateError::auth_failed(
            "recovery_key_invalid_length",
            "recovery key format is invalid",
        ));
    };

    let mut raw_35 = Zeroizing::new([0u8; 35]);
    for block_idx in 0..7 {
        let chars = &payload[block_idx * 8..block_idx * 8 + 8];
        let mut vals = Zeroizing::new([0u8; 8]);
        for (i, &ch) in chars.iter().enumerate() {
            vals[i] = decode_crockford_char(ch).ok_or_else(|| {
                ApateError::auth_failed(
                    "recovery_key_invalid_char",
                    "recovery key contains an invalid character",
                )
            })?;
        }
        let out = &mut raw_35[block_idx * 5..block_idx * 5 + 5];
        out[0] = (vals[0] << 3) | (vals[1] >> 2);
        out[1] = ((vals[1] & 0x03) << 6) | (vals[2] << 1) | (vals[3] >> 4);
        out[2] = ((vals[3] & 0x0F) << 4) | (vals[4] >> 1);
        out[3] = ((vals[4] & 0x01) << 7) | (vals[5] << 2) | (vals[6] >> 3);
        out[4] = ((vals[6] & 0x07) << 5) | vals[7];
    }

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&raw_35[..32]);
    let expected_checksum = compute_checksum(&key);

    // Constant-time comparison of the 24-bit checksum (`P1-06-R1-card.md` §3 item 4).
    if !bool::from(raw_35[32..35].ct_eq(&expected_checksum)) {
        return Err(ApateError::auth_failed(
            "recovery_key_checksum_mismatch",
            "recovery key checksum verification failed",
        ));
    }

    Ok(key)
}
