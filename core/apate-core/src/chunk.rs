//! Chunk arithmetic, nonce/AAD construction, and zero-leakage XChaCha20-Poly1305 chunk AEAD (`SPEC.md §7`).

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroize;

use crate::constants::*;
use crate::error::ApateError;
use crate::header::PublicHeader;
use crate::kdf::ObjectStreamContext;

/// Computes total chunk count for an object of `plain_len` bytes (`SPEC.md §7.1`).
///
/// Empty files (`plain_len == 0`) have **1** chunk (the 16-byte `is_final = 1` authenticated final record).
pub fn object_chunk_count(plain_len: u64, chunk_size: u32) -> Result<u64, ApateError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) || !chunk_size.is_power_of_two() {
        return Err(ApateError::corrupt(
            "invalid_chunk_size",
            "chunk_size is invalid",
        ));
    }
    let c = chunk_size as u64;
    let count = if plain_len == 0 {
        1
    } else {
        ((plain_len - 1) / c)
            .checked_add(1)
            .ok_or_else(|| ApateError::corrupt("chunk_count_overflow", "chunk count overflow"))?
    };
    if count > MAX_CHUNKS_PER_OBJECT {
        return Err(ApateError::corrupt(
            "chunk_count_exceeds_hard_cap",
            "object chunk count exceeds 2^24 normative ceiling",
        ));
    }
    Ok(count)
}

/// Computes exact encoded ciphertext length `plain_len + chunk_count * 16` (`SPEC.md §7.1`).
pub fn object_encoded_len(plain_len: u64, chunk_size: u32) -> Result<u64, ApateError> {
    let count = object_chunk_count(plain_len, chunk_size)?;
    let tag_bytes = count
        .checked_mul(AEAD_TAG_LEN as u64)
        .ok_or_else(|| ApateError::corrupt("tag_bytes_overflow", "tag byte count overflow"))?;
    plain_len
        .checked_add(tag_bytes)
        .ok_or_else(|| ApateError::corrupt("encoded_len_overflow", "encoded object length overflow"))
}

/// Returns `(chunk_plain_len, is_final)` for a specific `chunk_index` in `0..chunk_count`.
pub fn chunk_plain_len_and_final(
    plain_len: u64,
    chunk_size: u32,
    chunk_index: u64,
    chunk_count: u64,
) -> Result<(u32, bool), ApateError> {
    if chunk_index >= chunk_count {
        return Err(ApateError::out_of_bounds(
            "chunk_index_out_of_bounds",
            "chunk index exceeds object chunk count",
        )
        .with_chunk_index(chunk_index));
    }
    let is_final = chunk_index + 1 == chunk_count;
    if plain_len == 0 {
        return Ok((0, true));
    }
    if !is_final {
        return Ok((chunk_size, false));
    }
    let c = chunk_size as u64;
    let start = chunk_index
        .checked_mul(c)
        .ok_or_else(|| ApateError::corrupt("chunk_start_overflow", "chunk start offset overflow"))?;
    let rem = plain_len
        .checked_sub(start)
        .ok_or_else(|| ApateError::corrupt("chunk_rem_underflow", "chunk remaining length underflow"))?;
    let rem_u32 = u32::try_from(rem)
        .map_err(|_| ApateError::corrupt("chunk_plain_len_invalid", "final chunk length exceeds u32"))?;
    if rem_u32 == 0 || rem_u32 > chunk_size {
        return Err(ApateError::corrupt(
            "final_chunk_len_invalid",
            "final chunk plain length out of range",
        ));
    }
    Ok((rem_u32, true))
}

/// Computes absolute container byte offset for `chunk_index` (`SPEC.md §7.1`).
pub fn chunk_cipher_offset(
    payload_offset: u64,
    chunk_size: u32,
    chunk_index: u64,
) -> Result<u64, ApateError> {
    let full_cipher_chunk = (chunk_size as u64)
        .checked_add(AEAD_TAG_LEN as u64)
        .ok_or_else(|| ApateError::corrupt("chunk_stride_overflow", "chunk cipher stride overflow"))?;
    let delta = chunk_index
        .checked_mul(full_cipher_chunk)
        .ok_or_else(|| ApateError::corrupt("chunk_offset_overflow", "chunk cipher offset overflow"))?;
    payload_offset
        .checked_add(delta)
        .ok_or_else(|| ApateError::corrupt("chunk_abs_offset_overflow", "absolute chunk offset overflow"))
}

/// Builds the 24-byte chunk nonce (`object_nonce_prefix[0..16] || u64_le(chunk_index)`).
#[inline]
pub(crate) fn build_chunk_nonce(
    nonce_prefix: &[u8; OBJECT_NONCE_PREFIX_LEN],
    chunk_index: u64,
) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[0..16].copy_from_slice(nonce_prefix);
    nonce[16..24].copy_from_slice(&chunk_index.to_le_bytes());
    nonce
}

/// Builds the fixed 84-byte chunk AAD (`SPEC.md §7.3`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_chunk_aad(
    header: &PublicHeader,
    object_id: u64,
    chunk_index: u64,
    is_final: bool,
    chunk_plain_len: u32,
    total_object_plain_len: u64,
) -> [u8; CHUNK_AAD_LEN] {
    let mut aad = [0u8; CHUNK_AAD_LEN];
    debug_assert_eq!(DOMAIN_AAD_CHUNK.len(), 21);
    aad[0..21].copy_from_slice(DOMAIN_AAD_CHUNK);
    aad[21..29].copy_from_slice(&SAFE_V2_MAGIC);
    aad[29..31].copy_from_slice(&header.format_major().to_le_bytes());
    aad[31..33].copy_from_slice(&header.format_minor().to_le_bytes());
    aad[33..35].copy_from_slice(&header.cipher_suite_id().to_le_bytes());
    aad[35..39].copy_from_slice(&header.chunk_size().to_le_bytes());
    aad[39..55].copy_from_slice(header.snapshot_id());
    aad[55..63].copy_from_slice(&object_id.to_le_bytes());
    aad[63..71].copy_from_slice(&chunk_index.to_le_bytes());
    aad[71] = if is_final { 1 } else { 0 };
    aad[72..76].copy_from_slice(&chunk_plain_len.to_le_bytes());
    aad[76..84].copy_from_slice(&total_object_plain_len.to_le_bytes());
    aad
}

/// Seals a single chunk in-place inside `buf`, where `buf[..chunk_plain_len]` holds plaintext
/// and `buf.len() == chunk_plain_len + 16`. Writes the 16-byte Poly1305 tag to `buf[chunk_plain_len..]`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_chunk_in_place(
    ctx: &ObjectStreamContext,
    header: &PublicHeader,
    object_id: u64,
    chunk_index: u64,
    is_final: bool,
    total_object_plain_len: u64,
    buf: &mut [u8],
) -> Result<(), ApateError> {
    if buf.len() < AEAD_TAG_LEN {
        return Err(ApateError::invalid_argument(
            "chunk_buf_too_small",
            "chunk buffer smaller than Poly1305 tag length",
        ));
    }
    let plain_len = buf.len() - AEAD_TAG_LEN;
    let plain_len_u32 = u32::try_from(plain_len)
        .map_err(|_| ApateError::invalid_argument("chunk_plain_too_large", "chunk plain length exceeds u32"))?;

    let nonce = build_chunk_nonce(&ctx.nonce_prefix, chunk_index);
    let aad = build_chunk_aad(
        header,
        object_id,
        chunk_index,
        is_final,
        plain_len_u32,
        total_object_plain_len,
    );

    let cipher = XChaCha20Poly1305::new((&*ctx.object_key).into());
    let (data_part, tag_part) = buf.split_at_mut(plain_len);
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), &aad, data_part)
        .map_err(|_| {
            ApateError::io("chunk_seal_failed", "failed to encrypt chunk")
                .with_object_id(object_id)
                .with_chunk_index(chunk_index)
        })?;
    tag_part.copy_from_slice(tag.as_slice());
    Ok(())
}

/// Authenticates and decrypts a single chunk in-place inside `buf`, where
/// `buf.len() == chunk_plain_len + 16` (`ciphertext || tag`).
///
/// Security guarantee (`P1-05-IO-01`): on Poly1305 authentication failure, the entire
/// buffer is immediately zeroized before returning `AUTH_FAILED(3)` so zero unauthenticated
/// bytes can ever leak to callers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_chunk_in_place(
    ctx: &ObjectStreamContext,
    header: &PublicHeader,
    object_id: u64,
    chunk_index: u64,
    is_final: bool,
    total_object_plain_len: u64,
    buf: &mut [u8],
) -> Result<usize, ApateError> {
    if buf.len() < AEAD_TAG_LEN {
        buf.zeroize();
        return Err(ApateError::corrupt(
            "chunk_truncated",
            "chunk ciphertext is shorter than Poly1305 tag",
        )
        .with_object_id(object_id)
        .with_chunk_index(chunk_index));
    }
    let plain_len = buf.len() - AEAD_TAG_LEN;
    let plain_len_u32 = u32::try_from(plain_len)
        .map_err(|_| ApateError::corrupt("chunk_plain_too_large", "chunk plain length exceeds u32"))?;

    let nonce = build_chunk_nonce(&ctx.nonce_prefix, chunk_index);
    let aad = build_chunk_aad(
        header,
        object_id,
        chunk_index,
        is_final,
        plain_len_u32,
        total_object_plain_len,
    );

    let cipher = XChaCha20Poly1305::new((&*ctx.object_key).into());
    let (data_part, tag_part) = buf.split_at_mut(plain_len);
    let tag = Tag::from_slice(tag_part);

    if cipher
        .decrypt_in_place_detached(XNonce::from_slice(&nonce), &aad, data_part, tag)
        .is_err()
    {
        // Wipe entire scratch slice immediately on auth failure!
        buf.zeroize();
        return Err(ApateError::auth_failed(
            "chunk_auth_failed",
            "chunk AEAD authentication failed",
        )
        .with_object_id(object_id)
        .with_chunk_index(chunk_index));
    }

    Ok(plain_len)
}
