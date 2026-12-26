//! Fixed Public Header (128 B) and Key Slots Area (108 B / 188 B) (`SPEC.md §3–§4`).
//!
//! All struct fields are strictly private (`P1-05-IO-01`): instances can only be constructed
//! through validated parsers or validated builders, making invalid `chunk_size == 0` or
//! inconsistent region arithmetic unrepresentable in the type system.

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::budget::{Budget, CancelToken};
use crate::constants::*;
use crate::error::ApateError;
use crate::io::RandomReadAt;
use crate::kdf::{derive_argon2id_raw_key, derive_passphrase_kek, derive_recovery_kek, KdfProfile};
use crate::recovery_key::parse_recovery_key;

/// Validated Passphrase Key Slot (`SLOT_TYPE_PASSPHRASE = 1`, fixed 108 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseSlot {
    profile: KdfProfile,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    kdf_salt: [u8; KDF_SALT_LEN],
    wrap_nonce: [u8; AEAD_NONCE_LEN],
    wrapped_dek: [u8; WRAPPED_DEK_LEN],
    raw_prefix: [u8; 60],
}

impl PassphraseSlot {
    pub fn profile(&self) -> KdfProfile {
        self.profile
    }

    pub fn m_cost_kib(&self) -> u32 {
        self.m_cost_kib
    }

    pub fn t_cost(&self) -> u32 {
        self.t_cost
    }

    pub fn p_cost(&self) -> u32 {
        self.p_cost
    }

    pub fn kdf_salt(&self) -> &[u8; KDF_SALT_LEN] {
        &self.kdf_salt
    }

    pub fn wrap_nonce(&self) -> &[u8; AEAD_NONCE_LEN] {
        &self.wrap_nonce
    }

    pub fn wrapped_dek(&self) -> &[u8; WRAPPED_DEK_LEN] {
        &self.wrapped_dek
    }

    /// Constructs the 176-byte `slot_aad` binding `fixed_header[0..96]` and `slot[0..60]`.
    pub(crate) fn build_aad(&self, fixed_header_body: &[u8; FIXED_HEADER_BODY_LEN]) -> [u8; SLOT_AAD_PASSPHRASE_LEN] {
        let mut aad = [0u8; SLOT_AAD_PASSPHRASE_LEN];
        aad[0..20].copy_from_slice(DOMAIN_AAD_SLOT);
        aad[20..116].copy_from_slice(fixed_header_body);
        aad[116..176].copy_from_slice(&self.raw_prefix);
        aad
    }

    pub(crate) fn encode(&self) -> [u8; PASSPHRASE_SLOT_LEN] {
        let mut out = [0u8; PASSPHRASE_SLOT_LEN];
        out[0..60].copy_from_slice(&self.raw_prefix);
        out[60..108].copy_from_slice(&self.wrapped_dek);
        out
    }

    pub(crate) fn parse_and_validate(bytes: &[u8]) -> Result<Self, ApateError> {
        if bytes.len() < 4 {
            return Err(ApateError::corrupt(
                "slot0_truncated",
                "passphrase slot header is truncated",
            ));
        }
        let slot_type = bytes[0];
        if slot_type > MAX_KEY_SLOTS {
            return Err(ApateError::unsupported(
                "unsupported_slot_type",
                "unsupported key slot type",
            ));
        }
        if slot_type != SLOT_TYPE_PASSPHRASE {
            return Err(ApateError::corrupt(
                "slot0_wrong_type",
                "slot 0 must be a passphrase slot",
            ));
        }
        let slot_index = bytes[1];
        if slot_index != 0 {
            return Err(ApateError::corrupt(
                "slot0_wrong_index",
                "passphrase slot index must be 0",
            ));
        }
        let slot_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        if slot_len != PASSPHRASE_SLOT_LEN || bytes.len() < PASSPHRASE_SLOT_LEN {
            return Err(ApateError::corrupt(
                "slot0_invalid_len",
                "passphrase slot length is invalid",
            ));
        }
        let s = &bytes[..PASSPHRASE_SLOT_LEN];

        let kdf_alg_id = s[4];
        if kdf_alg_id != KDF_ALG_ARGON2ID {
            return Err(ApateError::unsupported(
                "unsupported_kdf_alg",
                "unsupported KDF algorithm in passphrase slot",
            ));
        }
        let kdf_profile_id = s[5];
        let profile = KdfProfile::from_profile_id(kdf_profile_id).ok_or_else(|| {
            ApateError::unsupported(
                "unsupported_kdf_profile",
                "unsupported KDF profile in passphrase slot",
            )
        })?;
        let slot_reserved = u16::from_le_bytes([s[6], s[7]]);
        if slot_reserved != 0 {
            return Err(ApateError::unsupported(
                "nonzero_slot_reserved",
                "unsupported nonzero reserved flags in passphrase slot",
            ));
        }

        let m_cost_kib = u32::from_le_bytes([s[8], s[9], s[10], s[11]]);
        let t_cost = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
        let p_cost = u32::from_le_bytes([s[16], s[17], s[18], s[19]]);
        if !profile.matches_params(m_cost_kib, t_cost, p_cost) {
            return Err(ApateError::corrupt(
                "kdf_params_profile_mismatch",
                "Argon2id parameters do not match declared KDF profile whitelist",
            ));
        }

        let mut kdf_salt = [0u8; KDF_SALT_LEN];
        kdf_salt.copy_from_slice(&s[20..36]);
        if kdf_salt.iter().all(|&b| b == 0) {
            return Err(ApateError::corrupt(
                "zero_kdf_salt",
                "passphrase slot KDF salt must not be all-zero",
            ));
        }

        let mut wrap_nonce = [0u8; AEAD_NONCE_LEN];
        wrap_nonce.copy_from_slice(&s[36..60]);
        if wrap_nonce.iter().all(|&b| b == 0) {
            return Err(ApateError::corrupt(
                "zero_wrap_nonce",
                "passphrase slot wrap nonce must not be all-zero",
            ));
        }

        let mut raw_prefix = [0u8; 60];
        raw_prefix.copy_from_slice(&s[0..60]);

        let mut wrapped_dek = [0u8; WRAPPED_DEK_LEN];
        wrapped_dek.copy_from_slice(&s[60..108]);

        Ok(Self {
            profile,
            m_cost_kib,
            t_cost,
            p_cost,
            kdf_salt,
            wrap_nonce,
            wrapped_dek,
            raw_prefix,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_and_wrap(
        fixed_header_body: &[u8; FIXED_HEADER_BODY_LEN],
        snapshot_id: &[u8; SNAPSHOT_ID_LEN],
        profile: KdfProfile,
        kdf_salt: [u8; KDF_SALT_LEN],
        wrap_nonce: [u8; AEAD_NONCE_LEN],
        passphrase_utf8: &[u8],
        dek: &[u8; KEY_LEN],
        max_kdf_mem_kib: u32,
    ) -> Result<Self, ApateError> {
        let mut raw_prefix = [0u8; 60];
        raw_prefix[0] = SLOT_TYPE_PASSPHRASE;
        raw_prefix[1] = 0;
        raw_prefix[2..4].copy_from_slice(&(PASSPHRASE_SLOT_LEN as u16).to_le_bytes());
        raw_prefix[4] = KDF_ALG_ARGON2ID;
        raw_prefix[5] = profile.profile_id();
        raw_prefix[6..8].copy_from_slice(&0u16.to_le_bytes());
        raw_prefix[8..12].copy_from_slice(&profile.m_cost_kib().to_le_bytes());
        raw_prefix[12..16].copy_from_slice(&profile.t_cost().to_le_bytes());
        raw_prefix[16..20].copy_from_slice(&profile.p_cost().to_le_bytes());
        raw_prefix[20..36].copy_from_slice(&kdf_salt);
        raw_prefix[36..60].copy_from_slice(&wrap_nonce);

        let argon2_raw = derive_argon2id_raw_key(passphrase_utf8, &kdf_salt, profile, max_kdf_mem_kib)?;
        let kek_pass = derive_passphrase_kek(&argon2_raw, snapshot_id)?;
        drop(argon2_raw);

        let mut aad = [0u8; SLOT_AAD_PASSPHRASE_LEN];
        aad[0..20].copy_from_slice(DOMAIN_AAD_SLOT);
        aad[20..116].copy_from_slice(fixed_header_body);
        aad[116..176].copy_from_slice(&raw_prefix);

        let cipher = XChaCha20Poly1305::new((&*kek_pass).into());
        let mut buf = Zeroizing::new(*dek);
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&wrap_nonce), &aad, &mut *buf)
            .map_err(|_| ApateError::io("slot_wrap_failed", "failed to wrap DEK in passphrase slot"))?;
        drop(kek_pass);

        let mut wrapped_dek = [0u8; WRAPPED_DEK_LEN];
        wrapped_dek[..KEY_LEN].copy_from_slice(&*buf);
        wrapped_dek[KEY_LEN..].copy_from_slice(tag.as_slice());

        Ok(Self {
            profile,
            m_cost_kib: profile.m_cost_kib(),
            t_cost: profile.t_cost(),
            p_cost: profile.p_cost(),
            kdf_salt,
            wrap_nonce,
            wrapped_dek,
            raw_prefix,
        })
    }

    pub(crate) fn unwrap_dek(
        &self,
        fixed_header_body: &[u8; FIXED_HEADER_BODY_LEN],
        snapshot_id: &[u8; SNAPSHOT_ID_LEN],
        passphrase_utf8: &[u8],
        max_kdf_mem_kib: u32,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, ApateError> {
        if passphrase_utf8.len() > MAX_PASSPHRASE_BYTES {
            return Err(ApateError::resource_limit(
                "passphrase_too_long",
                "passphrase exceeds maximum byte length",
                Some(passphrase_utf8.len() as u64),
            ));
        }
        if passphrase_utf8.is_empty() {
            return Err(ApateError::auth_failed(
                "empty_passphrase",
                "passphrase cannot be empty",
            ));
        }

        let argon2_raw =
            derive_argon2id_raw_key(passphrase_utf8, &self.kdf_salt, self.profile, max_kdf_mem_kib)?;
        self.unwrap_derived(fixed_header_body, snapshot_id, argon2_raw)
    }

    pub(crate) fn unwrap_derived(
        &self,
        fixed_header_body: &[u8; FIXED_HEADER_BODY_LEN],
        snapshot_id: &[u8; SNAPSHOT_ID_LEN],
        argon2_raw: Zeroizing<[u8; KEY_LEN]>,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, ApateError> {
        let kek_pass = derive_passphrase_kek(&argon2_raw, snapshot_id)?;
        drop(argon2_raw);

        let aad = self.build_aad(fixed_header_body);
        let cipher = XChaCha20Poly1305::new((&*kek_pass).into());
        let mut dek = Zeroizing::new([0u8; KEY_LEN]);
        dek.copy_from_slice(&self.wrapped_dek[..KEY_LEN]);
        let tag = Tag::from_slice(&self.wrapped_dek[KEY_LEN..]);

        let result = cipher.decrypt_in_place_detached(
            XNonce::from_slice(&self.wrap_nonce),
            &aad,
            &mut *dek,
            tag,
        );
        drop(kek_pass);

        if result.is_err() {
            return Err(ApateError::auth_failed(
                "passphrase_slot_auth_failed",
                "passphrase authentication failed",
            ));
        }
        Ok(dek)
    }
}

/// Validated Recovery Key Slot (`SLOT_TYPE_RECOVERY = 2`, fixed 80 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverySlot {
    wrap_nonce: [u8; AEAD_NONCE_LEN],
    wrapped_dek: [u8; WRAPPED_DEK_LEN],
    raw_prefix: [u8; 32],
}

impl RecoverySlot {
    pub fn wrap_nonce(&self) -> &[u8; AEAD_NONCE_LEN] {
        &self.wrap_nonce
    }

    pub fn wrapped_dek(&self) -> &[u8; WRAPPED_DEK_LEN] {
        &self.wrapped_dek
    }

    pub(crate) fn build_aad(&self, fixed_header_body: &[u8; FIXED_HEADER_BODY_LEN]) -> [u8; SLOT_AAD_RECOVERY_LEN] {
        let mut aad = [0u8; SLOT_AAD_RECOVERY_LEN];
        aad[0..20].copy_from_slice(DOMAIN_AAD_SLOT);
        aad[20..116].copy_from_slice(fixed_header_body);
        aad[116..148].copy_from_slice(&self.raw_prefix);
        aad
    }

    pub(crate) fn encode(&self) -> [u8; RECOVERY_SLOT_LEN] {
        let mut out = [0u8; RECOVERY_SLOT_LEN];
        out[0..32].copy_from_slice(&self.raw_prefix);
        out[32..80].copy_from_slice(&self.wrapped_dek);
        out
    }

    pub(crate) fn parse_and_validate(bytes: &[u8]) -> Result<Self, ApateError> {
        if bytes.len() < 4 {
            return Err(ApateError::corrupt(
                "slot1_truncated",
                "recovery slot header is truncated",
            ));
        }
        let slot_type = bytes[0];
        if slot_type > MAX_KEY_SLOTS {
            return Err(ApateError::unsupported(
                "unsupported_slot_type",
                "unsupported key slot type",
            ));
        }
        if slot_type != SLOT_TYPE_RECOVERY {
            return Err(ApateError::corrupt(
                "slot1_wrong_type",
                "slot 1 must be a recovery key slot",
            ));
        }
        let slot_index = bytes[1];
        if slot_index != 1 {
            return Err(ApateError::corrupt(
                "slot1_wrong_index",
                "recovery slot index must be 1",
            ));
        }
        let slot_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        if slot_len != RECOVERY_SLOT_LEN || bytes.len() < RECOVERY_SLOT_LEN {
            return Err(ApateError::corrupt(
                "slot1_invalid_len",
                "recovery slot length is invalid",
            ));
        }
        let s = &bytes[..RECOVERY_SLOT_LEN];

        let kdf_alg_id = s[4];
        if kdf_alg_id != KDF_ALG_HKDF_SHA256 {
            return Err(ApateError::unsupported(
                "unsupported_recovery_kdf_alg",
                "unsupported KDF algorithm in recovery slot",
            ));
        }
        if s[5..8] != [0, 0, 0] {
            return Err(ApateError::unsupported(
                "nonzero_recovery_slot_reserved",
                "unsupported nonzero reserved bytes in recovery slot",
            ));
        }

        let mut wrap_nonce = [0u8; AEAD_NONCE_LEN];
        wrap_nonce.copy_from_slice(&s[8..32]);
        if wrap_nonce.iter().all(|&b| b == 0) {
            return Err(ApateError::corrupt(
                "zero_recovery_wrap_nonce",
                "recovery slot wrap nonce must not be all-zero",
            ));
        }

        let mut raw_prefix = [0u8; 32];
        raw_prefix.copy_from_slice(&s[0..32]);

        let mut wrapped_dek = [0u8; WRAPPED_DEK_LEN];
        wrapped_dek.copy_from_slice(&s[32..80]);

        Ok(Self {
            wrap_nonce,
            wrapped_dek,
            raw_prefix,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_and_wrap(
        fixed_header_body: &[u8; FIXED_HEADER_BODY_LEN],
        snapshot_id: &[u8; SNAPSHOT_ID_LEN],
        wrap_nonce: [u8; AEAD_NONCE_LEN],
        recovery_key: &[u8; KEY_LEN],
        dek: &[u8; KEY_LEN],
    ) -> Result<Self, ApateError> {
        let mut raw_prefix = [0u8; 32];
        raw_prefix[0] = SLOT_TYPE_RECOVERY;
        raw_prefix[1] = 1;
        raw_prefix[2..4].copy_from_slice(&(RECOVERY_SLOT_LEN as u16).to_le_bytes());
        raw_prefix[4] = KDF_ALG_HKDF_SHA256;
        raw_prefix[5..8].copy_from_slice(&[0u8; 3]);
        raw_prefix[8..32].copy_from_slice(&wrap_nonce);

        let kek_rec = derive_recovery_kek(recovery_key, snapshot_id)?;

        let mut aad = [0u8; SLOT_AAD_RECOVERY_LEN];
        aad[0..20].copy_from_slice(DOMAIN_AAD_SLOT);
        aad[20..116].copy_from_slice(fixed_header_body);
        aad[116..148].copy_from_slice(&raw_prefix);

        let cipher = XChaCha20Poly1305::new((&*kek_rec).into());
        let mut buf = Zeroizing::new(*dek);
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(&wrap_nonce), &aad, &mut *buf)
            .map_err(|_| ApateError::io("recovery_slot_wrap_failed", "failed to wrap DEK in recovery slot"))?;
        drop(kek_rec);

        let mut wrapped_dek = [0u8; WRAPPED_DEK_LEN];
        wrapped_dek[..KEY_LEN].copy_from_slice(&*buf);
        wrapped_dek[KEY_LEN..].copy_from_slice(tag.as_slice());

        Ok(Self {
            wrap_nonce,
            wrapped_dek,
            raw_prefix,
        })
    }

    pub(crate) fn unwrap_dek(
        &self,
        fixed_header_body: &[u8; FIXED_HEADER_BODY_LEN],
        snapshot_id: &[u8; SNAPSHOT_ID_LEN],
        recovery_key_str: &str,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, ApateError> {
        let recovery_key = parse_recovery_key(recovery_key_str)?;
        let kek_rec = derive_recovery_kek(&recovery_key, snapshot_id)?;
        drop(recovery_key);

        let aad = self.build_aad(fixed_header_body);
        let cipher = XChaCha20Poly1305::new((&*kek_rec).into());
        let mut dek = Zeroizing::new([0u8; KEY_LEN]);
        dek.copy_from_slice(&self.wrapped_dek[..KEY_LEN]);
        let tag = Tag::from_slice(&self.wrapped_dek[KEY_LEN..]);

        let result = cipher.decrypt_in_place_detached(
            XNonce::from_slice(&self.wrap_nonce),
            &aad,
            &mut *dek,
            tag,
        );
        drop(kek_rec);

        if result.is_err() {
            return Err(ApateError::auth_failed(
                "recovery_slot_auth_failed",
                "recovery key authentication failed",
            ));
        }
        Ok(dek)
    }
}

/// Public, non-sensitive container summary returned by `inspect` (`INTERFACES.md §4.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeV2PublicInfo {
    pub format_major: u16,
    pub format_minor: u16,
    pub cipher_suite_id: u16,
    pub required_features: u64,
    pub optional_features: u64,
    pub snapshot_id: [u8; SNAPSHOT_ID_LEN],
    pub chunk_size: u32,
    pub slot_count: u8,
    pub has_recovery_slot: bool,
    pub kdf_profile_id: u8,
    pub kdf_mem_kib: u32,
    pub kdf_t_cost: u32,
    pub kdf_p_cost: u32,
    pub exceeds_kdf_budget: bool,
    pub exceeds_manifest_budget: bool,
    pub manifest_ciphertext_len: u64,
    pub payload_region_len: u64,
    pub archive_total_len: u64,
}

/// Validated Safe V2 Public Header + Key Slots (`P1-05-IO-01`: all fields private).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicHeader {
    format_major: u16,
    format_minor: u16,
    cipher_suite_id: u16,
    slot_count: u8,
    required_features: u64,
    optional_features: u64,
    snapshot_id: [u8; SNAPSHOT_ID_LEN],
    chunk_size: u32,
    header_total_len: u32,
    manifest_offset: u64,
    manifest_ciphertext_len: u64,
    payload_region_offset: u64,
    payload_region_len: u64,
    archive_total_len: u64,
    header_sha256: [u8; 32],
    fixed_header_body: [u8; FIXED_HEADER_BODY_LEN],
    passphrase_slot: PassphraseSlot,
    recovery_slot: Option<RecoverySlot>,
}

impl PublicHeader {
    pub fn format_major(&self) -> u16 {
        self.format_major
    }
    pub fn format_minor(&self) -> u16 {
        self.format_minor
    }
    pub fn cipher_suite_id(&self) -> u16 {
        self.cipher_suite_id
    }
    pub fn slot_count(&self) -> u8 {
        self.slot_count
    }
    pub fn required_features(&self) -> u64 {
        self.required_features
    }
    pub fn optional_features(&self) -> u64 {
        self.optional_features
    }
    pub fn snapshot_id(&self) -> &[u8; SNAPSHOT_ID_LEN] {
        &self.snapshot_id
    }
    /// Guaranteed power of two in `16_384..=4_194_304` (never zero).
    pub fn chunk_size(&self) -> u32 {
        self.chunk_size
    }
    pub fn header_total_len(&self) -> u32 {
        self.header_total_len
    }
    pub fn manifest_offset(&self) -> u64 {
        self.manifest_offset
    }
    pub fn manifest_ciphertext_len(&self) -> u64 {
        self.manifest_ciphertext_len
    }
    pub fn payload_region_offset(&self) -> u64 {
        self.payload_region_offset
    }
    pub fn payload_region_len(&self) -> u64 {
        self.payload_region_len
    }
    pub fn archive_total_len(&self) -> u64 {
        self.archive_total_len
    }
    pub fn header_sha256(&self) -> &[u8; 32] {
        &self.header_sha256
    }
    pub fn passphrase_slot(&self) -> &PassphraseSlot {
        &self.passphrase_slot
    }
    pub fn recovery_slot(&self) -> Option<&RecoverySlot> {
        self.recovery_slot.as_ref()
    }
    pub(crate) fn fixed_header_body(&self) -> &[u8; FIXED_HEADER_BODY_LEN] {
        &self.fixed_header_body
    }

    /// Converts validated header into public non-sensitive `SafeV2PublicInfo`.
    pub fn to_public_info(&self, budget: &Budget) -> SafeV2PublicInfo {
        SafeV2PublicInfo {
            format_major: self.format_major,
            format_minor: self.format_minor,
            cipher_suite_id: self.cipher_suite_id,
            required_features: self.required_features,
            optional_features: self.optional_features,
            snapshot_id: self.snapshot_id,
            chunk_size: self.chunk_size,
            slot_count: self.slot_count,
            has_recovery_slot: self.recovery_slot.is_some(),
            kdf_profile_id: self.passphrase_slot.profile().profile_id(),
            kdf_mem_kib: self.passphrase_slot.m_cost_kib(),
            kdf_t_cost: self.passphrase_slot.t_cost(),
            kdf_p_cost: self.passphrase_slot.p_cost(),
            exceeds_kdf_budget: self.passphrase_slot.m_cost_kib() > budget.max_kdf_mem_kib,
            exceeds_manifest_budget: self.manifest_ciphertext_len > budget.max_manifest_bytes,
            manifest_ciphertext_len: self.manifest_ciphertext_len,
            payload_region_len: self.payload_region_len,
            archive_total_len: self.archive_total_len,
        }
    }

    /// Parses and validates a Safe V2 header + key slots from `source` strictly following `SPEC.md §3.2`.
    ///
    /// When `missing_magic_is_corrupt == true` (e.g. inside an already-matched Apate MP4 `uuid` box),
    /// missing `APATEV2\0` magic returns `CORRUPT(2)`; otherwise returns `UNSUPPORTED(1)`.
    pub fn parse_and_validate(
        source: &dyn RandomReadAt,
        budget: &Budget,
        cancel: &CancelToken,
        missing_magic_is_corrupt: bool,
    ) -> Result<Self, ApateError> {
        // Step 1: Cancel check BEFORE any I/O (`P1-05-CANCEL-01`).
        cancel.check()?;
        if !source.can_seek() {
            return Err(ApateError::local_copy_required(
                "source_not_seekable",
                "source does not support random positioning",
            ));
        }
        budget.validate()?;

        // Step 2: Pre-read header budget check (`SPEC.md §3.2` step 2, review #5).
        if budget.max_header_bytes < FIXED_HEADER_LEN as u32 {
            return Err(ApateError::resource_limit(
                "header_budget_below_fixed_header",
                "budget max_header_bytes is smaller than fixed public header (128 bytes)",
                Some(FIXED_HEADER_LEN as u64),
            ));
        }

        // Step 3: Read prefix `min(source_len, 128)` and check magic.
        let source_len = source.len();
        let read_len = source_len.min(FIXED_HEADER_LEN as u64) as usize;
        let mut prefix = [0u8; FIXED_HEADER_LEN];
        if read_len > 0 {
            source.read_exact_at(0, &mut prefix[..read_len])?;
        }
        if read_len < 8 || prefix[0..8] != SAFE_V2_MAGIC {
            return if missing_magic_is_corrupt {
                Err(ApateError::corrupt(
                    "missing_safe_v2_magic_in_payload",
                    "matched Apate payload does not start with Safe V2 magic",
                ))
            } else {
                Err(ApateError::unsupported(
                    "unrecognized_magic",
                    "input does not start with Apate Safe V2 magic",
                ))
            };
        }

        Self::parse_from_fixed_header_bytes(&prefix, read_len, source, budget, cancel)
    }

    /// Continues `SPEC.md §3.2` Steps 4–8 when caller has already read `prefix[..read_len]`
    /// and confirmed `prefix[0..8] == SAFE_V2_MAGIC`.
    pub(crate) fn parse_from_fixed_header_bytes(
        prefix: &[u8; FIXED_HEADER_LEN],
        read_len: usize,
        source: &dyn RandomReadAt,
        budget: &Budget,
        cancel: &CancelToken,
    ) -> Result<Self, ApateError> {
        // Step 4: Minimum fixed header length.
        let source_len = source.len();
        if read_len < FIXED_HEADER_LEN || source_len < FIXED_HEADER_LEN as u64 {
            return Err(ApateError::corrupt(
                "truncated_fixed_header",
                "Safe V2 container is shorter than 128-byte fixed header",
            ));
        }

        // Step 5: Version & capability negotiation.
        let format_major = u16::from_le_bytes([prefix[8], prefix[9]]);
        let format_minor = u16::from_le_bytes([prefix[10], prefix[11]]);
        if format_major != FORMAT_MAJOR || format_minor != FORMAT_MINOR {
            return Err(ApateError::unsupported(
                "unsupported_format_version",
                "Safe V2 format version is not supported by this reader",
            ));
        }

        let cipher_suite_id = u16::from_le_bytes([prefix[12], prefix[13]]);
        let slot_count = prefix[14];
        let reserved_flags = prefix[15];
        let required_features = u64::from_le_bytes(prefix[16..24].try_into().unwrap());
        let optional_features = u64::from_le_bytes(prefix[24..32].try_into().unwrap());

        if (required_features & !SUPPORTED_REQUIRED_FEATURES) != 0 {
            return Err(ApateError::unsupported(
                "unsupported_required_features",
                "archive requires unknown features not supported by this reader",
            ));
        }
        if cipher_suite_id != CIPHER_SUITE_XCHACHA20_POLY1305_HKDF_SHA256 {
            return Err(ApateError::unsupported(
                "unsupported_cipher_suite",
                "cipher suite is not supported",
            ));
        }
        if reserved_flags != 0 {
            return Err(ApateError::unsupported(
                "nonzero_reserved_flags",
                "public header reserved flags are nonzero",
            ));
        }
        if slot_count == 0 {
            return Err(ApateError::corrupt(
                "zero_slot_count",
                "key slot count must be at least 1",
            ));
        }
        if slot_count > MAX_KEY_SLOTS {
            return Err(ApateError::unsupported(
                "unsupported_slot_count",
                "key slot count exceeds supported maximum",
            ));
        }

        // Step 6: Basic fields, contiguity & budget checks BEFORE reading slots.
        let mut snapshot_id = [0u8; SNAPSHOT_ID_LEN];
        snapshot_id.copy_from_slice(&prefix[32..48]);
        if snapshot_id.iter().all(|&b| b == 0) {
            return Err(ApateError::corrupt(
                "zero_snapshot_id",
                "snapshot_id must not be all-zero",
            ));
        }

        let chunk_size = u32::from_le_bytes(prefix[48..52].try_into().unwrap());
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) || !chunk_size.is_power_of_two()
        {
            return Err(ApateError::corrupt(
                "invalid_chunk_size",
                "chunk_size is outside allowed power-of-two range",
            ));
        }
        if chunk_size > budget.max_chunk_size {
            return Err(ApateError::resource_limit(
                "chunk_size_exceeds_budget",
                "archive chunk_size exceeds caller budget",
                Some(chunk_size as u64),
            ));
        }

        let header_total_len = u32::from_le_bytes(prefix[52..56].try_into().unwrap());
        let expected_header_total_len = if slot_count == 1 {
            HEADER_TOTAL_LEN_1_SLOT
        } else {
            HEADER_TOTAL_LEN_2_SLOTS
        };
        if header_total_len != expected_header_total_len || header_total_len > MAX_HEADER_BYTES {
            return Err(ApateError::corrupt(
                "invalid_header_total_len",
                "header_total_len does not match expected slot layout",
            ));
        }
        if header_total_len > budget.max_header_bytes {
            return Err(ApateError::resource_limit(
                "header_total_len_exceeds_budget",
                "header_total_len exceeds caller max_header_bytes budget",
                Some(header_total_len as u64),
            ));
        }

        let manifest_offset = u64::from_le_bytes(prefix[56..64].try_into().unwrap());
        let manifest_ciphertext_len = u64::from_le_bytes(prefix[64..72].try_into().unwrap());
        let payload_region_offset = u64::from_le_bytes(prefix[72..80].try_into().unwrap());
        let payload_region_len = u64::from_le_bytes(prefix[80..88].try_into().unwrap());
        let archive_total_len = u64::from_le_bytes(prefix[88..96].try_into().unwrap());

        if !(MANIFEST_MIN_CIPHERTEXT_LEN..=MAX_MANIFEST_CIPHERTEXT_BYTES)
            .contains(&manifest_ciphertext_len)
        {
            return Err(ApateError::corrupt(
                "invalid_manifest_ciphertext_len",
                "manifest_ciphertext_len is outside normative bounds",
            ));
        }

        // §2.2 contiguity invariants (all checked u64 arithmetic).
        if manifest_offset != header_total_len as u64 {
            return Err(ApateError::corrupt(
                "manifest_offset_mismatch",
                "manifest_offset must equal header_total_len",
            ));
        }
        let expected_payload_offset = manifest_offset
            .checked_add(manifest_ciphertext_len)
            .ok_or_else(|| {
                ApateError::corrupt(
                    "payload_offset_overflow",
                    "manifest_offset + manifest_ciphertext_len overflow",
                )
            })?;
        if payload_region_offset != expected_payload_offset {
            return Err(ApateError::corrupt(
                "payload_region_offset_mismatch",
                "payload_region_offset is not contiguous with manifest region",
            ));
        }
        let expected_archive_len = payload_region_offset
            .checked_add(payload_region_len)
            .ok_or_else(|| {
                ApateError::corrupt(
                    "archive_total_len_overflow",
                    "payload_region_offset + payload_region_len overflow",
                )
            })?;
        if archive_total_len != expected_archive_len {
            return Err(ApateError::corrupt(
                "archive_total_len_mismatch",
                "archive_total_len is not contiguous with payload region",
            ));
        }
        if archive_total_len > MAX_ARCHIVE_TOTAL_LEN {
            return Err(ApateError::corrupt(
                "archive_total_len_exceeds_hard_cap",
                "archive_total_len exceeds 1 TiB normative limit",
            ));
        }
        if archive_total_len != source_len {
            return Err(ApateError::corrupt(
                "source_len_mismatch",
                "actual source length does not equal header archive_total_len",
            ));
        }

        let mut fixed_header_body = [0u8; FIXED_HEADER_BODY_LEN];
        fixed_header_body.copy_from_slice(&prefix[0..FIXED_HEADER_BODY_LEN]);
        let mut header_sha256 = [0u8; 32];
        header_sha256.copy_from_slice(&prefix[FIXED_HEADER_BODY_LEN..FIXED_HEADER_LEN]);

        // Step 7: Read key slots and verify header_sha256.
        cancel.check()?;
        let slots_len = (header_total_len as usize) - FIXED_HEADER_LEN;
        let mut slots_bytes = vec![0u8; slots_len];
        source.read_exact_at(FIXED_HEADER_LEN as u64, &mut slots_bytes)?;

        let mut hasher = Sha256::new();
        hasher.update(fixed_header_body);
        hasher.update(&slots_bytes);
        let computed_sha256: [u8; 32] = hasher.finalize().into();
        if computed_sha256 != header_sha256 {
            return Err(ApateError::corrupt(
                "header_sha256_mismatch",
                "public header and key slots SHA-256 checksum mismatch",
            ));
        }

        // Step 8: Strict key slot parsing with zero unparsed trailing bytes.
        let passphrase_slot = PassphraseSlot::parse_and_validate(&slots_bytes)?;
        let mut cursor = PASSPHRASE_SLOT_LEN;

        let recovery_slot = if slot_count == 2 {
            let slot1 = RecoverySlot::parse_and_validate(&slots_bytes[cursor..])?;
            cursor += RECOVERY_SLOT_LEN;
            Some(slot1)
        } else {
            None
        };

        if cursor != slots_bytes.len() {
            return Err(ApateError::corrupt(
                "slots_trailing_bytes",
                "unexpected trailing bytes in key slots area",
            ));
        }

        Ok(Self {
            format_major,
            format_minor,
            cipher_suite_id,
            slot_count,
            required_features,
            optional_features,
            snapshot_id,
            chunk_size,
            header_total_len,
            manifest_offset,
            manifest_ciphertext_len,
            payload_region_offset,
            payload_region_len,
            archive_total_len,
            header_sha256,
            fixed_header_body,
            passphrase_slot,
            recovery_slot,
        })
    }

    /// Builds a validated header + key slots + `header_sha256` for snapshot creation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_for_create(
        snapshot_id: [u8; SNAPSHOT_ID_LEN],
        chunk_size: u32,
        manifest_ciphertext_len: u64,
        payload_region_len: u64,
        required_features: u64,
        optional_features: u64,
        profile: KdfProfile,
        kdf_salt: [u8; KDF_SALT_LEN],
        wrap_nonce_pass: [u8; AEAD_NONCE_LEN],
        passphrase_utf8: &[u8],
        recovery_slot_input: Option<([u8; AEAD_NONCE_LEN], &[u8; KEY_LEN])>,
        dek: &[u8; KEY_LEN],
        max_kdf_mem_kib: u32,
    ) -> Result<(Self, Vec<u8>), ApateError> {
        let slot_count: u8 = if recovery_slot_input.is_some() { 2 } else { 1 };
        let header_total_len = if slot_count == 1 {
            HEADER_TOTAL_LEN_1_SLOT
        } else {
            HEADER_TOTAL_LEN_2_SLOTS
        };
        let manifest_offset = header_total_len as u64;
        let payload_region_offset = manifest_offset
            .checked_add(manifest_ciphertext_len)
            .ok_or_else(|| ApateError::corrupt("payload_offset_overflow", "offset overflow"))?;
        let archive_total_len = payload_region_offset
            .checked_add(payload_region_len)
            .ok_or_else(|| ApateError::corrupt("archive_len_overflow", "archive len overflow"))?;

        let mut fixed_header_body = [0u8; FIXED_HEADER_BODY_LEN];
        fixed_header_body[0..8].copy_from_slice(&SAFE_V2_MAGIC);
        fixed_header_body[8..10].copy_from_slice(&FORMAT_MAJOR.to_le_bytes());
        fixed_header_body[10..12].copy_from_slice(&FORMAT_MINOR.to_le_bytes());
        fixed_header_body[12..14]
            .copy_from_slice(&CIPHER_SUITE_XCHACHA20_POLY1305_HKDF_SHA256.to_le_bytes());
        fixed_header_body[14] = slot_count;
        fixed_header_body[15] = 0; // reserved_flags
        fixed_header_body[16..24].copy_from_slice(&required_features.to_le_bytes());
        fixed_header_body[24..32].copy_from_slice(&optional_features.to_le_bytes());
        fixed_header_body[32..48].copy_from_slice(&snapshot_id);
        fixed_header_body[48..52].copy_from_slice(&chunk_size.to_le_bytes());
        fixed_header_body[52..56].copy_from_slice(&header_total_len.to_le_bytes());
        fixed_header_body[56..64].copy_from_slice(&manifest_offset.to_le_bytes());
        fixed_header_body[64..72].copy_from_slice(&manifest_ciphertext_len.to_le_bytes());
        fixed_header_body[72..80].copy_from_slice(&payload_region_offset.to_le_bytes());
        fixed_header_body[80..88].copy_from_slice(&payload_region_len.to_le_bytes());
        fixed_header_body[88..96].copy_from_slice(&archive_total_len.to_le_bytes());

        let passphrase_slot = PassphraseSlot::create_and_wrap(
            &fixed_header_body,
            &snapshot_id,
            profile,
            kdf_salt,
            wrap_nonce_pass,
            passphrase_utf8,
            dek,
            max_kdf_mem_kib,
        )?;

        let recovery_slot = match recovery_slot_input {
            Some((wrap_nonce_rec, rk)) => Some(RecoverySlot::create_and_wrap(
                &fixed_header_body,
                &snapshot_id,
                wrap_nonce_rec,
                rk,
                dek,
            )?),
            None => None,
        };

        let mut slots_bytes = Vec::with_capacity((header_total_len as usize) - FIXED_HEADER_LEN);
        slots_bytes.extend_from_slice(&passphrase_slot.encode());
        if let Some(ref rs) = recovery_slot {
            slots_bytes.extend_from_slice(&rs.encode());
        }

        let mut hasher = Sha256::new();
        hasher.update(fixed_header_body);
        hasher.update(&slots_bytes);
        let header_sha256: [u8; 32] = hasher.finalize().into();

        let mut full_header = Vec::with_capacity(header_total_len as usize);
        full_header.extend_from_slice(&fixed_header_body);
        full_header.extend_from_slice(&header_sha256);
        full_header.extend_from_slice(&slots_bytes);
        debug_assert_eq!(full_header.len(), header_total_len as usize);

        let header = Self {
            format_major: FORMAT_MAJOR,
            format_minor: FORMAT_MINOR,
            cipher_suite_id: CIPHER_SUITE_XCHACHA20_POLY1305_HKDF_SHA256,
            slot_count,
            required_features,
            optional_features,
            snapshot_id,
            chunk_size,
            header_total_len,
            manifest_offset,
            manifest_ciphertext_len,
            payload_region_offset,
            payload_region_len,
            archive_total_len,
            header_sha256,
            fixed_header_body,
            passphrase_slot,
            recovery_slot,
        };

        Ok((header, full_header))
    }
}
