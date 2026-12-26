//! KDF (Argon2id v0x13), HKDF-SHA256 subkey derivation, and process-global KDF semaphore.
//!
//! Security hardening (`P1-06-R1-card.md` §3 item 1):
//! - Process-global `MAX_CONCURRENT_KDF = 1` semaphore acquired BEFORE Argon2id allocates
//!   any memory. Contention immediately returns `RESOURCE_LIMIT(6)` without blocking or queueing.
//! - Argon2id working memory is reserved with `try_reserve_exact` (OOM -> `RESOURCE_LIMIT(6)`)
//!   and wrapped in `Zeroizing` so all 19–64 MiB are wiped on exit.

use std::sync::atomic::{AtomicBool, Ordering};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::constants::*;
use crate::error::ApateError;

/// Process-global KDF concurrency lock (`max_concurrent_kdf = 1`).
static GLOBAL_KDF_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// RAII guard for the process-global KDF concurrency slot (`max_concurrent_kdf = 1`).
#[derive(Debug)]
pub struct GlobalKdfGuard {
    _private: (),
}

impl GlobalKdfGuard {
    /// Attempts to acquire the process-global KDF slot without blocking.
    /// Returns `RESOURCE_LIMIT(6)` immediately if another KDF is already executing.
    pub fn try_acquire() -> Result<Self, ApateError> {
        if GLOBAL_KDF_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Ok(Self { _private: () })
        } else {
            Err(ApateError::resource_limit(
                "concurrent_kdf_limit_exceeded",
                "another Argon2id KDF operation is already active in this process",
                Some(MAX_CONCURRENT_KDF as u64),
            ))
        }
    }

    /// Returns whether a KDF operation is currently active in this process.
    pub fn is_busy() -> bool {
        GLOBAL_KDF_IN_FLIGHT.load(Ordering::Acquire)
    }
}

impl Drop for GlobalKdfGuard {
    fn drop(&mut self) {
        GLOBAL_KDF_IN_FLIGHT.store(false, Ordering::Release);
    }
}

/// Supported Argon2id parameter profiles (`SPEC.md §4.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KdfProfile {
    /// Default creation profile (`m = 65_536 KiB, t = 3, p = 1`).
    Standard,
    /// Constrained-device explicit profile (`m = 19_456 KiB, t = 2, p = 1`).
    LowMemory,
}

impl KdfProfile {
    pub const fn profile_id(self) -> u8 {
        match self {
            Self::Standard => KDF_PROFILE_STANDARD_ID,
            Self::LowMemory => KDF_PROFILE_LOW_MEMORY_ID,
        }
    }

    pub const fn m_cost_kib(self) -> u32 {
        match self {
            Self::Standard => KDF_STANDARD_M_COST_KIB,
            Self::LowMemory => KDF_LOW_MEMORY_M_COST_KIB,
        }
    }

    pub const fn t_cost(self) -> u32 {
        match self {
            Self::Standard => KDF_STANDARD_T_COST,
            Self::LowMemory => KDF_LOW_MEMORY_T_COST,
        }
    }

    pub const fn p_cost(self) -> u32 {
        match self {
            Self::Standard => KDF_STANDARD_P_COST,
            Self::LowMemory => KDF_LOW_MEMORY_P_COST,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::LowMemory => "low-memory",
        }
    }

    pub fn from_profile_id(id: u8) -> Option<Self> {
        match id {
            KDF_PROFILE_STANDARD_ID => Some(Self::Standard),
            KDF_PROFILE_LOW_MEMORY_ID => Some(Self::LowMemory),
            _ => None,
        }
    }

    pub fn matches_params(self, m_cost_kib: u32, t_cost: u32, p_cost: u32) -> bool {
        self.m_cost_kib() == m_cost_kib && self.t_cost() == t_cost && self.p_cost() == p_cost
    }
}

/// Executes Argon2id v0x13 (`secret = b""`, `ad = b""`, 32-byte output) after enforcing
/// budget and acquiring the process-global KDF concurrency semaphore BEFORE any memory allocation.
///
/// Passphrase bytes MUST be raw UTF-8 with ZERO trimming and ZERO Unicode normalization.
pub fn derive_argon2id_raw_key(
    passphrase_utf8: &[u8],
    kdf_salt: &[u8; KDF_SALT_LEN],
    profile: KdfProfile,
    max_kdf_mem_kib: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, ApateError> {
    if passphrase_utf8.len() > MAX_PASSPHRASE_BYTES {
        return Err(ApateError::resource_limit(
            "passphrase_too_long",
            "passphrase exceeds maximum byte length",
            Some(passphrase_utf8.len() as u64),
        ));
    }
    let m_cost = profile.m_cost_kib();
    if m_cost > max_kdf_mem_kib {
        return Err(ApateError::resource_limit(
            "kdf_mem_budget_exceeded",
            "required KDF memory exceeds caller budget",
            Some(m_cost as u64),
        ));
    }

    // Acquire process-global KDF slot BEFORE allocating Argon2id working memory.
    let _kdf_guard = GlobalKdfGuard::try_acquire()?;

    let params = Params::new(m_cost, profile.t_cost(), profile.p_cost(), Some(KEY_LEN))
        .map_err(|_| ApateError::corrupt("invalid_argon2_params", "invalid Argon2id parameters"))?;
    let block_count = params.block_count();

    let mut blocks: Vec<Block> = Vec::new();
    blocks.try_reserve_exact(block_count).map_err(|_| {
        ApateError::resource_limit(
            "kdf_memory_allocation_failed",
            "failed to allocate Argon2id working memory",
            Some(m_cost as u64),
        )
    })?;
    blocks.resize(block_count, Block::default());
    let mut blocks = Zeroizing::new(blocks);

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut raw_key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into_with_memory(passphrase_utf8, kdf_salt, &mut *raw_key, &mut **blocks)
        .map_err(|_| ApateError::io("argon2_execution_failed", "Argon2id key derivation failed"))?;

    Ok(raw_key)
}

/// Derives `kek_pass[32] = HKDF-SHA256(ikm = argon2_raw_key, salt = snapshot_id, info = "apate-v2/slot/passphrase-wrap/v1")`.
pub fn derive_passphrase_kek(
    argon2_raw_key: &[u8; KEY_LEN],
    snapshot_id: &[u8; SNAPSHOT_ID_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, ApateError> {
    let hk = Hkdf::<Sha256>::new(Some(snapshot_id), argon2_raw_key);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(DOMAIN_HKDF_PASSPHRASE_WRAP, &mut *kek)
        .map_err(|_| ApateError::io("hkdf_expand_failed", "HKDF expand failed"))?;
    Ok(kek)
}

/// Derives `kek_rec[32] = HKDF-SHA256(ikm = recovery_key, salt = snapshot_id, info = "apate-v2/slot/recovery-wrap/v1")`.
pub fn derive_recovery_kek(
    recovery_key: &[u8; KEY_LEN],
    snapshot_id: &[u8; SNAPSHOT_ID_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, ApateError> {
    let hk = Hkdf::<Sha256>::new(Some(snapshot_id), recovery_key);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(DOMAIN_HKDF_RECOVERY_WRAP, &mut *kek)
        .map_err(|_| ApateError::io("hkdf_expand_failed", "HKDF expand failed"))?;
    Ok(kek)
}

/// Derives `manifest_key[32] = HKDF-SHA256(ikm = dek, salt = snapshot_id, info = "apate-v2/subkey/manifest/v1")`.
pub fn derive_manifest_key(
    dek: &[u8; KEY_LEN],
    snapshot_id: &[u8; SNAPSHOT_ID_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, ApateError> {
    let hk = Hkdf::<Sha256>::new(Some(snapshot_id), dek);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(DOMAIN_HKDF_MANIFEST_SUBKEY, &mut *key)
        .map_err(|_| ApateError::io("hkdf_expand_failed", "HKDF expand failed"))?;
    Ok(key)
}

/// Per-object stream encryption context `(object_key[32], object_nonce_prefix[16])`.
pub(crate) struct ObjectStreamContext {
    pub object_key: Zeroizing<[u8; KEY_LEN]>,
    pub nonce_prefix: Zeroizing<[u8; OBJECT_NONCE_PREFIX_LEN]>,
}

impl Clone for ObjectStreamContext {
    fn clone(&self) -> Self {
        Self {
            object_key: Zeroizing::new(*self.object_key),
            nonce_prefix: Zeroizing::new(*self.nonce_prefix),
        }
    }
}

/// Derives per-object stream context (`object_key[32] || object_nonce_prefix[16]`) using
/// `HKDF-SHA256(ikm = dek, salt = snapshot_id, info = b"apate-v2/subkey/object/v1" || u64_le(object_id), L = 48)`.
pub(crate) fn derive_object_stream_context(
    dek: &[u8; KEY_LEN],
    snapshot_id: &[u8; SNAPSHOT_ID_LEN],
    object_id: u64,
) -> Result<ObjectStreamContext, ApateError> {
    let mut info = [0u8; 25 + 8];
    debug_assert_eq!(DOMAIN_HKDF_OBJECT_SUBKEY_PREFIX.len(), 25);
    info[..25].copy_from_slice(DOMAIN_HKDF_OBJECT_SUBKEY_PREFIX);
    info[25..33].copy_from_slice(&object_id.to_le_bytes());

    let hk = Hkdf::<Sha256>::new(Some(snapshot_id), dek);
    let mut okm = Zeroizing::new([0u8; OBJECT_STREAM_OKM_LEN]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| ApateError::io("hkdf_expand_failed", "object HKDF expand failed"))?;

    let mut object_key = Zeroizing::new([0u8; KEY_LEN]);
    object_key.copy_from_slice(&okm[..KEY_LEN]);
    let mut nonce_prefix = Zeroizing::new([0u8; OBJECT_NONCE_PREFIX_LEN]);
    nonce_prefix.copy_from_slice(&okm[KEY_LEN..OBJECT_STREAM_OKM_LEN]);

    Ok(ObjectStreamContext {
        object_key,
        nonce_prefix,
    })
}
