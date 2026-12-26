//! Randomness source with strict physical separation between production OS CSPRNG
//! and opt-in deterministic test vector materials (`P1-06-R1-card.md` §3 item 3).

use zeroize::Zeroizing;

use crate::constants::*;
use crate::error::ApateError;

/// Cryptographic materials required to create a single Safe V2 snapshot.
pub(crate) struct SnapshotCryptoMaterials {
    pub snapshot_id: [u8; SNAPSHOT_ID_LEN],
    pub dek: Zeroizing<[u8; KEY_LEN]>,
    pub kdf_salt: [u8; KDF_SALT_LEN],
    pub wrap_nonce_pass: [u8; AEAD_NONCE_LEN],
    pub wrap_nonce_rec: Option<[u8; AEAD_NONCE_LEN]>,
    pub manifest_nonce: [u8; AEAD_NONCE_LEN],
    pub recovery_key: Option<Zeroizing<[u8; KEY_LEN]>>,
    pub required_features: u64,
    pub optional_features: u64,
}

/// Fills `buf` from the OS CSPRNG (`getrandom`), guaranteeing non-zero output.
pub(crate) fn fill_os_random_nonzero(buf: &mut [u8]) -> Result<(), ApateError> {
    // Reject all-zero random output (which would violate SPEC non-zero invariants).
    for _ in 0..8 {
        getrandom::getrandom(buf).map_err(|_| {
            ApateError::io(
                "csprng_unavailable",
                "operating system CSPRNG failed to produce random bytes",
            )
        })?;
        if buf.iter().any(|&b| b != 0) {
            return Ok(());
        }
    }
    Err(ApateError::io(
        "csprng_zero_output",
        "operating system CSPRNG produced all-zero bytes",
    ))
}

/// Generates fresh random 32-byte key from OS CSPRNG.
pub fn generate_os_random_key_32() -> Result<Zeroizing<[u8; KEY_LEN]>, ApateError> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    fill_os_random_nonzero(&mut *key)?;
    Ok(key)
}

/// Generates fresh production snapshot cryptographic materials exclusively from OS CSPRNG.
pub(crate) fn generate_production_materials(
    enable_recovery_key: bool,
) -> Result<SnapshotCryptoMaterials, ApateError> {
    let mut snapshot_id = [0u8; SNAPSHOT_ID_LEN];
    fill_os_random_nonzero(&mut snapshot_id)?;

    let dek = generate_os_random_key_32()?;

    let mut kdf_salt = [0u8; KDF_SALT_LEN];
    fill_os_random_nonzero(&mut kdf_salt)?;

    let mut wrap_nonce_pass = [0u8; AEAD_NONCE_LEN];
    fill_os_random_nonzero(&mut wrap_nonce_pass)?;

    let mut manifest_nonce = [0u8; AEAD_NONCE_LEN];
    fill_os_random_nonzero(&mut manifest_nonce)?;

    let (wrap_nonce_rec, recovery_key) = if enable_recovery_key {
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        fill_os_random_nonzero(&mut nonce)?;
        let rk = generate_os_random_key_32()?;
        (Some(nonce), Some(rk))
    } else {
        (None, None)
    };

    Ok(SnapshotCryptoMaterials {
        snapshot_id,
        dek,
        kdf_salt,
        wrap_nonce_pass,
        wrap_nonce_rec,
        manifest_nonce,
        recovery_key,
        required_features: SUPPORTED_REQUIRED_FEATURES,
        optional_features: 0,
    })
}

/// Deterministic cryptographic materials strictly gated behind `test` or `test-deterministic-rng`.
/// NEVER compiled into default production builds or `apate-cli`.
#[cfg(any(test, feature = "test-deterministic-rng"))]
#[derive(Debug, Clone)]
pub struct DeterministicCryptoMaterials {
    pub snapshot_id: [u8; SNAPSHOT_ID_LEN],
    pub dek: [u8; KEY_LEN],
    pub kdf_salt: [u8; KDF_SALT_LEN],
    pub wrap_nonce_pass: [u8; AEAD_NONCE_LEN],
    pub wrap_nonce_rec: Option<[u8; AEAD_NONCE_LEN]>,
    pub manifest_nonce: [u8; AEAD_NONCE_LEN],
    pub recovery_key: Option<[u8; KEY_LEN]>,
    pub required_features: u64,
    pub optional_features: u64,
}

#[cfg(any(test, feature = "test-deterministic-rng"))]
impl DeterministicCryptoMaterials {
    /// Fixed non-zero test vector template `A` from `VECTOR-PLAN.md §1.1`.
    pub fn vector_plan_template_a(with_recovery: bool) -> Self {
        let mut dek = [0u8; 32];
        for (i, b) in dek.iter_mut().enumerate() {
            *b = 0xA0u8.wrapping_add(i as u8);
        }
        let mut wrap_nonce_pass = [0u8; 24];
        for (i, b) in wrap_nonce_pass.iter_mut().enumerate() {
            *b = 0x21u8.wrapping_add(i as u8);
        }
        let mut wrap_nonce_rec = [0u8; 24];
        for (i, b) in wrap_nonce_rec.iter_mut().enumerate() {
            *b = 0x41u8.wrapping_add(i as u8);
        }
        let mut manifest_nonce = [0u8; 24];
        for (i, b) in manifest_nonce.iter_mut().enumerate() {
            *b = 0x61u8.wrapping_add(i as u8);
        }
        let mut recovery_key = [0u8; 32];
        for (i, b) in recovery_key.iter_mut().enumerate() {
            *b = i as u8;
        }
        Self {
            snapshot_id: [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
                0x0F, 0x10,
            ],
            dek,
            kdf_salt: [0x11; 16],
            wrap_nonce_pass,
            wrap_nonce_rec: if with_recovery {
                Some(wrap_nonce_rec)
            } else {
                None
            },
            manifest_nonce,
            recovery_key: if with_recovery {
                Some(recovery_key)
            } else {
                None
            },
            required_features: 0,
            optional_features: 0,
        }
    }

    pub(crate) fn into_internal(
        self,
        enable_recovery_key: bool,
    ) -> Result<SnapshotCryptoMaterials, ApateError> {
        if self.snapshot_id.iter().all(|&b| b == 0)
            || self.kdf_salt.iter().all(|&b| b == 0)
            || self.wrap_nonce_pass.iter().all(|&b| b == 0)
            || self.manifest_nonce.iter().all(|&b| b == 0)
        {
            return Err(ApateError::invalid_argument(
                "deterministic_material_all_zero",
                "deterministic test material must not be all-zero",
            ));
        }
        let (wrap_nonce_rec, recovery_key) = if enable_recovery_key {
            let wn = self.wrap_nonce_rec.ok_or_else(|| {
                ApateError::invalid_argument(
                    "missing_recovery_wrap_nonce",
                    "recovery slot requires wrap_nonce_rec",
                )
            })?;
            if wn.iter().all(|&b| b == 0) {
                return Err(ApateError::invalid_argument(
                    "recovery_wrap_nonce_all_zero",
                    "recovery wrap nonce must not be all-zero",
                ));
            }
            let rk = self.recovery_key.ok_or_else(|| {
                ApateError::invalid_argument(
                    "missing_recovery_key",
                    "recovery slot requires deterministic recovery_key",
                )
            })?;
            (Some(wn), Some(Zeroizing::new(rk)))
        } else {
            (None, None)
        };
        Ok(SnapshotCryptoMaterials {
            snapshot_id: self.snapshot_id,
            dek: Zeroizing::new(self.dek),
            kdf_salt: self.kdf_salt,
            wrap_nonce_pass: self.wrap_nonce_pass,
            wrap_nonce_rec,
            manifest_nonce: self.manifest_nonce,
            recovery_key,
            required_features: self.required_features,
            optional_features: self.optional_features,
        })
    }
}

/// SplitMix64 deterministic synthetic plaintext stream (`VECTOR-PLAN.md §1.1`).
/// Strictly non-cryptographic and gated behind `test` or `test-deterministic-rng`.
#[cfg(any(test, feature = "test-deterministic-rng"))]
pub fn synth_stream(seed_u64: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed_u64;
    while out.len() < len {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let word = z ^ (z >> 31);
        let bytes = word.to_le_bytes();
        let rem = len - out.len();
        out.extend_from_slice(&bytes[..rem.min(8)]);
    }
    out
}
