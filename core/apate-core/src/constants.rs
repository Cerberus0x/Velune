//! Exact normative constants for Apate Safe V2 (`0.1-candidate`, NOT FROZEN).
//!
//! All values strictly mirror `spec/safe-v2-candidate/SPEC.md` and `INTERFACES.md`.

/// Candidate magic bytes for standalone `.apate` container (8 bytes, NOT FROZEN).
pub const SAFE_V2_MAGIC: [u8; 8] = *b"APATEV2\x00";

/// Candidate format major version (`0` explicitly marks pre-freeze candidate series).
pub const FORMAT_MAJOR: u16 = 0;

/// Candidate format minor version (`1` corresponds to `0.1-candidate`).
pub const FORMAT_MINOR: u16 = 1;

/// Cipher suite ID `1`: `XChaCha20-Poly1305 + HKDF-SHA256`.
pub const CIPHER_SUITE_XCHACHA20_POLY1305_HKDF_SHA256: u16 = 1;

/// Bitmask of `required_features` supported by `0.1-candidate`.
pub const SUPPORTED_REQUIRED_FEATURES: u64 = 0;

/// Fixed Public Header length in bytes.
pub const FIXED_HEADER_LEN: usize = 128;

/// Length of authenticated fixed-header prefix before `header_sha256`.
pub const FIXED_HEADER_BODY_LEN: usize = 96;

/// Slot type identifier: Passphrase slot.
pub const SLOT_TYPE_PASSPHRASE: u8 = 1;

/// Slot type identifier: Independent Recovery Key slot.
pub const SLOT_TYPE_RECOVERY: u8 = 2;

/// Fixed byte length of Slot type 1 (Passphrase).
pub const PASSPHRASE_SLOT_LEN: usize = 108;

/// Fixed byte length of Slot type 2 (Recovery Key).
pub const RECOVERY_SLOT_LEN: usize = 80;

/// Exact `header_total_len` when `slot_count == 1`.
pub const HEADER_TOTAL_LEN_1_SLOT: u32 = (FIXED_HEADER_LEN + PASSPHRASE_SLOT_LEN) as u32; // 236

/// Exact `header_total_len` when `slot_count == 2`.
pub const HEADER_TOTAL_LEN_2_SLOTS: u32 =
    (FIXED_HEADER_LEN + PASSPHRASE_SLOT_LEN + RECOVERY_SLOT_LEN) as u32; // 316

/// Maximum key slots allowed in `0.1-candidate`.
pub const MAX_KEY_SLOTS: u8 = 2;

/// KDF algorithm ID `1`: Argon2id v0x13 (RFC 9106).
pub const KDF_ALG_ARGON2ID: u8 = 1;

/// KDF algorithm ID `2`: HKDF-SHA256 (for Recovery Key slot).
pub const KDF_ALG_HKDF_SHA256: u8 = 2;

/// KDF profile ID `1`: Standard (`m=65_536 KiB, t=3, p=1`).
pub const KDF_PROFILE_STANDARD_ID: u8 = 1;
pub const KDF_STANDARD_M_COST_KIB: u32 = 65_536;
pub const KDF_STANDARD_T_COST: u32 = 3;
pub const KDF_STANDARD_P_COST: u32 = 1;

/// KDF profile ID `2`: LowMemory (`m=19_456 KiB, t=2, p=1`).
pub const KDF_PROFILE_LOW_MEMORY_ID: u8 = 2;
pub const KDF_LOW_MEMORY_M_COST_KIB: u32 = 19_456;
pub const KDF_LOW_MEMORY_T_COST: u32 = 2;
pub const KDF_LOW_MEMORY_P_COST: u32 = 1;

/// Length of XChaCha20-Poly1305 nonce in bytes.
pub const AEAD_NONCE_LEN: usize = 24;

/// Length of Poly1305 authentication tag in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Length of DEK and symmetric subkeys in bytes.
pub const KEY_LEN: usize = 32;

/// Length of snapshot_id and KDF salt in bytes.
pub const SNAPSHOT_ID_LEN: usize = 16;
pub const KDF_SALT_LEN: usize = 16;

/// Length of wrapped DEK ciphertext (`32 B DEK + 16 B tag`).
pub const WRAPPED_DEK_LEN: usize = KEY_LEN + AEAD_TAG_LEN; // 48

/// Length of per-object HKDF OKM (`32 B object_key + 16 B object_nonce_prefix`).
pub const OBJECT_STREAM_OKM_LEN: usize = 48;
pub const OBJECT_NONCE_PREFIX_LEN: usize = 16;

/// Manifest binary magic (`b"APMF"`).
pub const MANIFEST_MAGIC: [u8; 4] = *b"APMF";
pub const MANIFEST_VERSION: u16 = 1;
pub const MANIFEST_HEADER_LEN: usize = 48;
pub const MANIFEST_ENTRY_FIXED_LEN: usize = 104;

/// Minimum encrypted manifest length (`24 B nonce + 48 B header + 16 B tag = 88 B`).
pub const MANIFEST_MIN_CIPHERTEXT_LEN: u64 =
    (AEAD_NONCE_LEN + MANIFEST_HEADER_LEN + AEAD_TAG_LEN) as u64; // 88

/// Manifest entry kind values.
pub const ENTRY_KIND_DIR: u8 = 1;
pub const ENTRY_KIND_FILE: u8 = 2;
pub const ENTRY_KIND_THUMBNAIL: u8 = 3;

/// Manifest entry flag bits.
pub const ENTRY_FLAG_HAS_MTIME: u8 = 0x01;
pub const ENTRY_FLAG_HAS_CAPTURE_TIME: u8 = 0x02;
pub const ENTRY_FLAGS_SUPPORTED_MASK: u8 = ENTRY_FLAG_HAS_MTIME | ENTRY_FLAG_HAS_CAPTURE_TIME;

/// SHA-256 of empty byte slice `b""`.
pub const EMPTY_SHA256: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// Domain separation strings (`SPEC.md §5`, exact ASCII bytes, no trailing NUL).
pub const DOMAIN_HKDF_PASSPHRASE_WRAP: &[u8] = b"apate-v2/slot/passphrase-wrap/v1";
pub const DOMAIN_HKDF_RECOVERY_WRAP: &[u8] = b"apate-v2/slot/recovery-wrap/v1";
pub const DOMAIN_HKDF_MANIFEST_SUBKEY: &[u8] = b"apate-v2/subkey/manifest/v1";
pub const DOMAIN_HKDF_OBJECT_SUBKEY_PREFIX: &[u8] = b"apate-v2/subkey/object/v1";
pub const DOMAIN_RECOVERY_KEY_CHECKSUM: &[u8] = b"apate-v2/recovery-key-checksum/v1";
pub const DOMAIN_AAD_SLOT: &[u8] = b"apate-v2/aad/slot/v1";
pub const DOMAIN_AAD_MANIFEST: &[u8] = b"apate-v2/aad/manifest/v1";
pub const DOMAIN_AAD_CHUNK: &[u8] = b"apate-v2/aad/chunk/v1";

/// AAD fixed byte lengths.
pub const SLOT_AAD_PASSPHRASE_LEN: usize = 176;
pub const SLOT_AAD_RECOVERY_LEN: usize = 148;
pub const MANIFEST_AAD_LEN: usize = 64;
pub const CHUNK_AAD_LEN: usize = 84;

/// Candidate 16-byte MP4 top-level `uuid` identifier (`0.1-candidate`, NOT FROZEN).
/// `41504154-4556-4230-8001-617061746532`
pub const APATE_V2_CANDIDATE_UUID: [u8; 16] = [
    0x41, 0x50, 0x41, 0x54, 0x45, 0x56, 0x42, 0x30, 0x80, 0x01, 0x61, 0x70, 0x61, 0x74, 0x65, 0x32,
];

/// Legacy V1 max mask length bound (`docs/formats.md`).
pub const LEGACY_V1_MAX_MASK_LEN: i32 = 306_783_378;

/// Recovery key Crockford Base32 alphabet (32 characters, excluding I, L, O, U).
pub const RECOVERY_KEY_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const RECOVERY_KEY_PREFIX: &str = "APV2";
pub const RECOVERY_KEY_FORMATTED_LEN: usize = 74;

/// Hard normative caps (`SPEC.md §10.2` and `INTERFACES.md §3.2`).
pub const MAX_HEADER_BYTES: u32 = 65_536;
pub const MAX_PASSPHRASE_BYTES: usize = 4_096;
pub const MAX_KDF_MEM_KIB: u32 = 65_536;
pub const DEFAULT_RESTRICTED_KDF_MEM_KIB: u32 = 32_768;
pub const MAX_CONCURRENT_KDF: usize = 1;
pub const DEFAULT_CHUNK_SIZE: u32 = 65_536;
pub const MIN_CHUNK_SIZE: u32 = 16_384;
pub const MAX_CHUNK_SIZE: u32 = 4_194_304;
pub const DEFAULT_RESTRICTED_CHUNK_SIZE: u32 = 262_144;
pub const MAX_MANIFEST_CIPHERTEXT_BYTES: u64 = 67_108_864; // 64 MiB
pub const DEFAULT_RESTRICTED_MANIFEST_BYTES: u64 = 16_777_216; // 16 MiB
pub const MAX_MANIFEST_ENTRIES: u32 = 1_000_000;
pub const DEFAULT_RESTRICTED_MANIFEST_ENTRIES: u32 = 100_000;
pub const MAX_DIR_DEPTH: u16 = 64;
pub const MAX_ENTRY_NAME_BYTES: usize = 255;
pub const MAX_MIME_BYTES: usize = 127;
pub const MAX_REL_PATH_BYTES: usize = 4_096;
pub const MAX_THUMBNAIL_BYTES: u32 = 4_194_304; // 4 MiB
pub const DEFAULT_RESTRICTED_THUMBNAIL_BYTES: u32 = 1_048_576; // 1 MiB
pub const MAX_CHUNKS_PER_OBJECT: u64 = 16_777_216; // 2^24
pub const MAX_ARCHIVE_TOTAL_LEN: u64 = 1_099_511_627_776; // 1 TiB
pub const MAX_MP4_TOP_LEVEL_BOXES_HARD: u32 = 262_144;
pub const DEFAULT_MP4_TOP_LEVEL_BOXES: u32 = 65_536;
pub const MAX_OBJECT_KEY_CACHE_ENTRIES: usize = 256;
pub const DEFAULT_OBJECT_KEY_CACHE_ENTRIES: usize = 64;
pub const DEFAULT_RESTRICTED_OBJECT_KEY_CACHE_ENTRIES: usize = 16;
pub const MAX_SINGLE_READ_AT_BYTES_HARD: u64 = 16_777_216; // 16 MiB
pub const DEFAULT_SINGLE_READ_AT_BYTES: u64 = 4_194_304; // 4 MiB
pub const DEFAULT_RESTRICTED_SINGLE_READ_AT_BYTES: u64 = 1_048_576; // 1 MiB
pub const MAX_LIST_PAGE_LIMIT: u32 = 1_000;
