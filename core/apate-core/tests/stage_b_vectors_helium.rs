//! Independent Stage B candidate vector generator and verifier (Gemini Helium Extra).
//!
//! Run with:
//! `cargo test -p apate-core --features test-deterministic-rng --test stage_b_vectors_helium`
//!
//! IMPORTANT:
//! - All fixed cryptographic materials (`DeterministicCryptoMaterials::vector_plan_template_a`)
//!   are strictly for `0.1-candidate` Stage B test vectors (NOT FROZEN).
//! - Production builds and `apate-cli` physically disable `test-deterministic-rng`.

#![cfg(feature = "test-deterministic-rng")]
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use apate_core::constants::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, CIPHER_SUITE_XCHACHA20_POLY1305_HKDF_SHA256, DEFAULT_CHUNK_SIZE,
    DOMAIN_AAD_CHUNK, DOMAIN_AAD_MANIFEST, DOMAIN_AAD_SLOT, DOMAIN_HKDF_OBJECT_SUBKEY_PREFIX,
    EMPTY_SHA256, ENTRY_KIND_FILE, FIXED_HEADER_BODY_LEN, FORMAT_MAJOR, FORMAT_MINOR,
    HEADER_TOTAL_LEN_1_SLOT, KDF_ALG_ARGON2ID, MANIFEST_ENTRY_FIXED_LEN, MANIFEST_HEADER_LEN,
    MANIFEST_MAGIC, MANIFEST_VERSION, OBJECT_NONCE_PREFIX_LEN, OBJECT_STREAM_OKM_LEN,
    PASSPHRASE_SLOT_LEN, SAFE_V2_MAGIC, SLOT_AAD_PASSPHRASE_LEN, SLOT_TYPE_PASSPHRASE,
};
use apate_core::{
    chunk_cipher_offset, chunk_plain_len_and_final, create_with_deterministic_materials,
    derive_argon2id_raw_key, derive_manifest_key, derive_passphrase_kek, derive_recovery_kek,
    export, format_recovery_key, inspect, list, lock, object_chunk_count, object_encoded_len,
    plan_create, plan_export, read_at, synth_stream, unlock, verify_all, ApateErrorCode,
    AppearanceSpec, Budget, CancelToken, CleanupReport, CreateCredentials, CreateOptions,
    DeterministicCryptoMaterials, EntityIdentity, ExportFileWriter, ExportPolicy, ExportSelection,
    ExportTargetSink, InspectMode, InspectResult, KdfProfile, ListQuery, MemoryArchiveSink,
    MemoryDataSource, MemorySource, NoopProgress, RandomReadAt, SourceInput, SourceInputKind,
    TargetCapabilities, TargetFsProfile, UnlockCredential, VerificationStatus, VerifyStatus,
};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const TEST_PASSPHRASE: &[u8] = b"apate-v2-test-passphrase";
const TV_S01_01_CREATED_MS: i64 = 1_766_448_000_000;
const TV_S02_BASE_SEED: u64 = 0x4150_4154_4556_3201;
const TV_D01_01_LENGTHS: [usize; 7] = [0, 1, 65_535, 65_536, 65_537, 131_072, 131_073];
const TV_D01_01_SEED_BASE: u64 = 0x4150_4154_4430_3101;
const TV_D01_02_OBJ1_SEED: u64 = 0x4150_4154_4430_3201;
const TV_D01_02_OBJ2_SEED: u64 = 0x4150_4154_4430_3202;
const TV_D01_02_OBJ3_SEED: u64 = 0x4150_4154_4430_3203;
const TV_D01_03_OBJ2_SEED: u64 = 0x4150_4154_4430_3302;
const TV_D01_03_OBJ3_SEED: u64 = 0x4150_4154_4430_3303;

const STAGE_B_OUT_DIR_ENV: &str = "APATE_STAGE_B_OUT_DIR";
const SAMPLES_SUBDIR: &str = "stage-b-samples";
const SUMMARY_JSON_FILE: &str = "stage-b-vectors-helium.json";

struct StageBOutDir {
    base_dir: PathBuf,
    cleanup_on_drop: bool,
}

impl StageBOutDir {
    fn from_env_or_temp() -> Self {
        if let Some(dir) = std::env::var_os(STAGE_B_OUT_DIR_ENV).filter(|v| !v.is_empty()) {
            Self {
                base_dir: PathBuf::from(dir),
                cleanup_on_drop: false,
            }
        } else {
            Self {
                base_dir: std::env::temp_dir().join(format!("apate-stage-b-{}", std::process::id())),
                cleanup_on_drop: true,
            }
        }
    }

    fn samples_dir(&self) -> PathBuf {
        self.base_dir.join(SAMPLES_SUBDIR)
    }

    fn summary_json_path(&self) -> PathBuf {
        self.base_dir.join(SUMMARY_JSON_FILE)
    }
}

impl Drop for StageBOutDir {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = fs::remove_dir_all(&self.base_dir);
        }
    }
}

/// Global KDF serialization mutex (`apate-core` enforces `max_concurrent_kdf = 1`).
static TEST_KDF_MUTEX: Mutex<()> = Mutex::new(());

fn with_kdf_lock<R>(f: impl FnOnce() -> R) -> R {
    let _g = TEST_KDF_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d: [u8; 32] = Sha256::digest(bytes).into();
    hex_encode(&d)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn current_rss_bytes() -> Option<u64> {
    let pid = std::process::id().to_string();
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let kib: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    Some(kib.saturating_mul(1024))
}

/// Counting `RandomReadAt` wrapper to verify exact underlying read call counts and bytes.
struct CountingSource {
    inner: Arc<dyn RandomReadAt>,
    read_calls: AtomicU64,
    bytes_read: AtomicU64,
}

impl CountingSource {
    fn new(inner: Arc<dyn RandomReadAt>) -> Self {
        Self {
            inner,
            read_calls: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
        }
    }

    fn reset(&self) {
        self.read_calls.store(0, Ordering::SeqCst);
        self.bytes_read.store(0, Ordering::SeqCst);
    }

    fn read_calls(&self) -> u64 {
        self.read_calls.load(Ordering::SeqCst)
    }

    fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::SeqCst)
    }
}

impl RandomReadAt for CountingSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn can_seek(&self) -> bool {
        self.inner.can_seek()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), apate_core::ApateError> {
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        self.bytes_read.fetch_add(buf.len() as u64, Ordering::SeqCst);
        self.inner.read_exact_at(offset, buf)
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        self.inner.entity_id()
    }
}

/// In-memory export sink that tracks committed files and aborted writers (zero leakage).
struct TrackingExportWriter {
    rel_path: String,
    buf: Vec<u8>,
    committed: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    aborted: Arc<AtomicU64>,
}

impl ExportFileWriter for TrackingExportWriter {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), apate_core::ApateError> {
        self.buf.extend_from_slice(buf);
        Ok(())
    }

    fn commit(self: Box<Self>) -> Result<(), apate_core::ApateError> {
        self.committed
            .lock()
            .unwrap()
            .insert(self.rel_path, self.buf);
        Ok(())
    }

    fn abort_and_cleanup(mut self: Box<Self>) -> CleanupReport {
        self.buf.clear();
        self.aborted.fetch_add(1, Ordering::SeqCst);
        CleanupReport::deleted()
    }
}

struct TrackingExportSink {
    dirs: Vec<String>,
    committed: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    aborted: Arc<AtomicU64>,
}

impl TrackingExportSink {
    fn new() -> Self {
        Self {
            dirs: Vec::new(),
            committed: Arc::new(Mutex::new(HashMap::new())),
            aborted: Arc::new(AtomicU64::new(0)),
        }
    }

    fn committed_count(&self) -> usize {
        self.committed.lock().unwrap().len()
    }
}

impl ExportTargetSink for TrackingExportSink {
    fn exists(&self, target_rel_path: &str) -> Result<bool, apate_core::ApateError> {
        Ok(self.committed.lock().unwrap().contains_key(target_rel_path)
            || self.dirs.iter().any(|d| d == target_rel_path))
    }

    fn create_dir(&mut self, target_rel_path: &str) -> Result<(), apate_core::ApateError> {
        self.dirs.push(target_rel_path.to_owned());
        Ok(())
    }

    fn begin_file(
        &mut self,
        target_rel_path: &str,
        _mtime_unix_ms: Option<i64>,
    ) -> Result<Box<dyn ExportFileWriter>, apate_core::ApateError> {
        Ok(Box::new(TrackingExportWriter {
            rel_path: target_rel_path.to_owned(),
            buf: Vec::new(),
            committed: self.committed.clone(),
            aborted: self.aborted.clone(),
        }))
    }
}

/// Sparse virtual container spanning `> 4 GiB` without materializing the sparse pad region.
struct SparseWindowReader {
    total_len: u64,
    windows: Vec<(u64, Vec<u8>)>,
}

impl SparseWindowReader {
    fn new(total_len: u64, windows: Vec<(u64, Vec<u8>)>) -> Self {
        Self { total_len, windows }
    }
}

impl RandomReadAt for SparseWindowReader {
    fn len(&self) -> u64 {
        self.total_len
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), apate_core::ApateError> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| apate_core::ApateError::out_of_bounds("sparse_overflow", "overflow"))?;
        if end > self.total_len {
            return Err(apate_core::ApateError::corrupt(
                "sparse_eof",
                "read beyond virtual archive length",
            ));
        }
        for (win_start, win_bytes) in &self.windows {
            let win_end = win_start.checked_add(win_bytes.len() as u64).unwrap();
            if offset >= *win_start && end <= win_end {
                let rel_start = (offset - *win_start) as usize;
                let rel_end = (end - *win_start) as usize;
                buf.copy_from_slice(&win_bytes[rel_start..rel_end]);
                return Ok(());
            }
        }
        Err(apate_core::ApateError::io(
            "sparse_hole_unmapped",
            "attempted to read unmapped sparse pad hole",
        ))
    }
}

/// Simulates a buggy 32-bit reader that wraps byte addresses at or past `2^32` modulo `2^32`.
struct Wrapping32BitReader {
    inner: Arc<SparseWindowReader>,
}

impl RandomReadAt for Wrapping32BitReader {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), apate_core::ApateError> {
        let two_pow_32 = 1u64 << 32;
        let end = offset.saturating_add(buf.len() as u64);
        if offset >= two_pow_32 || end > two_pow_32 {
            // Preserve valid prefix below 2^32 (if any), then simulate wrap-to-0 for >= 2^32.
            let prefix_len = if offset < two_pow_32 {
                (two_pow_32 - offset) as usize
            } else {
                0
            };
            if prefix_len > 0 {
                self.inner.read_exact_at(offset, &mut buf[..prefix_len])?;
            }
            for (i, b) in buf[prefix_len..].iter_mut().enumerate() {
                let wrapped = (offset.wrapping_add((prefix_len + i) as u64) as u32) as u64;
                *b = (wrapped & 0xFF) as u8;
            }
            return Ok(());
        }
        self.inner.read_exact_at(offset, buf)
    }
}

fn recompute_header_sha256(bytes: &mut [u8]) {
    let header_total_len = u32::from_le_bytes(bytes[52..56].try_into().unwrap()) as usize;
    let mut hasher = Sha256::new();
    hasher.update(&bytes[0..96]);
    hasher.update(&bytes[128..header_total_len]);
    let digest: [u8; 32] = hasher.finalize().into();
    bytes[96..128].copy_from_slice(&digest);
}

fn build_archive_deterministic(
    sources: &[SourceInput],
    kdf_profile: KdfProfile,
    enable_recovery: bool,
    created_unix_ms: i64,
) -> (Vec<u8>, apate_core::CreateResult, f64) {
    let options = CreateOptions {
        chunk_size: DEFAULT_CHUNK_SIZE,
        enable_recovery_key: enable_recovery,
        kdf_profile,
        created_unix_ms,
    };
    let budget = Budget::standard();
    let cancel = CancelToken::new();
    let caps = TargetCapabilities {
        target_entity_id: None,
        supports_readback: true,
    };
    let mats = DeterministicCryptoMaterials::vector_plan_template_a(enable_recovery);
    let creds = CreateCredentials {
        passphrase: Zeroizing::new(TEST_PASSPHRASE.to_vec()),
        kdf_profile,
        enable_recovery_key: enable_recovery,
    };
    let mut sink = MemoryArchiveSink::new(true);
    let mut progress = NoopProgress;
    let t0 = Instant::now();
    let plan = plan_create(
        sources,
        &AppearanceSpec::StandaloneApate,
        &caps,
        &options,
        &budget,
        &cancel,
    )
    .expect("plan_create failed");
    let res = create_with_deterministic_materials(
        &plan,
        &creds,
        &AppearanceSpec::StandaloneApate,
        mats,
        &mut sink,
        &mut progress,
        &cancel,
    )
    .expect("create_with_deterministic_materials failed");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(res.verification_status, VerificationStatus::VerifiedAll);
    assert_eq!(res.archive_total_len, sink.data().len() as u64);
    (sink.into_bytes(), res, elapsed_ms)
}

fn build_tv_s01_01() -> (Vec<u8>, apate_core::CreateResult, f64) {
    let sources = vec![SourceInput {
        rel_path: "hello.txt".to_owned(),
        kind: SourceInputKind::File {
            data: Arc::new(MemoryDataSource::new(b"Hello, Apate!".to_vec())),
            mime: Some("text/plain".to_owned()),
            mtime_unix_ms: Some(TV_S01_01_CREATED_MS),
            capture_unix_ms: None,
            thumbnail: None,
        },
        entity_id: None,
    }];
    build_archive_deterministic(&sources, KdfProfile::Standard, true, TV_S01_01_CREATED_MS)
}

fn build_tv_s02_base_2chunk() -> (Vec<u8>, Vec<u8>, f64) {
    let plain = synth_stream(TV_S02_BASE_SEED, 131_072);
    let sources = vec![SourceInput {
        rel_path: "two_chunks.bin".to_owned(),
        kind: SourceInputKind::File {
            data: Arc::new(MemoryDataSource::new(plain.clone())),
            mime: None,
            mtime_unix_ms: None,
            capture_unix_ms: None,
            thumbnail: None,
        },
        entity_id: None,
    }];
    let (bytes, _res, ms) = build_archive_deterministic(&sources, KdfProfile::LowMemory, false, 0);
    (bytes, plain, ms)
}

fn build_tv_s03_01() -> (Vec<u8>, f64) {
    let sources = vec![
        SourceInput {
            rel_path: "empty_dir".to_owned(),
            kind: SourceInputKind::Dir,
            entity_id: None,
        },
        SourceInput {
            rel_path: "empty.bin".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(Vec::new())),
                mime: None,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        },
    ];
    let (bytes, _res, ms) = build_archive_deterministic(&sources, KdfProfile::LowMemory, false, 0);
    (bytes, ms)
}

fn build_tv_d01_01() -> (Vec<u8>, Vec<Vec<u8>>, f64) {
    let mut plains = Vec::with_capacity(TV_D01_01_LENGTHS.len());
    let mut sources = Vec::with_capacity(TV_D01_01_LENGTHS.len());
    for (i, &len) in TV_D01_01_LENGTHS.iter().enumerate() {
        let data = synth_stream(TV_D01_01_SEED_BASE + i as u64, len);
        plains.push(data.clone());
        sources.push(SourceInput {
            rel_path: format!("f{}.bin", i + 1),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(data)),
                mime: None,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        });
    }
    let (bytes, _res, ms) = build_archive_deterministic(&sources, KdfProfile::LowMemory, false, 0);
    (bytes, plains, ms)
}

/// Independently constructs the virtual sparse `>4 GiB` container (`TV-D01-03`) directly from
/// `SPEC.md` byte layouts and primitives without touching `apate-core` sealing internals.
fn build_tv_d01_03_sparse_windows() -> (Arc<SparseWindowReader>, Vec<u8>, Vec<u8>, [u8; 32], String, String)
{
    let mats = DeterministicCryptoMaterials::vector_plan_template_a(false);
    let chunk_size = DEFAULT_CHUNK_SIZE;
    let header_total_len = HEADER_TOTAL_LEN_1_SLOT; // 236

    let name_pad = b"sparse_pad.bin"; // 14 B
    let name_a = b"straddle_4gib.bin"; // 17 B
    let name_b = b"after_4gib.bin"; // 14 B

    let pad_plain_len: u64 = 4_293_914_199;
    let pad_encoded_len = object_encoded_len(pad_plain_len, chunk_size).unwrap();
    assert_eq!(pad_encoded_len, 4_294_962_519);

    let plain_a = synth_stream(TV_D01_03_OBJ2_SEED, 8_192);
    let plain_b = synth_stream(TV_D01_03_OBJ3_SEED, 4_096);
    let enc_a = object_encoded_len(plain_a.len() as u64, chunk_size).unwrap();
    let enc_b = object_encoded_len(plain_b.len() as u64, chunk_size).unwrap();
    assert_eq!(enc_a, 8_208);
    assert_eq!(enc_b, 4_112);

    let manifest_plain_len = MANIFEST_HEADER_LEN
        + (MANIFEST_ENTRY_FIXED_LEN + name_pad.len())
        + (MANIFEST_ENTRY_FIXED_LEN + name_a.len())
        + (MANIFEST_ENTRY_FIXED_LEN + name_b.len());
    assert_eq!(manifest_plain_len, 405);
    let manifest_ct_len = (AEAD_NONCE_LEN + manifest_plain_len + AEAD_TAG_LEN) as u64;
    assert_eq!(manifest_ct_len, 445);

    let payload_region_offset = header_total_len as u64 + manifest_ct_len;
    assert_eq!(payload_region_offset, 681);

    let off_pad = payload_region_offset;
    let off_a = off_pad + pad_encoded_len;
    assert_eq!(off_a, 4_294_963_200); // 0xFFFF_F000 (4 GiB - 4096)
    let off_b = off_a + enc_a;
    assert_eq!(off_b, 4_294_971_408); // 0x1_0000_1010 (> 4 GiB)

    let payload_region_len = pad_encoded_len + enc_a + enc_b;
    assert_eq!(payload_region_len, 4_294_974_839);
    let archive_total_len = payload_region_offset + payload_region_len;
    assert_eq!(archive_total_len, 4_294_975_520);

    // Build fixed header body [0..96)
    let mut fixed_body = [0u8; FIXED_HEADER_BODY_LEN];
    fixed_body[0..8].copy_from_slice(&SAFE_V2_MAGIC);
    fixed_body[8..10].copy_from_slice(&FORMAT_MAJOR.to_le_bytes());
    fixed_body[10..12].copy_from_slice(&FORMAT_MINOR.to_le_bytes());
    fixed_body[12..14].copy_from_slice(&CIPHER_SUITE_XCHACHA20_POLY1305_HKDF_SHA256.to_le_bytes());
    fixed_body[14] = 1; // slot_count
    fixed_body[15] = 0; // reserved_flags
    fixed_body[16..24].copy_from_slice(&0u64.to_le_bytes()); // required_features
    fixed_body[24..32].copy_from_slice(&0u64.to_le_bytes()); // optional_features
    fixed_body[32..48].copy_from_slice(&mats.snapshot_id);
    fixed_body[48..52].copy_from_slice(&chunk_size.to_le_bytes());
    fixed_body[52..56].copy_from_slice(&header_total_len.to_le_bytes());
    fixed_body[56..64].copy_from_slice(&(header_total_len as u64).to_le_bytes());
    fixed_body[64..72].copy_from_slice(&manifest_ct_len.to_le_bytes());
    fixed_body[72..80].copy_from_slice(&payload_region_offset.to_le_bytes());
    fixed_body[80..88].copy_from_slice(&payload_region_len.to_le_bytes());
    fixed_body[88..96].copy_from_slice(&archive_total_len.to_le_bytes());

    // Build Slot 0 (LowMemory passphrase slot, 108 B)
    let mut slot0_prefix = [0u8; 60];
    slot0_prefix[0] = SLOT_TYPE_PASSPHRASE;
    slot0_prefix[1] = 0;
    slot0_prefix[2..4].copy_from_slice(&(PASSPHRASE_SLOT_LEN as u16).to_le_bytes());
    slot0_prefix[4] = KDF_ALG_ARGON2ID;
    slot0_prefix[5] = KdfProfile::LowMemory.profile_id();
    slot0_prefix[6..8].copy_from_slice(&0u16.to_le_bytes());
    slot0_prefix[8..12].copy_from_slice(&KdfProfile::LowMemory.m_cost_kib().to_le_bytes());
    slot0_prefix[12..16].copy_from_slice(&KdfProfile::LowMemory.t_cost().to_le_bytes());
    slot0_prefix[16..20].copy_from_slice(&KdfProfile::LowMemory.p_cost().to_le_bytes());
    slot0_prefix[20..36].copy_from_slice(&mats.kdf_salt);
    slot0_prefix[36..60].copy_from_slice(&mats.wrap_nonce_pass);

    let argon2_raw = derive_argon2id_raw_key(
        TEST_PASSPHRASE,
        &mats.kdf_salt,
        KdfProfile::LowMemory,
        Budget::standard().max_kdf_mem_kib,
    )
    .unwrap();
    let kek_pass = derive_passphrase_kek(&argon2_raw, &mats.snapshot_id).unwrap();

    let mut slot_aad = [0u8; SLOT_AAD_PASSPHRASE_LEN];
    slot_aad[0..20].copy_from_slice(DOMAIN_AAD_SLOT);
    slot_aad[20..116].copy_from_slice(&fixed_body);
    slot_aad[116..176].copy_from_slice(&slot0_prefix);

    let mut wrapped_dek = Zeroizing::new(mats.dek);
    let slot_tag = XChaCha20Poly1305::new((&*kek_pass).into())
        .encrypt_in_place_detached(
            XNonce::from_slice(&mats.wrap_nonce_pass),
            &slot_aad,
            &mut *wrapped_dek,
        )
        .unwrap();

    let mut slot0 = [0u8; PASSPHRASE_SLOT_LEN];
    slot0[0..60].copy_from_slice(&slot0_prefix);
    slot0[60..92].copy_from_slice(&*wrapped_dek);
    slot0[92..108].copy_from_slice(slot_tag.as_slice());

    let mut hdr_hasher = Sha256::new();
    hdr_hasher.update(fixed_body);
    hdr_hasher.update(slot0);
    let header_sha256: [u8; 32] = hdr_hasher.finalize().into();

    // Build deterministic LE manifest plaintext
    let sha_a: [u8; 32] = Sha256::digest(&plain_a).into();
    let sha_b: [u8; 32] = Sha256::digest(&plain_b).into();

    let mut mplain = Vec::with_capacity(manifest_plain_len);
    mplain.extend_from_slice(&MANIFEST_MAGIC);
    mplain.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
    mplain.extend_from_slice(&0u16.to_le_bytes()); // manifest_flags
    mplain.extend_from_slice(&0i64.to_le_bytes()); // created_unix_ms
    mplain.extend_from_slice(&3u32.to_le_bytes()); // entry_count
    mplain.extend_from_slice(&0u32.to_le_bytes()); // reserved_0
    mplain.extend_from_slice(&payload_region_offset.to_le_bytes());
    mplain.extend_from_slice(&payload_region_len.to_le_bytes());
    mplain.extend_from_slice(&archive_total_len.to_le_bytes());

    let push_entry = |out: &mut Vec<u8>,
                      oid: u64,
                      name: &[u8],
                      plain_len: u64,
                      p_off: u64,
                      p_enc: u64,
                      sha: [u8; 32]| {
        out.extend_from_slice(&oid.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // parent_id
        out.push(ENTRY_KIND_FILE);
        out.push(0u8); // entry_flags
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mime_len
        out.extend_from_slice(&0u16.to_le_bytes()); // entry_reserved
        out.extend_from_slice(&plain_len.to_le_bytes());
        out.extend_from_slice(&p_off.to_le_bytes());
        out.extend_from_slice(&p_enc.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // thumbnail_object_id
        out.extend_from_slice(&0i64.to_le_bytes()); // mtime
        out.extend_from_slice(&0i64.to_le_bytes()); // capture
        out.extend_from_slice(&sha);
        out.extend_from_slice(name);
    };
    push_entry(&mut mplain, 1, name_pad, pad_plain_len, off_pad, pad_encoded_len, [0xCC; 32]);
    push_entry(&mut mplain, 2, name_a, plain_a.len() as u64, off_a, enc_a, sha_a);
    push_entry(&mut mplain, 3, name_b, plain_b.len() as u64, off_b, enc_b, sha_b);
    assert_eq!(mplain.len(), manifest_plain_len);

    // Seal manifest envelope
    let manifest_key = derive_manifest_key(&mats.dek, &mats.snapshot_id).unwrap();
    let mut manifest_aad = [0u8; 64];
    manifest_aad[0..24].copy_from_slice(DOMAIN_AAD_MANIFEST);
    manifest_aad[24..56].copy_from_slice(&header_sha256);
    manifest_aad[56..64].copy_from_slice(&manifest_ct_len.to_le_bytes());
    let manifest_tag = XChaCha20Poly1305::new((&*manifest_key).into())
        .encrypt_in_place_detached(
            XNonce::from_slice(&mats.manifest_nonce),
            &manifest_aad,
            &mut mplain,
        )
        .unwrap();

    let mut head_window = Vec::with_capacity(payload_region_offset as usize);
    head_window.extend_from_slice(&fixed_body);
    head_window.extend_from_slice(&header_sha256);
    head_window.extend_from_slice(&slot0);
    head_window.extend_from_slice(&mats.manifest_nonce);
    head_window.extend_from_slice(&mplain);
    head_window.extend_from_slice(manifest_tag.as_slice());
    assert_eq!(head_window.len() as u64, payload_region_offset);

    // Seal single final chunk for Object 2 and Object 3 independently via SPEC formulas.
    let seal_single_final = |oid: u64, plain: &[u8]| -> Vec<u8> {
        let mut info = [0u8; 25 + 8];
        info[..25].copy_from_slice(DOMAIN_HKDF_OBJECT_SUBKEY_PREFIX);
        info[25..33].copy_from_slice(&oid.to_le_bytes());
        let hk = Hkdf::<Sha256>::new(Some(&mats.snapshot_id), &mats.dek);
        let mut okm = Zeroizing::new([0u8; OBJECT_STREAM_OKM_LEN]);
        hk.expand(&info, &mut *okm).unwrap();
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce[..OBJECT_NONCE_PREFIX_LEN].copy_from_slice(&okm[32..48]);
        nonce[16..24].copy_from_slice(&0u64.to_le_bytes()); // chunk_index = 0

        let mut aad = [0u8; 84];
        aad[0..21].copy_from_slice(DOMAIN_AAD_CHUNK);
        aad[21..29].copy_from_slice(&SAFE_V2_MAGIC);
        aad[29..31].copy_from_slice(&FORMAT_MAJOR.to_le_bytes());
        aad[31..33].copy_from_slice(&FORMAT_MINOR.to_le_bytes());
        aad[33..35].copy_from_slice(&CIPHER_SUITE_XCHACHA20_POLY1305_HKDF_SHA256.to_le_bytes());
        aad[35..39].copy_from_slice(&chunk_size.to_le_bytes());
        aad[39..55].copy_from_slice(&mats.snapshot_id);
        aad[55..63].copy_from_slice(&oid.to_le_bytes());
        aad[63..71].copy_from_slice(&0u64.to_le_bytes()); // chunk_index = 0
        aad[71] = 1; // is_final = 1
        aad[72..76].copy_from_slice(&(plain.len() as u32).to_le_bytes());
        aad[76..84].copy_from_slice(&(plain.len() as u64).to_le_bytes());

        let mut ct = plain.to_vec();
        let tag = XChaCha20Poly1305::new((&okm[..32]).into())
            .encrypt_in_place_detached(XNonce::from_slice(&nonce), &aad, &mut ct)
            .unwrap();
        ct.extend_from_slice(tag.as_slice());
        ct
    };

    let ct_a = seal_single_final(2, &plain_a);
    let ct_b = seal_single_final(3, &plain_b);
    let ct_a_sha = sha256_hex(&ct_a);
    let ct_b_sha = sha256_hex(&ct_b);
    let mut tail_window = Vec::with_capacity(ct_a.len() + ct_b.len());
    tail_window.extend_from_slice(&ct_a);
    tail_window.extend_from_slice(&ct_b);

    let reader = Arc::new(SparseWindowReader::new(
        archive_total_len,
        vec![(0, head_window), (off_a, tail_window)],
    ));
    (reader, plain_a, plain_b, header_sha256, ct_a_sha, ct_b_sha)
}

#[test]
fn generate_and_verify_stage_b_vectors_helium() {
    with_kdf_lock(|| {
        let out_dir = StageBOutDir::from_env_or_temp();
        let samples_dir = out_dir.samples_dir();
        fs::create_dir_all(&samples_dir).expect("create stage-b-samples dir");

        let mats_2 = DeterministicCryptoMaterials::vector_plan_template_a(true);
        let budget = Budget::standard();
        let cancel = CancelToken::new();

        // ---------------------------------------------------------------------
        // KDF intermediate golden values (TV-KDF-01, TV-KDF-02, TV-KDF-04)
        // ---------------------------------------------------------------------
        let kdf01_raw = derive_argon2id_raw_key(
            TEST_PASSPHRASE,
            &mats_2.kdf_salt,
            KdfProfile::Standard,
            budget.max_kdf_mem_kib,
        )
        .unwrap();
        let kdf01_kek = derive_passphrase_kek(&kdf01_raw, &mats_2.snapshot_id).unwrap();

        let kdf02_raw = derive_argon2id_raw_key(
            TEST_PASSPHRASE,
            &mats_2.kdf_salt,
            KdfProfile::LowMemory,
            budget.max_kdf_mem_kib,
        )
        .unwrap();
        let kdf02_kek = derive_passphrase_kek(&kdf02_raw, &mats_2.snapshot_id).unwrap();

        let rk_bytes = mats_2.recovery_key.unwrap();
        let rk_formatted = format_recovery_key(&rk_bytes);
        let kdf04_kek = derive_recovery_kek(&rk_bytes, &mats_2.snapshot_id).unwrap();
        let manifest_key_a = derive_manifest_key(&mats_2.dek, &mats_2.snapshot_id).unwrap();

        // ---------------------------------------------------------------------
        // 1. TV-S01-01 (556 B dual-slot)
        // ---------------------------------------------------------------------
        let (tv_s01_bytes, tv_s01_res, tv_s01_create_ms) = build_tv_s01_01();
        assert_eq!(tv_s01_bytes.len(), 556);
        assert_eq!(
            tv_s01_res.recovery_key.as_ref().unwrap().as_str(),
            rk_formatted.as_str()
        );
        let tv_s01_src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(tv_s01_bytes.clone()));
        let info_s01 = match inspect(tv_s01_src.as_ref(), InspectMode::Auto, &budget, &cancel).unwrap()
        {
            InspectResult::SafeV2Standalone(i) => i,
            other => panic!("unexpected inspect for TV-S01-01: {other:?}"),
        };
        assert_eq!(info_s01.slot_count, 2);
        assert!(info_s01.has_recovery_slot);
        assert_eq!(info_s01.archive_total_len, 556);
        assert_eq!(info_s01.manifest_ciphertext_len, 211);
        assert_eq!(info_s01.payload_region_len, 29);

        let t_u1 = Instant::now();
        let sess_pw = unlock(
            tv_s01_src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let s01_unlock_pw_ms = t_u1.elapsed().as_secs_f64() * 1000.0;
        let t_u2 = Instant::now();
        let sess_rk = unlock(
            tv_s01_src.clone(),
            UnlockCredential::RecoveryKey(Zeroizing::new(rk_formatted.to_string())),
            &budget,
            &cancel,
        )
        .unwrap();
        let s01_unlock_rk_ms = t_u2.elapsed().as_secs_f64() * 1000.0;

        let list_pw = list(&sess_pw, &ListQuery::default(), &cancel).unwrap();
        let list_rk = list(&sess_rk, &ListQuery::default(), &cancel).unwrap();
        assert_eq!(list_pw.items.len(), 1);
        assert_eq!(list_pw.items, list_rk.items);
        assert_eq!(list_pw.items[0].name, "hello.txt");
        assert_eq!(list_pw.items[0].plain_len, 13);
        assert_eq!(list_pw.items[0].mime.as_deref(), Some("text/plain"));
        let mut hello_buf = vec![0u8; 13];
        assert_eq!(read_at(&sess_pw, 1, 0, &mut hello_buf, &cancel).unwrap(), 13);
        assert_eq!(hello_buf, b"Hello, Apate!");
        let mut hello_buf_rk = vec![0u8; 13];
        assert_eq!(read_at(&sess_rk, 1, 0, &mut hello_buf_rk, &cancel).unwrap(), 13);
        assert_eq!(hello_buf_rk, b"Hello, Apate!");
        let s01_hdr_sha = hex_encode(sess_pw.header().header_sha256());
        let _ = lock(&sess_pw);
        let _ = lock(&sess_rk);

        let mut noop = NoopProgress;
        let t_v1 = Instant::now();
        let ver_s01 = verify_all(
            tv_s01_src.clone(),
            UnlockCredential::RecoveryKey(Zeroizing::new(rk_formatted.to_string())),
            &budget,
            &mut noop,
            &cancel,
        )
        .unwrap();
        let s01_verify_ms = t_v1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(ver_s01.status, VerifyStatus::VerifiedAll);
        assert_eq!(ver_s01.files_verified_count, 1);

        // Restricted budget check (TV-S01-03 invariant spot check)
        let restricted = Budget::restricted();
        let info_restr =
            match inspect(tv_s01_src.as_ref(), InspectMode::Auto, &restricted, &cancel).unwrap() {
                InspectResult::SafeV2Standalone(i) => i,
                other => panic!("unexpected inspect under restricted budget: {other:?}"),
            };
        assert!(info_restr.exceeds_kdf_budget);
        assert_eq!(
            unlock(
                tv_s01_src.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
                &restricted,
                &cancel,
            )
            .unwrap_err()
            .code,
            ApateErrorCode::ResourceLimit
        );
        let sess_restr_rk = unlock(
            tv_s01_src.clone(),
            UnlockCredential::RecoveryKey(Zeroizing::new(rk_formatted.to_string())),
            &restricted,
            &cancel,
        )
        .unwrap();
        let _ = lock(&sess_restr_rk);

        fs::write(samples_dir.join("TV-S01-01.apate"), &tv_s01_bytes).unwrap();
        let tv_s01_sha = sha256_hex(&tv_s01_bytes);
        let hello_sha = sha256_hex(b"Hello, Apate!");

        // ---------------------------------------------------------------------
        // 2. TV-S02-BASE-2CHUNK (131,546 B) + TV-S02-01..10
        // ---------------------------------------------------------------------
        let (tv_s02_bytes, tv_s02_plain, tv_s02_create_ms) = build_tv_s02_base_2chunk();
        assert_eq!(tv_s02_bytes.len(), 131_546);
        let tv_s02_src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(tv_s02_bytes.clone()));
        let t_u = Instant::now();
        let sess_s02 = unlock(
            tv_s02_src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let s02_unlock_ms = t_u.elapsed().as_secs_f64() * 1000.0;
        let s02_hdr_sha = hex_encode(sess_s02.header().header_sha256());
        assert_eq!(sess_s02.header().header_total_len(), 236);
        assert_eq!(sess_s02.header().manifest_ciphertext_len(), 206);
        assert_eq!(sess_s02.header().payload_region_offset(), 442);
        assert_eq!(sess_s02.header().payload_region_len(), 131_104);
        let _ = lock(&sess_s02);
        let t_v = Instant::now();
        let ver_s02 = verify_all(
            tv_s02_src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &mut noop,
            &cancel,
        )
        .unwrap();
        let s02_verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(ver_s02.status, VerifyStatus::VerifiedAll);
        assert_eq!(ver_s02.bytes_verified, 131_072);

        fs::write(samples_dir.join("TV-S02-BASE-2CHUNK.apate"), &tv_s02_bytes).unwrap();
        let tv_s02_sha = sha256_hex(&tv_s02_bytes);
        let tv_s02_plain_sha = sha256_hex(&tv_s02_plain);

        // Tamper suite TV-S02-01..10 (all rejected with zero plaintext output)
        // TV-S02-01: wrong passphrase
        let wrong_pw = b"apate-v2-test-passphrasf";
        let err_01 = unlock(
            tv_s01_src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(wrong_pw.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap_err();
        assert_eq!(err_01.code, ApateErrorCode::AuthFailed);
        assert!(!err_01.safe_message.contains("passphrasf"));

        // TV-S02-02: distinct valid recovery key + 1-slot archive with recovery key
        let other_rk = format_recovery_key(&[0x55u8; 32]);
        let err_02a = unlock(
            tv_s01_src.clone(),
            UnlockCredential::RecoveryKey(Zeroizing::new(other_rk.to_string())),
            &budget,
            &cancel,
        )
        .unwrap_err();
        assert_eq!(err_02a.code, ApateErrorCode::AuthFailed);
        let err_02b = unlock(
            tv_s02_src.clone(),
            UnlockCredential::RecoveryKey(Zeroizing::new(rk_formatted.to_string())),
            &budget,
            &cancel,
        )
        .unwrap_err();
        assert_eq!(err_02b.code, ApateErrorCode::AuthFailed);

        // TV-S02-03: flip offset 24 WITHOUT recomputing header_sha256 -> CORRUPT(2)
        let mut m03 = tv_s01_bytes.clone();
        m03[24] ^= 0x01;
        let m03_src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(m03));
        assert_eq!(
            inspect(m03_src.as_ref(), InspectMode::Auto, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
        assert_eq!(
            unlock(
                m03_src,
                UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
                &budget,
                &cancel,
            )
            .unwrap_err()
            .code,
            ApateErrorCode::Corrupt
        );

        // TV-S02-04: flip offset 24 WITH recomputed header_sha256 -> inspect OK, unlock AUTH_FAILED(3)
        let mut m04 = tv_s01_bytes.clone();
        m04[24] ^= 0x01;
        recompute_header_sha256(&mut m04);
        let m04_src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(m04));
        assert!(inspect(m04_src.as_ref(), InspectMode::Auto, &budget, &cancel).is_ok());
        assert_eq!(
            unlock(
                m04_src.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
                &budget,
                &cancel,
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );
        assert_eq!(
            unlock(
                m04_src,
                UnlockCredential::RecoveryKey(Zeroizing::new(rk_formatted.to_string())),
                &budget,
                &cancel,
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );

        // TV-S02-05: flip offset 315 (Slot 1 last byte) WITH recomputed header_sha256 -> Slot 0 fails manifest AAD
        let mut m05 = tv_s01_bytes.clone();
        m05[315] ^= 0x01;
        recompute_header_sha256(&mut m05);
        let m05_src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(m05));
        assert!(inspect(m05_src.as_ref(), InspectMode::Auto, &budget, &cancel).is_ok());
        assert_eq!(
            unlock(
                m05_src,
                UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
                &budget,
                &cancel,
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );

        // TV-S02-06: flip offset 350 (manifest ciphertext) -> inspect OK, unlock AUTH_FAILED(3)
        let mut m06 = tv_s01_bytes.clone();
        m06[350] ^= 0x01;
        let m06_src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(m06));
        assert!(inspect(m06_src.as_ref(), InspectMode::Auto, &budget, &cancel).is_ok());
        assert_eq!(
            unlock(
                m06_src,
                UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
                &budget,
                &cancel,
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );

        // TV-S02-07: flip offset 66_004 (chunk 1 byte 10) on TV-S02-BASE-2CHUNK
        let mut m07 = tv_s02_bytes.clone();
        m07[66_004] ^= 0x01;
        let m07_src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(m07));
        let sess_07 = unlock(
            m07_src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let mut c0_buf = vec![0u8; 65_536];
        assert_eq!(read_at(&sess_07, 1, 0, &mut c0_buf, &cancel).unwrap(), 65_536);
        assert_eq!(c0_buf, tv_s02_plain[..65_536]);

        let mut c1_sentinel = vec![0xA5u8; 65_536];
        assert_eq!(
            read_at(&sess_07, 1, 65_536, &mut c1_sentinel, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::AuthFailed
        );
        assert!(c1_sentinel.iter().all(|&b| b == 0xA5));

        let mut cross_sentinel = vec![0xA5u8; 100];
        assert_eq!(
            read_at(&sess_07, 1, 65_500, &mut cross_sentinel, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::AuthFailed
        );
        assert!(cross_sentinel.iter().all(|&b| b == 0xA5));

        let exp_plan_07 = plan_export(
            &sess_07,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &cancel,
        )
        .unwrap();
        let mut exp_sink_07 = TrackingExportSink::new();
        assert_eq!(
            export(&sess_07, &exp_plan_07, &mut exp_sink_07, &mut noop, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::AuthFailed
        );
        assert_eq!(exp_sink_07.committed_count(), 0);
        let _ = lock(&sess_07);

        let ver_07 = verify_all(
            m07_src,
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &mut noop,
            &cancel,
        )
        .unwrap();
        assert_eq!(ver_07.status, VerifyStatus::Failed);
        let f07 = ver_07.first_failure.unwrap();
        assert_eq!(f07.object_id, 1);
        assert_eq!(f07.chunk_index, Some(1));
        assert_eq!(f07.error_code, ApateErrorCode::AuthFailed);

        // TV-S02-08: swap chunk 0 [442..65_994) and chunk 1 [65_994..131_546)
        let mut m08 = tv_s02_bytes.clone();
        let chunk0 = m08[442..65_994].to_vec();
        let chunk1 = m08[65_994..131_546].to_vec();
        m08[442..65_994].copy_from_slice(&chunk1);
        m08[65_994..131_546].copy_from_slice(&chunk0);
        let m08_src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(m08));
        let sess_08 = unlock(
            m08_src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let mut s08_a = vec![0x5Au8; 65_536];
        let mut s08_b = vec![0x5Au8; 65_536];
        assert_eq!(
            read_at(&sess_08, 1, 0, &mut s08_a, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::AuthFailed
        );
        assert_eq!(
            read_at(&sess_08, 1, 65_536, &mut s08_b, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::AuthFailed
        );
        assert!(s08_a.iter().all(|&b| b == 0x5A) && s08_b.iter().all(|&b| b == 0x5A));
        let _ = lock(&sess_08);
        let ver_08 = verify_all(
            m08_src,
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &mut noop,
            &cancel,
        )
        .unwrap();
        assert_eq!(ver_08.status, VerifyStatus::Failed);
        assert_eq!(ver_08.first_failure.as_ref().unwrap().chunk_index, Some(0));
        assert_eq!(
            ver_08.first_failure.as_ref().unwrap().error_code,
            ApateErrorCode::AuthFailed
        );

        // TV-S02-09: truncate 1 byte (555 B)
        let m09_src: Arc<dyn RandomReadAt> =
            Arc::new(MemorySource::new(tv_s01_bytes[..555].to_vec()));
        assert_eq!(
            inspect(m09_src.as_ref(), InspectMode::Auto, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
        assert_eq!(
            unlock(
                m09_src,
                UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
                &budget,
                &cancel,
            )
            .unwrap_err()
            .code,
            ApateErrorCode::Corrupt
        );

        // TV-S02-10: append 1 byte 0x00 (557 B)
        let mut m10 = tv_s01_bytes.clone();
        m10.push(0x00);
        let m10_src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(m10));
        assert_eq!(
            inspect(m10_src.as_ref(), InspectMode::Auto, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
        assert_eq!(
            unlock(
                m10_src,
                UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
                &budget,
                &cancel,
            )
            .unwrap_err()
            .code,
            ApateErrorCode::Corrupt
        );

        // ---------------------------------------------------------------------
        // 3. TV-S03-01 (566 B empty dir + empty file) + TV-S03-01b
        // ---------------------------------------------------------------------
        let (tv_s03_bytes, tv_s03_create_ms) = build_tv_s03_01();
        assert_eq!(tv_s03_bytes.len(), 566);
        let tv_s03_counter = Arc::new(CountingSource::new(Arc::new(MemorySource::new(
            tv_s03_bytes.clone(),
        ))));
        let t_u = Instant::now();
        let sess_s03 = unlock(
            tv_s03_counter.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let s03_unlock_ms = t_u.elapsed().as_secs_f64() * 1000.0;
        let s03_hdr_sha = hex_encode(sess_s03.header().header_sha256());
        assert_eq!(sess_s03.header().manifest_ciphertext_len(), 314);
        assert_eq!(sess_s03.header().payload_region_offset(), 550);
        assert_eq!(sess_s03.header().payload_region_len(), 16);

        tv_s03_counter.reset();
        let mut empty_dst = [];
        assert_eq!(read_at(&sess_s03, 2, 0, &mut empty_dst, &cancel).unwrap(), 0);
        assert_eq!(tv_s03_counter.read_calls(), 0);
        assert_eq!(
            read_at(&sess_s03, 2, 1, &mut empty_dst, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::OutOfBounds
        );
        assert_eq!(
            read_at(&sess_s03, 1, 0, &mut empty_dst, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::InvalidPath
        );
        let exp_plan_s03 = plan_export(
            &sess_s03,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &cancel,
        )
        .unwrap();
        let mut exp_sink_s03 = TrackingExportSink::new();
        export(&sess_s03, &exp_plan_s03, &mut exp_sink_s03, &mut noop, &cancel).unwrap();
        assert_eq!(exp_sink_s03.dirs, vec!["empty_dir".to_owned()]);
        assert_eq!(
            exp_sink_s03.committed.lock().unwrap().get("empty.bin"),
            Some(&Vec::new())
        );
        let _ = lock(&sess_s03);

        let t_v = Instant::now();
        let ver_s03 = verify_all(
            Arc::new(MemorySource::new(tv_s03_bytes.clone())),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &mut noop,
            &cancel,
        )
        .unwrap();
        let s03_verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(ver_s03.status, VerifyStatus::VerifiedAll);
        assert_eq!(ver_s03.files_verified_count, 1);

        // TV-S03-01b: flip empty file final tag byte 558
        let mut s03b = tv_s03_bytes.clone();
        s03b[558] ^= 0x01;
        let s03b_counter = Arc::new(CountingSource::new(Arc::new(MemorySource::new(s03b))));
        let sess_s03b = unlock(
            s03b_counter.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        s03b_counter.reset();
        assert_eq!(read_at(&sess_s03b, 2, 0, &mut empty_dst, &cancel).unwrap(), 0);
        assert_eq!(s03b_counter.read_calls(), 0);
        let mut exp_sink_s03b = TrackingExportSink::new();
        assert_eq!(
            export(&sess_s03b, &exp_plan_s03, &mut exp_sink_s03b, &mut noop, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::AuthFailed
        );
        assert_eq!(exp_sink_s03b.committed_count(), 0);
        let _ = lock(&sess_s03b);
        let ver_s03b = verify_all(
            s03b_counter,
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &mut noop,
            &cancel,
        )
        .unwrap();
        assert_eq!(ver_s03b.status, VerifyStatus::Failed);
        assert_eq!(ver_s03b.first_failure.as_ref().unwrap().object_id, 2);
        assert_eq!(
            ver_s03b.first_failure.as_ref().unwrap().error_code,
            ApateErrorCode::AuthFailed
        );

        fs::write(samples_dir.join("TV-S03-01.apate"), &tv_s03_bytes).unwrap();
        let tv_s03_sha = sha256_hex(&tv_s03_bytes);

        // ---------------------------------------------------------------------
        // 4. TV-D01-01 (458,930 B payload region, 460,024 B archive)
        // ---------------------------------------------------------------------
        let (tv_d01_bytes, tv_d01_plains, tv_d01_create_ms) = build_tv_d01_01();
        assert_eq!(tv_d01_bytes.len(), 460_024);
        let d01_counter = Arc::new(CountingSource::new(Arc::new(MemorySource::new(
            tv_d01_bytes.clone(),
        ))));
        let t_u = Instant::now();
        let sess_d01 = unlock(
            d01_counter.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let d01_unlock_ms = t_u.elapsed().as_secs_f64() * 1000.0;
        let d01_hdr_sha = hex_encode(sess_d01.header().header_sha256());
        assert_eq!(sess_d01.header().manifest_ciphertext_len(), 858);
        assert_eq!(sess_d01.header().payload_region_offset(), 1_094);
        assert_eq!(sess_d01.header().payload_region_len(), 458_930);

        // Cross-chunk read on f7.bin (id=7, len=131_073)
        d01_counter.reset();
        let mut cross = vec![0u8; 100];
        assert_eq!(read_at(&sess_d01, 7, 65_500, &mut cross, &cancel).unwrap(), 100);
        assert_eq!(cross, tv_d01_plains[6][65_500..65_600]);
        assert_eq!(d01_counter.read_calls(), 2);
        assert_eq!(d01_counter.bytes_read(), 65_552 * 2);

        // Last-byte read on f7.bin (chunk 2 only, 17 B)
        d01_counter.reset();
        let mut last1 = [0u8; 1];
        assert_eq!(read_at(&sess_d01, 7, 131_072, &mut last1, &cancel).unwrap(), 1);
        assert_eq!(last1[0], tv_d01_plains[6][131_072]);
        assert_eq!(d01_counter.read_calls(), 1);
        assert_eq!(d01_counter.bytes_read(), 17);
        let _ = lock(&sess_d01);

        let t_v = Instant::now();
        let ver_d01 = verify_all(
            Arc::new(MemorySource::new(tv_d01_bytes.clone())),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &mut noop,
            &cancel,
        )
        .unwrap();
        let d01_verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(ver_d01.status, VerifyStatus::VerifiedAll);
        assert_eq!(ver_d01.files_verified_count, 7);

        fs::write(samples_dir.join("TV-D01-01.apate"), &tv_d01_bytes).unwrap();
        let tv_d01_sha = sha256_hex(&tv_d01_bytes);
        let mut d01_entry_json = Vec::new();
        for (i, plain) in tv_d01_plains.iter().enumerate() {
            let enc_len = object_encoded_len(plain.len() as u64, DEFAULT_CHUNK_SIZE).unwrap();
            let cc = object_chunk_count(plain.len() as u64, DEFAULT_CHUNK_SIZE).unwrap();
            d01_entry_json.push(format!(
                "        {{\"object_id\": {}, \"name\": \"f{}.bin\", \"plain_len\": {}, \"chunk_count\": {}, \"encoded_len\": {}, \"seed_hex\": \"0x{:016x}\", \"plaintext_sha256\": \"{}\"}}",
                i + 1,
                i + 1,
                plain.len(),
                cc,
                enc_len,
                TV_D01_01_SEED_BASE + i as u64,
                sha256_hex(plain)
            ));
        }

        // ---------------------------------------------------------------------
        // 5. TV-D01-02 (1 MiB + 1 MiB + 16 MiB = 256 chunks streaming perf & RSS)
        // ---------------------------------------------------------------------
        let obj1 = synth_stream(TV_D01_02_OBJ1_SEED, 1024 * 1024);
        let obj2 = synth_stream(TV_D01_02_OBJ2_SEED, 1024 * 1024);
        let obj3 = synth_stream(TV_D01_02_OBJ3_SEED, 16 * 1024 * 1024);
        let obj1_sha = sha256_hex(&obj1);
        let obj2_sha = sha256_hex(&obj2);
        let obj3_sha = sha256_hex(&obj3);
        let last_chunk_sha = sha256_hex(&obj3[16_711_680..16_777_216]);
        let rss_before_d01_02 = current_rss_bytes();
        let sources_d01_02 = vec![
            SourceInput {
                rel_path: "obj1.bin".to_owned(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(obj1)),
                    mime: None,
                    mtime_unix_ms: None,
                    capture_unix_ms: None,
                    thumbnail: None,
                },
                entity_id: None,
            },
            SourceInput {
                rel_path: "obj2.bin".to_owned(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(obj2)),
                    mime: None,
                    mtime_unix_ms: None,
                    capture_unix_ms: None,
                    thumbnail: None,
                },
                entity_id: None,
            },
            SourceInput {
                rel_path: "obj3.bin".to_owned(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(obj3.clone())),
                    mime: None,
                    mtime_unix_ms: None,
                    capture_unix_ms: None,
                    thumbnail: None,
                },
                entity_id: None,
            },
        ];
        let (tv_d01_02_bytes, _res_02, d01_02_create_ms) =
            build_archive_deterministic(&sources_d01_02, KdfProfile::LowMemory, false, 0);
        let rss_after_create_d01_02 = current_rss_bytes();
        assert_eq!(tv_d01_02_bytes.len(), 18_879_636);
        let tv_d01_02_sha = sha256_hex(&tv_d01_02_bytes);

        let d01_02_counter = Arc::new(CountingSource::new(Arc::new(MemorySource::new(
            tv_d01_02_bytes,
        ))));
        let t_u = Instant::now();
        let sess_d01_02 = unlock(
            d01_02_counter.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let d01_02_unlock_ms = t_u.elapsed().as_secs_f64() * 1000.0;
        let d01_02_hdr_sha = hex_encode(sess_d01_02.header().header_sha256());
        let d01_02_list = list(&sess_d01_02, &ListQuery::default(), &cancel).unwrap();
        let obj3_listed = d01_02_list
            .items
            .iter()
            .find(|it| it.object_id == 3)
            .expect("obj3.bin listed");
        assert_eq!(obj3_listed.name, "obj3.bin");
        assert_eq!(obj3_listed.plain_len, 16 * 1024 * 1024);
        let obj3_payload_offset = 660u64 + 2 * object_encoded_len(1024 * 1024, DEFAULT_CHUNK_SIZE).unwrap();
        let last_off = chunk_cipher_offset(obj3_payload_offset, DEFAULT_CHUNK_SIZE, 255).unwrap();
        assert_eq!(last_off, 18_814_084);
        assert_eq!(chunk_plain_len_and_final(16_777_216, DEFAULT_CHUNK_SIZE, 255, 256).unwrap(), (65_536, true));

        d01_02_counter.reset();
        let mut last_chunk = vec![0u8; 65_536];
        let t_r = Instant::now();
        assert_eq!(
            read_at(&sess_d01_02, 3, 16_711_680, &mut last_chunk, &cancel).unwrap(),
            65_536
        );
        let d01_02_last_chunk_ms = t_r.elapsed().as_secs_f64() * 1000.0;
        let d01_02_last_chunk_calls = d01_02_counter.read_calls();
        let d01_02_last_chunk_bytes = d01_02_counter.bytes_read();
        assert_eq!(d01_02_last_chunk_calls, 1);
        assert_eq!(d01_02_last_chunk_bytes, 65_552);
        assert_eq!(sha256_hex(&last_chunk), last_chunk_sha);
        assert_eq!(last_chunk, obj3[16_711_680..16_777_216]);
        let _ = lock(&sess_d01_02);
        drop(obj3);

        let t_v = Instant::now();
        let ver_d01_02 = verify_all(
            d01_02_counter,
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &mut noop,
            &cancel,
        )
        .unwrap();
        let d01_02_verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;
        let rss_after_verify_d01_02 = current_rss_bytes();
        assert_eq!(ver_d01_02.status, VerifyStatus::VerifiedAll);
        assert_eq!(ver_d01_02.bytes_verified, 18_874_368);

        // ---------------------------------------------------------------------
        // 6. TV-D01-03 (virtual sparse >4 GiB, 4,294,975,520 B)
        // ---------------------------------------------------------------------
        let (sparse_reader, plain_a, plain_b, d01_03_hdr_sha, ct_a_sha, ct_b_sha) =
            build_tv_d01_03_sparse_windows();
        let ins_03 = match inspect(sparse_reader.as_ref(), InspectMode::Auto, &budget, &cancel).unwrap()
        {
            InspectResult::SafeV2Standalone(i) => i,
            other => panic!("unexpected inspect for TV-D01-03: {other:?}"),
        };
        assert_eq!(ins_03.archive_total_len, 4_294_975_520);

        let t_u03 = Instant::now();
        let sess_03 = unlock(
            sparse_reader.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let d01_03_unlock_ms = t_u03.elapsed().as_secs_f64() * 1000.0;

        let mut got_a = vec![0u8; 8_192];
        assert_eq!(read_at(&sess_03, 2, 0, &mut got_a, &cancel).unwrap(), 8_192);
        assert_eq!(got_a, plain_a);

        // Slice directly straddling 0x1_0000_0000 (offset 4096 inside object A)
        let mut got_straddle = vec![0u8; 20];
        assert_eq!(
            read_at(&sess_03, 2, 4_090, &mut got_straddle, &cancel).unwrap(),
            20
        );
        assert_eq!(got_straddle, plain_a[4_090..4_110]);

        let mut got_b = vec![0u8; 4_096];
        assert_eq!(read_at(&sess_03, 3, 0, &mut got_b, &cancel).unwrap(), 4_096);
        assert_eq!(got_b, plain_b);

        // u64 overflow guard
        let mut ovf_buf = vec![0u8; 16];
        assert_eq!(
            read_at(&sess_03, 2, u64::MAX - 8, &mut ovf_buf, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::OutOfBounds
        );
        let _ = lock(&sess_03);

        // Buggy 32-bit wrap-to-0 reader MUST fail with AUTH_FAILED(3) and leave sentinel intact.
        let wrap_reader = Arc::new(Wrapping32BitReader {
            inner: sparse_reader,
        });
        let sess_wrap = unlock(
            wrap_reader,
            UnlockCredential::Passphrase(Zeroizing::new(TEST_PASSPHRASE.to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let mut wrap_sentinel_a = vec![0xE7u8; 8_192];
        let mut wrap_sentinel_b = vec![0xE7u8; 4_096];
        assert_eq!(
            read_at(&sess_wrap, 2, 0, &mut wrap_sentinel_a, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::AuthFailed
        );
        assert_eq!(
            read_at(&sess_wrap, 3, 0, &mut wrap_sentinel_b, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::AuthFailed
        );
        assert!(wrap_sentinel_a.iter().all(|&b| b == 0xE7));
        assert!(wrap_sentinel_b.iter().all(|&b| b == 0xE7));
        let _ = lock(&sess_wrap);

        // Write stage-b-vectors-helium.json atomically
        let build_profile = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        let json = format!(
            r#"{{
  "schema_version": 1,
  "spec_version": "0.1-candidate",
  "frozen": false,
  "status": "0.1-candidate Stage B 候选，未冻结生产格式",
  "notice": "仅 0.1-candidate Stage B 候选，未冻结生产格式。固定随机材料仅限 test-deterministic-rng 向量生成，生产构建与 apate-cli 物理禁用。",
  "generated_by": "p106-tests (Gemini Helium Extra)",
  "apate_core_version": {core_ver},
  "build_profile": {build_profile},
  "samples_dir": {samples_dir_json},
  "test_material_template": {{
    "passphrase_utf8": "apate-v2-test-passphrase",
    "snapshot_id_hex": "{snap_hex}",
    "dek_hex": "{dek_hex}",
    "kdf_salt_hex": "{salt_hex}",
    "wrap_nonce_pass_hex": "{wnp_hex}",
    "wrap_nonce_rec_hex": "{wnr_hex}",
    "manifest_nonce_hex": "{mn_hex}",
    "recovery_key_hex": "{rk_hex}",
    "recovery_key_canonical": "{rk_canon}"
  }},
  "kdf_intermediates": {{
    "TV-KDF-01": {{
      "profile": "standard",
      "m_cost_kib": 65536,
      "t_cost": 3,
      "p_cost": 1,
      "argon2_raw_key_hex": "{kdf01_raw_hex}",
      "kek_pass_hex": "{kdf01_kek_hex}"
    }},
    "TV-KDF-02": {{
      "profile": "low-memory",
      "m_cost_kib": 19456,
      "t_cost": 2,
      "p_cost": 1,
      "argon2_raw_key_hex": "{kdf02_raw_hex}",
      "kek_pass_hex": "{kdf02_kek_hex}"
    }},
    "TV-KDF-04": {{
      "recovery_key_canonical": "{rk_canon}",
      "kek_rec_hex": "{kdf04_kek_hex}"
    }},
    "manifest_key_hex": "{mk_hex}"
  }},
  "samples": [
    {{
      "id": "TV-S01-01",
      "filename": "TV-S01-01.apate",
      "file_size_bytes": {s01_len},
      "sha256": "{s01_sha}",
      "header_sha256": "{s01_hdr_sha}",
      "slot_count": 2,
      "kdf_profile": "standard",
      "chunk_size": 65536,
      "created_unix_ms": {s01_created},
      "header_total_len": 316,
      "manifest_offset": 316,
      "manifest_plain_len": 171,
      "manifest_ciphertext_len": 211,
      "payload_region_offset": 527,
      "payload_region_len": 29,
      "archive_total_len": 556,
      "entries": [
        {{"object_id": 1, "kind": "FILE", "name": "hello.txt", "mime": "text/plain", "mtime_unix_ms": {s01_created}, "plain_len": 13, "plaintext_utf8": "Hello, Apate!", "plaintext_sha256": "{hello_sha}"}}
      ],
      "timings_ms": {{
        "create_ms": {s01_create_ms:.3},
        "unlock_passphrase_ms": {s01_unlock_pw_ms:.3},
        "unlock_recovery_ms": {s01_unlock_rk_ms:.3},
        "verify_all_ms": {s01_verify_ms:.3}
      }}
    }},
    {{
      "id": "TV-S02-BASE-2CHUNK",
      "filename": "TV-S02-BASE-2CHUNK.apate",
      "file_size_bytes": {s02_len},
      "sha256": "{s02_sha}",
      "header_sha256": "{s02_hdr_sha}",
      "slot_count": 1,
      "kdf_profile": "low-memory",
      "chunk_size": 65536,
      "created_unix_ms": 0,
      "header_total_len": 236,
      "manifest_offset": 236,
      "manifest_plain_len": 166,
      "manifest_ciphertext_len": 206,
      "payload_region_offset": 442,
      "payload_region_len": 131104,
      "archive_total_len": 131546,
      "entries": [
        {{"object_id": 1, "kind": "FILE", "name": "two_chunks.bin", "mime": "", "plain_len": 131072, "seed_hex": "0x{s02_seed:016x}", "plaintext_sha256": "{s02_plain_sha}"}}
      ],
      "timings_ms": {{
        "create_ms": {s02_create_ms:.3},
        "unlock_passphrase_ms": {s02_unlock_ms:.3},
        "verify_all_ms": {s02_verify_ms:.3}
      }}
    }},
    {{
      "id": "TV-S03-01",
      "filename": "TV-S03-01.apate",
      "file_size_bytes": {s03_len},
      "sha256": "{s03_sha}",
      "header_sha256": "{s03_hdr_sha}",
      "slot_count": 1,
      "kdf_profile": "low-memory",
      "chunk_size": 65536,
      "created_unix_ms": 0,
      "header_total_len": 236,
      "manifest_offset": 236,
      "manifest_plain_len": 274,
      "manifest_ciphertext_len": 314,
      "payload_region_offset": 550,
      "payload_region_len": 16,
      "archive_total_len": 566,
      "entries": [
        {{"object_id": 1, "kind": "DIR", "name": "empty_dir", "plain_len": 0}},
        {{"object_id": 2, "kind": "FILE", "name": "empty.bin", "mime": "", "plain_len": 0, "plaintext_sha256": "{empty_sha}"}}
      ],
      "timings_ms": {{
        "create_ms": {s03_create_ms:.3},
        "unlock_passphrase_ms": {s03_unlock_ms:.3},
        "verify_all_ms": {s03_verify_ms:.3}
      }}
    }},
    {{
      "id": "TV-D01-01",
      "filename": "TV-D01-01.apate",
      "file_size_bytes": {d01_len},
      "sha256": "{d01_sha}",
      "header_sha256": "{d01_hdr_sha}",
      "slot_count": 1,
      "kdf_profile": "low-memory",
      "chunk_size": 65536,
      "created_unix_ms": 0,
      "header_total_len": 236,
      "manifest_offset": 236,
      "manifest_plain_len": 818,
      "manifest_ciphertext_len": 858,
      "payload_region_offset": 1094,
      "payload_region_len": 458930,
      "archive_total_len": 460024,
      "entries": [
{d01_entries}
      ],
      "timings_ms": {{
        "create_ms": {d01_create_ms:.3},
        "unlock_passphrase_ms": {d01_unlock_ms:.3},
        "verify_all_ms": {d01_verify_ms:.3}
      }}
    }}
  ],
  "tamper_variants_verified": [
    {{"id": "TV-S02-01", "result": "AUTH_FAILED(3)", "zero_output": true}},
    {{"id": "TV-S02-02", "result": "AUTH_FAILED(3)", "secondary_1slot_result": "AUTH_FAILED(3)", "zero_output": true}},
    {{"id": "TV-S02-03", "offset": 24, "recomputed_header_sha256": false, "inspect": "CORRUPT(2)", "unlock": "CORRUPT(2)"}},
    {{"id": "TV-S02-04", "offset": 24, "recomputed_header_sha256": true, "inspect": "OK(0)", "unlock_passphrase": "AUTH_FAILED(3)", "unlock_recovery": "AUTH_FAILED(3)"}},
    {{"id": "TV-S02-05", "offset": 315, "recomputed_header_sha256": true, "inspect": "OK(0)", "unlock_passphrase": "AUTH_FAILED(3)"}},
    {{"id": "TV-S02-06", "offset": 350, "inspect": "OK(0)", "unlock": "AUTH_FAILED(3)", "zero_entries_exposed": true}},
    {{"id": "TV-S02-07", "offset": 66004, "chunk0_read": "OK(65536)", "chunk1_read": "AUTH_FAILED(3)", "cross_chunk_read": "AUTH_FAILED(3)", "verify_all": "FAILED(object_id=1,chunk_index=1,AUTH_FAILED(3))", "sentinel_untouched": true, "export_committed_files": 0}},
    {{"id": "TV-S02-08", "swap": "[442..65994)<->[65994..131546)", "chunk0_read": "AUTH_FAILED(3)", "chunk1_read": "AUTH_FAILED(3)", "verify_all": "FAILED(object_id=1,chunk_index=0,AUTH_FAILED(3))", "sentinel_untouched": true}},
    {{"id": "TV-S02-09", "truncated_len": 555, "inspect": "CORRUPT(2)", "unlock": "CORRUPT(2)"}},
    {{"id": "TV-S02-10", "appended_len": 557, "inspect": "CORRUPT(2)", "unlock": "CORRUPT(2)"}},
    {{"id": "TV-S03-01b", "offset": 558, "read_at_len0": "OK(0,0_reads)", "export": "AUTH_FAILED(3)", "export_committed_files": 0, "verify_all": "FAILED(object_id=2,AUTH_FAILED(3))"}}
  ],
  "in_memory_vectors": {{
    "TV-D01-02": {{
      "archive_total_len": 18879636,
      "archive_sha256": "{d01_02_sha}",
      "header_sha256": "{d01_02_hdr_sha}",
      "kdf_profile": "low-memory",
      "chunk_size": 65536,
      "created_unix_ms": 0,
      "persisted_to_disk": false,
      "entries": [
        {{"object_id": 1, "name": "obj1.bin", "plain_len": 1048576, "seed_hex": "0x{d01_02_s1:016x}", "plaintext_sha256": "{obj1_sha}"}},
        {{"object_id": 2, "name": "obj2.bin", "plain_len": 1048576, "seed_hex": "0x{d01_02_s2:016x}", "plaintext_sha256": "{obj2_sha}"}},
        {{"object_id": 3, "name": "obj3.bin", "plain_len": 16777216, "seed_hex": "0x{d01_02_s3:016x}", "plaintext_sha256": "{obj3_sha}", "last_chunk_offset": 18814084, "last_chunk_encoded_len": 65552, "last_chunk_plaintext_sha256": "{last_chunk_sha}"}}
      ],
      "last_chunk_read_calls": {d01_02_last_chunk_calls},
      "last_chunk_bytes_read": {d01_02_last_chunk_bytes},
      "timings_ms": {{
        "create_ms": {d01_02_create_ms:.3},
        "unlock_ms": {d01_02_unlock_ms:.3},
        "last_chunk_read_at_ms": {d01_02_last_chunk_ms:.3},
        "verify_all_ms": {d01_02_verify_ms:.3}
      }},
      "rss_bytes": {{
        "before": {rss_before},
        "after_create": {rss_after_create},
        "after_verify": {rss_after_verify}
      }}
    }},
    "TV-D01-03": {{
      "archive_total_len": 4294975520,
      "header_total_len": 236,
      "manifest_plain_len": 405,
      "manifest_ciphertext_len": 445,
      "payload_region_offset": 681,
      "payload_region_len": 4294974839,
      "header_sha256": "{d01_03_hdr_sha}",
      "kdf_profile": "low-memory",
      "chunk_size": 65536,
      "materialized_hole_bytes": 0,
      "object_a": {{
        "object_id": 2,
        "name": "straddle_4gib.bin",
        "payload_offset": 4294963200,
        "plain_len": 8192,
        "encoded_len": 8208,
        "seed_hex": "0x{d01_03_s2:016x}",
        "plaintext_sha256": "{pa_sha}",
        "ciphertext_sha256": "{ct_a_sha}"
      }},
      "object_b": {{
        "object_id": 3,
        "name": "after_4gib.bin",
        "payload_offset": 4294971408,
        "plain_len": 4096,
        "encoded_len": 4112,
        "seed_hex": "0x{d01_03_s3:016x}",
        "plaintext_sha256": "{pb_sha}",
        "ciphertext_sha256": "{ct_b_sha}"
      }},
      "unlock_ms": {d01_03_unlock_ms:.3},
      "wrapping_32bit_result": "AUTH_FAILED(3)",
      "u64_overflow_result": "OUT_OF_BOUNDS(4)"
    }}
  }}
}}
"#,
            core_ver = json_escape(env!("CARGO_PKG_VERSION")),
            build_profile = json_escape(build_profile),
            samples_dir_json = json_escape(SAMPLES_SUBDIR),
            snap_hex = hex_encode(&mats_2.snapshot_id),
            dek_hex = hex_encode(&mats_2.dek),
            salt_hex = hex_encode(&mats_2.kdf_salt),
            wnp_hex = hex_encode(&mats_2.wrap_nonce_pass),
            wnr_hex = hex_encode(&mats_2.wrap_nonce_rec.unwrap()),
            mn_hex = hex_encode(&mats_2.manifest_nonce),
            rk_hex = hex_encode(&rk_bytes),
            rk_canon = rk_formatted.as_str(),
            kdf01_raw_hex = hex_encode(&*kdf01_raw),
            kdf01_kek_hex = hex_encode(&*kdf01_kek),
            kdf02_raw_hex = hex_encode(&*kdf02_raw),
            kdf02_kek_hex = hex_encode(&*kdf02_kek),
            kdf04_kek_hex = hex_encode(&*kdf04_kek),
            mk_hex = hex_encode(&*manifest_key_a),
            s01_len = tv_s01_bytes.len(),
            s01_sha = tv_s01_sha,
            s01_hdr_sha = s01_hdr_sha,
            s01_created = TV_S01_01_CREATED_MS,
            hello_sha = hello_sha,
            s01_create_ms = tv_s01_create_ms,
            s01_unlock_pw_ms = s01_unlock_pw_ms,
            s01_unlock_rk_ms = s01_unlock_rk_ms,
            s01_verify_ms = s01_verify_ms,
            s02_len = tv_s02_bytes.len(),
            s02_sha = tv_s02_sha,
            s02_hdr_sha = s02_hdr_sha,
            s02_seed = TV_S02_BASE_SEED,
            s02_plain_sha = tv_s02_plain_sha,
            s02_create_ms = tv_s02_create_ms,
            s02_unlock_ms = s02_unlock_ms,
            s02_verify_ms = s02_verify_ms,
            s03_len = tv_s03_bytes.len(),
            s03_sha = tv_s03_sha,
            s03_hdr_sha = s03_hdr_sha,
            empty_sha = hex_encode(&EMPTY_SHA256),
            s03_create_ms = tv_s03_create_ms,
            s03_unlock_ms = s03_unlock_ms,
            s03_verify_ms = s03_verify_ms,
            d01_len = tv_d01_bytes.len(),
            d01_sha = tv_d01_sha,
            d01_hdr_sha = d01_hdr_sha,
            d01_entries = d01_entry_json.join(",\n"),
            d01_create_ms = tv_d01_create_ms,
            d01_unlock_ms = d01_unlock_ms,
            d01_verify_ms = d01_verify_ms,
            d01_02_sha = tv_d01_02_sha,
            d01_02_hdr_sha = d01_02_hdr_sha,
            d01_02_s1 = TV_D01_02_OBJ1_SEED,
            d01_02_s2 = TV_D01_02_OBJ2_SEED,
            d01_02_s3 = TV_D01_02_OBJ3_SEED,
            obj1_sha = obj1_sha,
            obj2_sha = obj2_sha,
            obj3_sha = obj3_sha,
            last_chunk_sha = last_chunk_sha,
            d01_02_last_chunk_calls = d01_02_last_chunk_calls,
            d01_02_last_chunk_bytes = d01_02_last_chunk_bytes,
            d01_02_create_ms = d01_02_create_ms,
            d01_02_unlock_ms = d01_02_unlock_ms,
            d01_02_last_chunk_ms = d01_02_last_chunk_ms,
            d01_02_verify_ms = d01_02_verify_ms,
            rss_before = rss_before_d01_02
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_owned()),
            rss_after_create = rss_after_create_d01_02
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_owned()),
            rss_after_verify = rss_after_verify_d01_02
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_owned()),
            d01_03_hdr_sha = hex_encode(&d01_03_hdr_sha),
            d01_03_s2 = TV_D01_03_OBJ2_SEED,
            d01_03_s3 = TV_D01_03_OBJ3_SEED,
            pa_sha = sha256_hex(&plain_a),
            pb_sha = sha256_hex(&plain_b),
            ct_a_sha = ct_a_sha,
            ct_b_sha = ct_b_sha,
            d01_03_unlock_ms = d01_03_unlock_ms,
        );
        let summary_path = out_dir.summary_json_path();
        if let Some(parent) = summary_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&summary_path, json.as_bytes()).unwrap();

        eprintln!("STAGE_B_SUMMARY:");
        eprintln!("  TV-S01-01.apate: {} B sha256={}", tv_s01_bytes.len(), tv_s01_sha);
        eprintln!(
            "  TV-S02-BASE-2CHUNK.apate: {} B sha256={}",
            tv_s02_bytes.len(),
            tv_s02_sha
        );
        eprintln!("  TV-S03-01.apate: {} B sha256={}", tv_s03_bytes.len(), tv_s03_sha);
        eprintln!("  TV-D01-01.apate: {} B sha256={}", tv_d01_bytes.len(), tv_d01_sha);
        eprintln!(
            "  TV-D01-02 (in-mem): 18879636 B sha256={} create={:.1}ms unlock={:.1}ms last_chunk={:.3}ms verify={:.1}ms rss_after_verify={:?}",
            tv_d01_02_sha,
            d01_02_create_ms,
            d01_02_unlock_ms,
            d01_02_last_chunk_ms,
            d01_02_verify_ms,
            rss_after_verify_d01_02
        );
        eprintln!(
            "  TV-D01-03 (sparse >4GiB): 4294975520 B header_sha256={} ct_a_sha={} ct_b_sha={} unlock={:.1}ms",
            hex_encode(&d01_03_hdr_sha),
            ct_a_sha,
            ct_b_sha,
            d01_03_unlock_ms
        );
    });
}
