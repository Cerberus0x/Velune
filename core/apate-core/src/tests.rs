//! Comprehensive unit test suite for `apate-core` covering all P1-06 requirements,
//! Review refinements #1–#7, security hardening #1–#4, and VECTOR-PLAN Stage A/B vectors.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::budget::{cancel, Budget, CancelToken};
use crate::chunk::seal_chunk_in_place;
use crate::constants::*;
use crate::create::{
    create, create_with_deterministic_materials, plan_create, AppearanceSpec, CreateCredentials,
    CreateOptions, ExclusionReason, SourceInput, SourceInputKind, TargetCapabilities,
    ThumbnailInput, VerificationStatus,
};
use crate::error::{ApateError, ApateErrorCode, CleanupReport, STATUS_OK};
use crate::export::{
    contains_bidi_control, export, is_windows_reserved_name, plan_export, plan_export_with_probe,
    ExistingFilePolicy, ExistingTargetProbe, ExportPolicy, ExportScope, ExportSelection,
    NoopExistingTargetProbe, PlannedItemAction, RenamePolicy, RenameReason, TargetFsProfile,
};
use crate::header::PublicHeader;
use crate::inspect::{inspect, InspectMode, InspectResult, V1Confidence};
use crate::io::{
    ArchiveTargetSink, EntityIdentity, ExportFileWriter, ExportTargetSink, MemoryArchiveSink,
    MemoryDataSource, MemorySource, NoopProgress, ProgressEvent, ProgressSink, RandomAccessSource,
    RandomReadAt, ReopenableDataSource,
};
use crate::kdf::{
    derive_argon2id_raw_key, derive_manifest_key, derive_object_stream_context,
    derive_passphrase_kek, derive_recovery_kek, GlobalKdfGuard, KdfProfile,
};
use crate::manifest::{
    encode_manifest_plain, is_valid_mime_bytes, seal_manifest_envelope, EntryKind, ManifestEntry,
};
use crate::recovery_key::{format_recovery_key, generate_recovery_key, parse_recovery_key};
use crate::rng::{synth_stream, DeterministicCryptoMaterials};
use crate::session::{
    list, lock, read_at, unlock, verify_all, ListQuery, ListSort, SessionHandle, UnlockCredential,
    VerifyStatus,
};

// Serialize KDF-using tests in this module because GLOBAL_KDF_IN_FLIGHT is process-global
// (`max_concurrent_kdf = 1`) and `cargo test` runs tests across multiple threads!
static TEST_KDF_MUTEX: Mutex<()> = Mutex::new(());

fn with_kdf_test_lock<R>(f: impl FnOnce() -> R) -> R {
    let _g = TEST_KDF_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

/// Counting wrapper over `RandomReadAt` to assert exact read counts and 0-read pre-cancel.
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

    fn read_calls(&self) -> u64 {
        self.read_calls.load(Ordering::SeqCst)
    }

    fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::SeqCst)
    }

    fn reset(&self) {
        self.read_calls.store(0, Ordering::SeqCst);
        self.bytes_read.store(0, Ordering::SeqCst);
    }
}

impl RandomReadAt for CountingSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn can_seek(&self) -> bool {
        self.inner.can_seek()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        self.bytes_read.fetch_add(buf.len() as u64, Ordering::SeqCst);
        self.inner.read_exact_at(offset, buf)
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        self.inner.entity_id()
    }
}

struct MemoryExportWriter {
    rel_path: String,
    buf: Vec<u8>,
    target_files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    bytes_written: Arc<AtomicU64>,
    aborted_count: Arc<AtomicUsize>,
    fail_after_bytes: Option<u64>,
    fail_error: Option<ApateErrorCode>,
    cancel_after_first_write: Option<CancelToken>,
}

impl ExportFileWriter for MemoryExportWriter {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        if let Some(limit) = self.fail_after_bytes {
            if self.buf.len() as u64 + buf.len() as u64 > limit {
                return Err(match self.fail_error.unwrap_or(ApateErrorCode::ResourceLimit) {
                    ApateErrorCode::ResourceLimit => {
                        ApateError::resource_limit("injected_disk_full", "simulated storage full", None)
                    }
                    _ => ApateError::io("injected_write_err", "simulated write error"),
                });
            }
        }
        self.buf.extend_from_slice(buf);
        self.bytes_written.fetch_add(buf.len() as u64, Ordering::SeqCst);
        if let Some(ref tok) = self.cancel_after_first_write {
            tok.cancel();
        }
        Ok(())
    }

    fn commit(self: Box<Self>) -> Result<(), ApateError> {
        let mut map = self.target_files.lock().unwrap();
        map.insert(self.rel_path, self.buf);
        Ok(())
    }

    fn abort_and_cleanup(mut self: Box<Self>) -> CleanupReport {
        self.buf.clear();
        self.aborted_count.fetch_add(1, Ordering::SeqCst);
        CleanupReport::deleted()
    }
}

struct SharedMemoryExportSink {
    dirs: Vec<String>,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    entity_ids: HashMap<String, EntityIdentity>,
    bytes_written: Arc<AtomicU64>,
    aborted_count: Arc<AtomicUsize>,
    fail_after_bytes: Option<u64>,
    fail_error: Option<ApateErrorCode>,
    cancel_after_first_write: Option<CancelToken>,
}

impl SharedMemoryExportSink {
    fn new() -> Self {
        Self {
            dirs: Vec::new(),
            files: Arc::new(Mutex::new(HashMap::new())),
            entity_ids: HashMap::new(),
            bytes_written: Arc::new(AtomicU64::new(0)),
            aborted_count: Arc::new(AtomicUsize::new(0)),
            fail_after_bytes: None,
            fail_error: None,
            cancel_after_first_write: None,
        }
    }
}

impl ExportTargetSink for SharedMemoryExportSink {
    fn exists(&self, target_rel_path: &str) -> Result<bool, ApateError> {
        Ok(self.files.lock().unwrap().contains_key(target_rel_path))
    }

    fn create_dir(&mut self, target_rel_path: &str) -> Result<(), ApateError> {
        self.dirs.push(target_rel_path.to_owned());
        Ok(())
    }

    fn begin_file(
        &mut self,
        target_rel_path: &str,
        _mtime_unix_ms: Option<i64>,
    ) -> Result<Box<dyn ExportFileWriter>, ApateError> {
        Ok(Box::new(MemoryExportWriter {
            rel_path: target_rel_path.to_owned(),
            buf: Vec::new(),
            target_files: self.files.clone(),
            bytes_written: self.bytes_written.clone(),
            aborted_count: self.aborted_count.clone(),
            fail_after_bytes: self.fail_after_bytes,
            fail_error: self.fail_error,
            cancel_after_first_write: self.cancel_after_first_write.clone(),
        }))
    }

    fn target_entity_id(&self, target_rel_path: &str) -> Option<EntityIdentity> {
        self.entity_ids.get(target_rel_path).cloned()
    }
}

fn build_tv_s01_01_archive() -> (Vec<u8>, String) {
    let cancel = CancelToken::new();
    let budget = Budget::standard();
    let sources = vec![SourceInput {
        rel_path: "hello.txt".to_owned(),
        kind: SourceInputKind::File {
            data: Arc::new(MemoryDataSource::new(b"Hello, Apate!".to_vec())),
            mime: Some("text/plain".to_owned()),
            mtime_unix_ms: Some(1_766_448_000_000),
            capture_unix_ms: None,
            thumbnail: None,
        },
        entity_id: None,
    }];
    let options = CreateOptions {
        chunk_size: 65_536,
        enable_recovery_key: true,
        kdf_profile: KdfProfile::Standard,
        created_unix_ms: 1_766_448_000_000,
    };
    let plan = plan_create(
        &sources,
        &AppearanceSpec::StandaloneApate,
        &TargetCapabilities {
            target_entity_id: None,
            supports_readback: true,
        },
        &options,
        &budget,
        &cancel,
    )
    .expect("plan_create TV-S01-01");
    let creds = CreateCredentials {
        passphrase: Zeroizing::new(b"apate-v2-test-passphrase".to_vec()),
        kdf_profile: KdfProfile::Standard,
        enable_recovery_key: true,
    };
    let materials = DeterministicCryptoMaterials::vector_plan_template_a(true);
    let mut sink = MemoryArchiveSink::new(true);
    let mut progress = NoopProgress;
    let res = create_with_deterministic_materials(
        &plan,
        &creds,
        &AppearanceSpec::StandaloneApate,
        materials,
        &mut sink,
        &mut progress,
        &cancel,
    )
    .expect("create TV-S01-01");
    assert_eq!(res.verification_status, VerificationStatus::VerifiedAll);
    let rk = res.recovery_key.expect("recovery key").to_string();
    (sink.into_bytes(), rk)
}

fn build_tv_s02_base_2chunk() -> (Vec<u8>, Vec<u8>) {
    let cancel = CancelToken::new();
    let budget = Budget::standard();
    let plain = synth_stream(0x4150_4154_4556_3201, 131_072);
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
    let options = CreateOptions {
        chunk_size: 65_536,
        enable_recovery_key: false,
        kdf_profile: KdfProfile::LowMemory,
        created_unix_ms: 0,
    };
    let plan = plan_create(
        &sources,
        &AppearanceSpec::StandaloneApate,
        &TargetCapabilities {
            target_entity_id: None,
            supports_readback: true,
        },
        &options,
        &budget,
        &cancel,
    )
    .unwrap();
    let creds = CreateCredentials {
        passphrase: Zeroizing::new(b"apate-v2-test-passphrase".to_vec()),
        kdf_profile: KdfProfile::LowMemory,
        enable_recovery_key: false,
    };
    let mut sink = MemoryArchiveSink::new(true);
    let mut progress = NoopProgress;
    let res = create_with_deterministic_materials(
        &plan,
        &creds,
        &AppearanceSpec::StandaloneApate,
        DeterministicCryptoMaterials::vector_plan_template_a(false),
        &mut sink,
        &mut progress,
        &cancel,
    )
    .unwrap();
    assert_eq!(res.archive_total_len, 131_546);
    (sink.into_bytes(), plain)
}

fn recompute_header_sha256(archive: &mut [u8], header_total_len: usize) {
    let mut h = Sha256::new();
    h.update(&archive[0..96]);
    h.update(&archive[128..header_total_len]);
    let digest: [u8; 32] = h.finalize().into();
    archive[96..128].copy_from_slice(&digest);
}

#[test]
fn test_error_codes_0_to_17_mapping_and_names() {
    assert_eq!(STATUS_OK, 0);
    assert_eq!(ApateErrorCode::from_u32(0), None);
    assert_eq!(ApateErrorCode::from_u32(18), None);
    assert_eq!(ApateErrorCode::ALL.len(), 17);

    let expected: [(u32, ApateErrorCode, &str); 17] = [
        (1, ApateErrorCode::Unsupported, "UNSUPPORTED"),
        (2, ApateErrorCode::Corrupt, "CORRUPT"),
        (3, ApateErrorCode::AuthFailed, "AUTH_FAILED"),
        (4, ApateErrorCode::OutOfBounds, "OUT_OF_BOUNDS"),
        (5, ApateErrorCode::Cancelled, "CANCELLED"),
        (6, ApateErrorCode::ResourceLimit, "RESOURCE_LIMIT"),
        (7, ApateErrorCode::Io, "IO"),
        (8, ApateErrorCode::StructureOnlyV1, "STRUCTURE_ONLY_V1"),
        (9, ApateErrorCode::ReauthRequired, "REAUTH_REQUIRED"),
        (10, ApateErrorCode::LocalCopyRequired, "LOCAL_COPY_REQUIRED"),
        (11, ApateErrorCode::WriteUnverified, "WRITE_UNVERIFIED"),
        (12, ApateErrorCode::SourceChanged, "SOURCE_CHANGED"),
        (13, ApateErrorCode::NoApatePayload, "NO_APATE_PAYLOAD"),
        (14, ApateErrorCode::SameSourceTarget, "SAME_SOURCE_TARGET"),
        (15, ApateErrorCode::InvalidPath, "INVALID_PATH"),
        (16, ApateErrorCode::SessionLocked, "SESSION_LOCKED"),
        (17, ApateErrorCode::InvalidArgument, "INVALID_ARGUMENT"),
    ];

    for (idx, (code, variant, name)) in expected.iter().enumerate() {
        assert_eq!(ApateErrorCode::ALL[idx], *variant);
        assert_eq!(variant.as_u32(), *code);
        assert_eq!(variant.as_exit_code(), *code as i32);
        assert_eq!(variant.constant_name(), *name);
        assert_eq!(ApateErrorCode::from_u32(*code), Some(*variant));
    }
}

#[test]
fn test_error_codes_8_9_10_core_triggers() {
    let cancel = CancelToken::new();
    let budget = Budget::standard();

    // 8: STRUCTURE_ONLY_V1
    let mut v1_like = vec![0x42u8; 20];
    let m: i32 = 8; // 1 <= 8 < 306783378, L=20 -> N = 20 - 8 - 4 = 8
    v1_like[16..20].copy_from_slice(&m.to_le_bytes());
    let src_v1 = MemorySource::new(v1_like);
    let res = inspect(&src_v1, InspectMode::Auto, &budget, &cancel).unwrap();
    assert_eq!(
        res,
        InspectResult::LegacyV1 {
            confidence: V1Confidence::StructureOnly,
            mask_id: None,
            expected_layer_plain_len: 8,
        }
    );
    let err8 = res.require_confirmed_v1(false).unwrap_err();
    assert_eq!(err8.code, ApateErrorCode::StructureOnlyV1);
    assert_eq!(err8.code.as_u32(), 8);
    assert!(res.require_confirmed_v1(true).is_ok());

    // 9: REAUTH_REQUIRED
    let perm_io = io::Error::new(
        io::ErrorKind::PermissionDenied,
        "content://com.android.externalstorage/SECRET_DOC_URI",
    );
    let err9 = ApateError::from_io_error(&perm_io, "saf_read_failed");
    assert_eq!(err9.code, ApateErrorCode::ReauthRequired);
    assert_eq!(err9.code.as_u32(), 9);
    assert!(!err9.safe_message.contains("SECRET_DOC_URI"));
    assert!(!err9.safe_message.contains("content://"));

    // 10: LOCAL_COPY_REQUIRED (non-seekable source -> 0 reads!)
    let unseekable = Arc::new(CountingSource::new(Arc::new(
        MemorySource::new(vec![0u8; 256]).with_can_seek(false),
    )));
    let err10 = inspect(unseekable.as_ref(), InspectMode::Auto, &budget, &cancel).unwrap_err();
    assert_eq!(err10.code, ApateErrorCode::LocalCopyRequired);
    assert_eq!(err10.code.as_u32(), 10);
    assert_eq!(unseekable.read_calls(), 0);

    let err10_unlock = unlock(
        unseekable.clone(),
        UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
        &budget,
        &cancel,
    )
    .unwrap_err();
    assert_eq!(err10_unlock.code, ApateErrorCode::LocalCopyRequired);
    assert_eq!(unseekable.read_calls(), 0);
}

#[test]
fn test_error_sanitization_never_leaks_secrets_or_paths() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let secret_pw = "SUPER_SECRET_PASSPHRASE_XYZ987";
        let secret_rk = "APV2-ZZZZ-YYYY-XXXX-WWWW-VVVV-TTTT-SSSS-RRRR-QQQQ-PPPP-NNNN-MMMM-KKKK-JJJJ";
        let secret_path = "/Users/alice/PrivateTaxReturns2026/secret_file.pdf";
        let secret_uri = "content://com.example.provider/tree/primary%3APrivate";

        let (archive, _) = build_tv_s01_01_archive();
        let src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(archive));

        let mut errors: Vec<ApateError> = Vec::new();
        errors.push(
            unlock(
                src.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(secret_pw.as_bytes().to_vec())),
                &budget,
                &cancel,
            )
            .unwrap_err(),
        );
        errors.push(
            unlock(
                src.clone(),
                UnlockCredential::RecoveryKey(Zeroizing::new(secret_rk.to_owned())),
                &budget,
                &cancel,
            )
            .unwrap_err(),
        );
        errors.push(
            plan_create(
                &[SourceInput {
                    rel_path: secret_path.to_owned(),
                    kind: SourceInputKind::Dir,
                    entity_id: None,
                }],
                &AppearanceSpec::StandaloneApate,
                &TargetCapabilities::default(),
                &CreateOptions::default(),
                &budget,
                &cancel,
            )
            .err()
            .unwrap(),
        );
        errors.push(ApateError::from_io_error(
            &io::Error::other(format!("{secret_path} {secret_uri}")),
            "io_test",
        ));

        for err in &errors {
            let rendered = format!("{err} | {err:?}");
            for needle in [secret_pw, secret_rk, secret_path, secret_uri, "alice", "PrivateTax"] {
                assert!(
                    !rendered.contains(needle),
                    "sanitized error leaked sensitive string `{needle}`: {rendered}"
                );
            }
        }
    });
}

#[test]
fn test_tv_kdf_01_02_03_passphrase_rules_and_bounds() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let salt = [0x11u8; 16];
        let snap = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ];

        // TV-KDF-01 & TV-KDF-02 deterministic derivation
        let raw_std = derive_argon2id_raw_key(
            b"apate-v2-test-passphrase",
            &salt,
            KdfProfile::Standard,
            MAX_KDF_MEM_KIB,
        )
        .unwrap();
        let raw_std2 = derive_argon2id_raw_key(
            b"apate-v2-test-passphrase",
            &salt,
            KdfProfile::Standard,
            MAX_KDF_MEM_KIB,
        )
        .unwrap();
        assert_eq!(*raw_std, *raw_std2);
        let kek_std = derive_passphrase_kek(&raw_std, &snap).unwrap();
        assert_ne!(*kek_std, [0u8; 32]);

        let raw_low = derive_argon2id_raw_key(
            b"apate-v2-test-passphrase",
            &salt,
            KdfProfile::LowMemory,
            DEFAULT_RESTRICTED_KDF_MEM_KIB,
        )
        .unwrap();
        assert_ne!(*raw_low, *raw_std);

        // TV-KDF-03a: leading/trailing spaces preserved (NO trim)
        let pw_spaces = "  中文密码 🔐  ";
        assert_eq!(pw_spaces.len(), 21);
        let pw_trimmed = "中文密码 🔐";
        assert_eq!(pw_trimmed.len(), 17);

        let sources = vec![SourceInput {
            rel_path: "a.txt".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(b"ok".to_vec())),
                mime: None,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        }];
        let opts_low = CreateOptions {
            kdf_profile: KdfProfile::LowMemory,
            ..CreateOptions::default()
        };
        let plan = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: true,
            },
            &opts_low,
            &budget,
            &cancel,
        )
        .unwrap();
        let mut sink = MemoryArchiveSink::new(true);
        let mut prog = NoopProgress;
        create(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(pw_spaces.as_bytes().to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut prog,
            &cancel,
        )
        .unwrap();
        let arc_spaces: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(sink.into_bytes()));
        assert!(unlock(
            arc_spaces.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(pw_spaces.as_bytes().to_vec())),
            &budget,
            &cancel
        )
        .is_ok());
        assert_eq!(
            unlock(
                arc_spaces.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(pw_trimmed.as_bytes().to_vec())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );

        // TV-KDF-03b: NFC vs NFD (NO normalization)
        let nfc = "caf\u{00E9}";
        let nfd = "cafe\u{0301}";
        assert_eq!(nfc.len(), 5);
        assert_eq!(nfd.len(), 6);
        let mut sink2 = MemoryArchiveSink::new(true);
        create(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(nfc.as_bytes().to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink2,
            &mut prog,
            &cancel,
        )
        .unwrap();
        let arc_nfc: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(sink2.into_bytes()));
        assert!(unlock(
            arc_nfc.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(nfc.as_bytes().to_vec())),
            &budget,
            &cancel
        )
        .is_ok());
        assert_eq!(
            unlock(
                arc_nfc.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(nfd.as_bytes().to_vec())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );

        // TV-KDF-03c: 4096 OK, 4097 RESOURCE_LIMIT, 0 B create=INVALID_ARGUMENT / unlock=AUTH_FAILED
        let mut sink3 = MemoryArchiveSink::new(true);
        assert!(create(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(vec![b'a'; 4096]),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink3,
            &mut prog,
            &cancel,
        )
        .is_ok());
        let arc_4096: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(sink3.into_bytes()));
        assert!(unlock(
            arc_4096.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(vec![b'a'; 4096])),
            &budget,
            &cancel
        )
        .is_ok());
        assert_eq!(
            unlock(
                arc_4096.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(vec![b'a'; 4097])),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::ResourceLimit
        );
        assert_eq!(
            unlock(
                arc_4096.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(Vec::new())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );
        let mut sink4 = MemoryArchiveSink::new(true);
        assert_eq!(
            create(
                &plan,
                &CreateCredentials {
                    passphrase: Zeroizing::new(vec![b'a'; 4097]),
                    kdf_profile: KdfProfile::LowMemory,
                    enable_recovery_key: false,
                },
                &AppearanceSpec::StandaloneApate,
                &mut sink4,
                &mut prog,
                &cancel,
            )
            .err()
            .unwrap()
            .code,
            ApateErrorCode::ResourceLimit
        );
        assert_eq!(
            create(
                &plan,
                &CreateCredentials {
                    passphrase: Zeroizing::new(Vec::new()),
                    kdf_profile: KdfProfile::LowMemory,
                    enable_recovery_key: false,
                },
                &AppearanceSpec::StandaloneApate,
                &mut sink4,
                &mut prog,
                &cancel,
            )
            .err()
            .unwrap()
            .code,
            ApateErrorCode::InvalidArgument
        );
    });
}

#[test]
fn test_global_kdf_concurrency_returns_resource_limit_immediately() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let (archive, _) = build_tv_s01_01_archive();
        let src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(archive));

        // Hold process-global KDF slot; concurrent unlock MUST fail immediately with RESOURCE_LIMIT(6)
        // without blocking or allocating Argon2id memory!
        let guard = GlobalKdfGuard::try_acquire().expect("acquire global KDF slot");
        assert!(GlobalKdfGuard::is_busy());

        let t0 = Instant::now();
        let err = unlock(
            src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap_err();
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        assert_eq!(err.reason, "concurrent_kdf_limit_exceeded");
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "contended KDF must fail immediately without queueing"
        );

        // Concurrent create MUST also fail immediately with RESOURCE_LIMIT(6)!
        let plan = plan_create(
            &[],
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities::default(),
            &CreateOptions {
                kdf_profile: KdfProfile::LowMemory,
                ..CreateOptions::default()
            },
            &budget,
            &cancel,
        )
        .unwrap();
        let mut sink = MemoryArchiveSink::new(false);
        let mut prog = NoopProgress;
        let create_err = create(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut prog,
            &cancel,
        )
        .err()
        .unwrap();
        assert_eq!(create_err.code, ApateErrorCode::ResourceLimit);

        drop(guard);
        assert!(!GlobalKdfGuard::is_busy());
    });
}

#[test]
fn test_tv_kdf_04_recovery_key_encoding_apv2_edge_and_checksum() {
    let mut key_a = [0u8; 32];
    for (i, b) in key_a.iter_mut().enumerate() {
        *b = i as u8;
    }
    let formatted = format_recovery_key(&key_a);
    assert_eq!(formatted.len(), 74);
    assert!(formatted.starts_with("APV2-"));
    assert_eq!(*parse_recovery_key(&formatted).unwrap(), key_a);

    // Lowercase, stripped hyphens, whitespace/newlines, O/I/L tolerance
    let messy = format!(
        "  apv2 {} \n\t",
        formatted[5..].replace('-', "").to_lowercase().replace('0', "o").replace('1', "l")
    );
    assert_eq!(*parse_recovery_key(&messy).unwrap(), key_a);

    // Critical boundary case: 32-byte key whose 56-char Crockford Base32 encoding starts with "APV2"!
    // A=10(01010), P=22(10110), V=27(11011), 2=2(00010) -> 01010101 10110110 0010.... = 0x55, 0xB6, 0x20
    let mut apv2_key = [0x33u8; 32];
    apv2_key[0] = 0x55;
    apv2_key[1] = 0xB6;
    apv2_key[2] = 0x20;
    let apv2_formatted = format_recovery_key(&apv2_key);
    assert!(
        apv2_formatted.starts_with("APV2-APV2-"),
        "expected formatted key to start with APV2-APV2-, got {}",
        *apv2_formatted
    );
    // 60-char cleaned with APV2 prefix -> strips prefix and decodes!
    assert_eq!(*parse_recovery_key(&apv2_formatted).unwrap(), apv2_key);
    // 56-char unprefixed starting with APV2 -> MUST NOT strip prefix!
    let unprefixed_56 = apv2_formatted[5..].replace('-', "");
    assert_eq!(unprefixed_56.len(), 56);
    assert!(unprefixed_56.starts_with("APV2"));
    assert_eq!(*parse_recovery_key(&unprefixed_56).unwrap(), apv2_key);

    // Reject 'U', truncated, and single-char tampered checksum
    let mut bad_u = formatted.to_string();
    bad_u.replace_range(5..6, "U");
    assert_eq!(
        parse_recovery_key(&bad_u).unwrap_err().code,
        ApateErrorCode::AuthFailed
    );
    assert_eq!(
        parse_recovery_key(&formatted[..73]).unwrap_err().code,
        ApateErrorCode::AuthFailed
    );
    let mut bad_ck = formatted.to_string();
    let replacement = if bad_ck.ends_with('0') { "1" } else { "0" };
    bad_ck.replace_range(73..74, replacement);
    assert_eq!(
        parse_recovery_key(&bad_ck).unwrap_err().code,
        ApateErrorCode::AuthFailed
    );

    // OS CSPRNG generation + HKDF independence
    let (rk1, fmt1) = generate_recovery_key().unwrap();
    let (rk2, _) = generate_recovery_key().unwrap();
    assert_ne!(*rk1, *rk2);
    assert_eq!(*parse_recovery_key(&fmt1).unwrap(), *rk1);
    let kek = derive_recovery_kek(&key_a, &[1u8; 16]).unwrap();
    assert_ne!(*kek, [0u8; 32]);
}

#[test]
fn test_tv_s01_01_02_03_exact_layout_dual_slot_and_restricted_budget() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let (archive, rk) = build_tv_s01_01_archive();

        // Verify exact Stage A layout from VECTOR-PLAN.md §3.2
        assert_eq!(archive.len(), 556);
        let src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(archive));
        let info = match inspect(src.as_ref(), InspectMode::Auto, &budget, &cancel).unwrap() {
            InspectResult::SafeV2Standalone(i) => i,
            other => panic!("unexpected inspect result: {other:?}"),
        };
        assert_eq!(info.slot_count, 2);
        assert!(info.has_recovery_slot);
        assert_eq!(info.manifest_ciphertext_len, 211);
        assert_eq!(info.payload_region_len, 29);
        assert_eq!(info.archive_total_len, 556);
        assert!(!info.exceeds_kdf_budget);

        // Unlock via Passphrase
        let s1 = unlock(
            src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let page = list(&s1, &ListQuery::default(), &cancel).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].name, "hello.txt");
        assert_eq!(page.items[0].plain_len, 13);
        let mut buf = [0u8; 32];
        let n = read_at(&s1, 1, 0, &mut buf, &cancel).unwrap();
        assert_eq!(&buf[..n], b"Hello, Apate!");
        lock(&s1).unwrap();

        // TV-S01-03: restricted budget (32 MiB) on Standard (64 MiB) archive
        let restricted = Budget::restricted();
        let info_r = match inspect(src.as_ref(), InspectMode::Auto, &restricted, &cancel).unwrap() {
            InspectResult::SafeV2Standalone(i) => i,
            _ => panic!("expected SafeV2Standalone"),
        };
        assert!(info_r.exceeds_kdf_budget);
        assert!(info_r.has_recovery_slot);
        assert_eq!(info_r.kdf_mem_kib, 65_536);

        // Passphrase unlock MUST fail before Argon2id allocation with RESOURCE_LIMIT(6)
        assert_eq!(
            unlock(
                src.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
                &restricted,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::ResourceLimit
        );

        // Recovery key unlock SUCCEEDS on restricted 32 MiB device!
        let s_rec = unlock(
            src.clone(),
            UnlockCredential::RecoveryKey(Zeroizing::new(rk.clone())),
            &restricted,
            &cancel,
        )
        .unwrap();
        let mut buf2 = [0u8; 13];
        let n2 = read_at(&s_rec, 1, 0, &mut buf2, &cancel).unwrap();
        assert_eq!(&buf2[..n2], b"Hello, Apate!");
        lock(&s_rec).unwrap();

        let mut prog = NoopProgress;
        let vr = verify_all(
            src,
            UnlockCredential::RecoveryKey(Zeroizing::new(rk)),
            &restricted,
            &mut prog,
            &cancel,
        )
        .unwrap();
        assert_eq!(vr.status, VerifyStatus::VerifiedAll);
        assert_eq!(vr.files_verified_count, 1);
    });
}

#[test]
fn test_tv_s02_tampering_version_anti_fallback_and_sentinel() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let (base, rk) = build_tv_s01_01_archive();

        // Budget.max_header_bytes < 128 passes validate() but returns RESOURCE_LIMIT(6) with 0 reads!
        let tiny_hdr_budget = Budget {
            max_header_bytes: 64,
            ..Budget::standard()
        };
        assert!(tiny_hdr_budget.validate().is_ok());
        let counting = Arc::new(CountingSource::new(Arc::new(MemorySource::new(base.clone()))));
        assert_eq!(
            inspect(counting.as_ref(), InspectMode::Auto, &tiny_hdr_budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::ResourceLimit
        );
        assert_eq!(counting.read_calls(), 0);

        // TV-S02-01: wrong passphrase -> AUTH_FAILED(3)
        assert_eq!(
            unlock(
                Arc::new(MemorySource::new(base.clone())),
                UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrasX".to_vec())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );

        // TV-S02-02: valid-checksum wrong recovery key -> AUTH_FAILED(3)
        let (_, other_rk) = generate_recovery_key().unwrap();
        assert_eq!(
            unlock(
                Arc::new(MemorySource::new(base.clone())),
                UnlockCredential::RecoveryKey(other_rk),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );

        // TV-S02-03: flip offset 24 (optional_features) WITHOUT updating header_sha256 -> CORRUPT(2)
        let mut m03 = base.clone();
        m03[24] ^= 0x01;
        assert_eq!(
            inspect(&MemorySource::new(m03), InspectMode::Auto, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );

        // TV-S02-04: flip offset 24 AND recompute header_sha256 -> inspect Ok, unlock AUTH_FAILED(3)
        let mut m04 = base.clone();
        m04[24] ^= 0x01;
        recompute_header_sha256(&mut m04, 316);
        assert!(inspect(&MemorySource::new(m04.clone()), InspectMode::Auto, &budget, &cancel).is_ok());
        assert_eq!(
            unlock(
                Arc::new(MemorySource::new(m04)),
                UnlockCredential::RecoveryKey(Zeroizing::new(rk.clone())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );

        // TV-S02-05: flip offset 315 (unused Slot 1 last byte) AND recompute header_sha256 ->
        // Passphrase unlock unwraps DEK from Slot 0, then manifest AEAD catches tamper -> AUTH_FAILED(3)!
        let mut m05 = base.clone();
        m05[315] ^= 0x01;
        recompute_header_sha256(&mut m05, 316);
        assert!(inspect(&MemorySource::new(m05.clone()), InspectMode::Auto, &budget, &cancel).is_ok());
        assert_eq!(
            unlock(
                Arc::new(MemorySource::new(m05)),
                UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );

        // TV-S02-06: flip manifest ciphertext bit at offset 350 -> AUTH_FAILED(3)
        let mut m06 = base.clone();
        m06[350] ^= 0x80;
        assert_eq!(
            unlock(
                Arc::new(MemorySource::new(m06)),
                UnlockCredential::RecoveryKey(Zeroizing::new(rk.clone())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::AuthFailed
        );

        // TV-S02-07 & TV-S02-08: 2-chunk tamper + 0xA5 sentinel zero-leakage + chunk swap!
        let (two_chunk, plain2) = build_tv_s02_base_2chunk();
        let mut m07 = two_chunk.clone();
        m07[66_004] ^= 0x01; // chunk 1 interior
        let src07: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(m07));
        let s07 = unlock(
            src07.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        // Chunk 0 still reads cleanly
        let mut c0 = vec![0u8; 64];
        assert_eq!(read_at(&s07, 1, 0, &mut c0, &cancel).unwrap(), 64);
        assert_eq!(&c0, &plain2[..64]);
        // Chunk 1 read into 0xA5 sentinel MUST fail AUTH_FAILED(3) with 0 bytes modified!
        let mut sentinel_buf = vec![0xA5u8; 4096];
        let err07 = read_at(&s07, 1, 65_536, &mut sentinel_buf, &cancel).unwrap_err();
        assert_eq!(err07.code, ApateErrorCode::AuthFailed);
        assert_eq!(err07.chunk_index, Some(1));
        assert!(
            sentinel_buf.iter().all(|&b| b == 0xA5),
            "0xA5 sentinel polluted on chunk 1 AEAD failure!"
        );
        // Cross-chunk read spanning chunk 0 (valid) + chunk 1 (corrupt) MUST ALSO leave 0xA5 untouched!
        let mut cross_sentinel = vec![0xA5u8; 256];
        let err07_cross = read_at(&s07, 1, 65_450, &mut cross_sentinel, &cancel).unwrap_err();
        assert_eq!(err07_cross.code, ApateErrorCode::AuthFailed);
        assert!(
            cross_sentinel.iter().all(|&b| b == 0xA5),
            "0xA5 sentinel polluted on cross-chunk AEAD failure!"
        );
        lock(&s07).unwrap();

        // verify_all returns Ok(VerifyAllReport { status: Failed, first_failure: chunk 1 AUTH_FAILED })
        let mut prog = NoopProgress;
        let rep07 = verify_all(
            src07,
            UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
            &budget,
            &mut prog,
            &cancel,
        )
        .unwrap();
        assert_eq!(rep07.status, VerifyStatus::Failed);
        let ff = rep07.first_failure.unwrap();
        assert_eq!(ff.object_id, 1);
        assert_eq!(ff.chunk_index, Some(1));
        assert_eq!(ff.error_code, ApateErrorCode::AuthFailed);

        // TV-S02-08: swap chunk 0 [442..65_994) and chunk 1 [65_994..131_546)
        let mut m08 = two_chunk.clone();
        let chunk0_bytes = two_chunk[442..65_994].to_vec();
        let chunk1_bytes = two_chunk[65_994..131_546].to_vec();
        m08[442..65_994].copy_from_slice(&chunk1_bytes);
        m08[65_994..131_546].copy_from_slice(&chunk0_bytes);
        let rep08 = verify_all(
            Arc::new(MemorySource::new(m08)),
            UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
            &budget,
            &mut prog,
            &cancel,
        )
        .unwrap();
        assert_eq!(rep08.status, VerifyStatus::Failed);
        assert_eq!(rep08.first_failure.unwrap().error_code, ApateErrorCode::AuthFailed);

        // TV-S02-09 (truncate 1 B) & TV-S02-10 (append 1 B) -> CORRUPT(2), NEVER fallback V1
        assert_eq!(
            inspect(&MemorySource::new(base[..555].to_vec()), InspectMode::Auto, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
        let mut m10 = base.clone();
        m10.push(0x00);
        assert_eq!(
            inspect(&MemorySource::new(m10), InspectMode::Auto, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );

        // TV-S02-11: format_major = 1, format_minor = 0 -> UNSUPPORTED(1), NEVER fallback V1
        let mut m11 = base.clone();
        m11[8..10].copy_from_slice(&1u16.to_le_bytes());
        m11[10..12].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            inspect(&MemorySource::new(m11), InspectMode::Auto, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Unsupported
        );

        // TV-S02-12a (required_features = 1 -> UNSUPPORTED) & TV-S02-12b (optional_features = MSB -> OK!)
        let mut mat12b = DeterministicCryptoMaterials::vector_plan_template_a(false);
        mat12b.optional_features = 0x8000_0000_0000_0000;
        let plan12 = plan_create(
            &[],
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: true,
            },
            &CreateOptions {
                kdf_profile: KdfProfile::LowMemory,
                ..CreateOptions::default()
            },
            &budget,
            &cancel,
        )
        .unwrap();
        let mut sink12b = MemoryArchiveSink::new(true);
        let res12b = create_with_deterministic_materials(
            &plan12,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            mat12b,
            &mut sink12b,
            &mut prog,
            &cancel,
        )
        .unwrap();
        assert_eq!(res12b.verification_status, VerificationStatus::VerifiedAll);

        let mut m12a = sink12b.into_bytes();
        m12a[16..24].copy_from_slice(&1u64.to_le_bytes());
        recompute_header_sha256(&mut m12a, 236);
        assert_eq!(
            inspect(&MemorySource::new(m12a), InspectMode::Auto, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Unsupported
        );
    });
}

/// Helper to craft a validly-authenticated Safe V2 archive with arbitrary raw manifest plaintext
/// (for testing TV-S02-13a..13g structural/anti-OOM manifest validation).
fn craft_archive_with_raw_manifest(manifest_plain: Vec<u8>, payload: Vec<u8>) -> Vec<u8> {
    let mat = DeterministicCryptoMaterials::vector_plan_template_a(false);
    let manifest_ct_len = (AEAD_NONCE_LEN + manifest_plain.len() + AEAD_TAG_LEN) as u64;
    let (header, full_hdr_bytes) = PublicHeader::build_for_create(
        mat.snapshot_id,
        65_536,
        manifest_ct_len,
        payload.len() as u64,
        0,
        0,
        KdfProfile::LowMemory,
        mat.kdf_salt,
        mat.wrap_nonce_pass,
        b"pw",
        None,
        &mat.dek,
        MAX_KDF_MEM_KIB,
    )
    .unwrap();
    let mkey = derive_manifest_key(&mat.dek, header.snapshot_id()).unwrap();
    let env = seal_manifest_envelope(
        &mkey,
        &mat.manifest_nonce,
        header.header_sha256(),
        Zeroizing::new(manifest_plain),
    )
    .unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&full_hdr_bytes);
    out.extend_from_slice(&env);
    out.extend_from_slice(&payload);
    out
}

#[test]
fn test_tv_s02_13_manifest_anti_oom_cycles_traversal_and_mime() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();

        // TV-S02-13g: anti-OOM short 48-byte manifest declaring entry_count = 1_000_000 -> CORRUPT(2), 0 OOM!
        let mut hdr48 = Vec::with_capacity(48);
        hdr48.extend_from_slice(&MANIFEST_MAGIC);
        hdr48.extend_from_slice(&1u16.to_le_bytes()); // version
        hdr48.extend_from_slice(&0u16.to_le_bytes()); // flags
        hdr48.extend_from_slice(&0i64.to_le_bytes()); // created
        hdr48.extend_from_slice(&1_000_000u32.to_le_bytes()); // entry_count
        hdr48.extend_from_slice(&0u32.to_le_bytes()); // reserved_0
        hdr48.extend_from_slice(&324u64.to_le_bytes()); // payload_region_offset = 236 + 88
        hdr48.extend_from_slice(&0u64.to_le_bytes()); // payload_region_len
        hdr48.extend_from_slice(&324u64.to_le_bytes()); // archive_total_len
        let arc_oom = craft_archive_with_raw_manifest(hdr48, Vec::new());
        assert_eq!(arc_oom.len(), 324);

        // With standard budget (max_manifest_entries = 1_000_000): hits anti-OOM -> CORRUPT(2)!
        assert_eq!(
            unlock(
                Arc::new(MemorySource::new(arc_oom.clone())),
                UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::Corrupt
        );
        // With restricted budget (max_manifest_entries = 100_000): hits budget -> RESOURCE_LIMIT(6)!
        assert_eq!(
            unlock(
                Arc::new(MemorySource::new(arc_oom)),
                UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
                &Budget::restricted(),
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::ResourceLimit
        );

        // TV-S02-13a ("..") & TV-S02-13b ("a/b") -> CORRUPT(2)
        for bad_name in ["..", "a/b", "a\\b", "."] {
            let entry = ManifestEntry::new_checked(
                1,
                0,
                EntryKind::Dir,
                0,
                0,
                0,
                0,
                None,
                None,
                [0u8; 32],
                bad_name.to_owned(),
                String::new(),
            );
            let mlen = (48 + entry.encoded_byte_len() + 40) as u64;
            let plain = encode_manifest_plain(0, 236 + mlen, 0, 236 + mlen, &[entry]);
            let arc = craft_archive_with_raw_manifest(plain.to_vec(), Vec::new());
            assert_eq!(
                unlock(
                    Arc::new(MemorySource::new(arc)),
                    UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
                    &budget,
                    &cancel
                )
                .unwrap_err()
                .code,
                ApateErrorCode::Corrupt
            );
        }

        // TV-S02-13c: directory cycle (dir1.parent=2, dir2.parent=1) -> CORRUPT(2)
        let d1 = ManifestEntry::new_checked(
            1, 2, EntryKind::Dir, 0, 0, 0, 0, None, None, [0u8; 32], "d1".into(), String::new(),
        );
        let d2 = ManifestEntry::new_checked(
            2, 1, EntryKind::Dir, 0, 0, 0, 0, None, None, [0u8; 32], "d2".into(), String::new(),
        );
        let mlen = (48 + d1.encoded_byte_len() + d2.encoded_byte_len() + 40) as u64;
        let plain_cyc = encode_manifest_plain(0, 236 + mlen, 0, 236 + mlen, &[d1, d2]);
        let arc_cyc = craft_archive_with_raw_manifest(plain_cyc.to_vec(), Vec::new());
        assert_eq!(
            unlock(
                Arc::new(MemorySource::new(arc_cyc)),
                UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::Corrupt
        );

        // TV-S02-13d (overlap) & TV-S02-13e (16 B unreferenced gap) -> CORRUPT(2)
        let f1_overlap = ManifestEntry::new_checked(
            1, 0, EntryKind::File, 0, 0, 16, 0, None, None, EMPTY_SHA256, "a".into(), String::new(),
        );
        let mlen2 = (48 + f1_overlap.encoded_byte_len() * 2 + 40) as u64;
        let p_off = 236 + mlen2;
        let e1 = ManifestEntry::new_checked(
            1, 0, EntryKind::File, 0, p_off, 16, 0, None, None, EMPTY_SHA256, "a".into(), String::new(),
        );
        let e2_overlap = ManifestEntry::new_checked(
            2, 0, EntryKind::File, 0, p_off, 16, 0, None, None, EMPTY_SHA256, "b".into(), String::new(),
        );
        let plain_ov = encode_manifest_plain(0, p_off, 16, p_off + 16, &[e1.clone(), e2_overlap]);
        let arc_ov = craft_archive_with_raw_manifest(plain_ov.to_vec(), vec![0u8; 16]);
        assert_eq!(
            unlock(
                Arc::new(MemorySource::new(arc_ov)),
                UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::Corrupt
        );

        let e2_gap = ManifestEntry::new_checked(
            2, 0, EntryKind::File, 0, p_off + 32, 16, 0, None, None, EMPTY_SHA256, "b".into(), String::new(),
        );
        let plain_gap = encode_manifest_plain(0, p_off, 48, p_off + 48, &[e1, e2_gap]);
        let arc_gap = craft_archive_with_raw_manifest(plain_gap.to_vec(), vec![0u8; 48]);
        assert_eq!(
            unlock(
                Arc::new(MemorySource::new(arc_gap)),
                UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
                &budget,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::Corrupt
        );

        // MIME strict validation (review #3)
        assert!(is_valid_mime_bytes(b"image/jpeg"));
        assert!(is_valid_mime_bytes(b"application/vnd.apate+json"));
        assert!(!is_valid_mime_bytes(b"IMAGE/jpeg"));
        assert!(!is_valid_mime_bytes(b"text"));
        assert!(!is_valid_mime_bytes(b"a/b/c"));
        assert!(!is_valid_mime_bytes(b"/jpeg"));
        assert!(!is_valid_mime_bytes(b"image/"));
        assert!(!is_valid_mime_bytes(b"image/ jpeg"));
    });
}

#[test]
fn test_tv_s03_01_empty_file_16b_final_block_and_read_at_order() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();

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
        let opts = CreateOptions {
            kdf_profile: KdfProfile::LowMemory,
            ..CreateOptions::default()
        };
        let plan = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: true,
            },
            &opts,
            &budget,
            &cancel,
        )
        .unwrap();
        let mut sink = MemoryArchiveSink::new(true);
        let mut prog = NoopProgress;
        let res = create_with_deterministic_materials(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            DeterministicCryptoMaterials::vector_plan_template_a(false),
            &mut sink,
            &mut prog,
            &cancel,
        )
        .unwrap();
        // Exact Stage A layout for TV-S03-01: 566 B!
        assert_eq!(res.archive_total_len, 566);
        let bytes = sink.into_bytes();

        let counting = Arc::new(CountingSource::new(Arc::new(MemorySource::new(bytes.clone()))));
        let session = unlock(
            counting.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        counting.reset();

        // read_at(id=2 empty.bin, offset=0, len=0) -> Ok(0) with 0 data reads!
        let mut empty_dst = [];
        assert_eq!(read_at(&session, 2, 0, &mut empty_dst, &cancel).unwrap(), 0);
        assert_eq!(counting.read_calls(), 0);

        // read_at(id=2, offset=1, len=0) -> OUT_OF_BOUNDS(4)
        assert_eq!(
            read_at(&session, 2, 1, &mut empty_dst, &cancel).unwrap_err().code,
            ApateErrorCode::OutOfBounds
        );
        // read_at(id=1 DIR, 0, 0) -> INVALID_PATH(15)
        assert_eq!(
            read_at(&session, 1, 0, &mut empty_dst, &cancel).unwrap_err().code,
            ApateErrorCode::InvalidPath
        );

        // Normal export recreates empty_dir and 0-byte empty.bin
        let ep = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::windows(),
            &ExportPolicy::default(),
            &cancel,
        )
        .unwrap();
        let mut exp_sink = SharedMemoryExportSink::new();
        let report = export(&session, &ep, &mut exp_sink, &mut prog, &cancel).unwrap();
        assert_eq!(report.succeeded_items.len(), 2);
        assert!(exp_sink.dirs.contains(&"empty_dir".to_owned()));
        assert_eq!(exp_sink.files.lock().unwrap().get("empty.bin"), Some(&Vec::new()));
        lock(&session).unwrap();

        // TV-S03-01b: flip 1 bit at offset 558 (inside empty.bin 16 B final block tag)
        let mut tampered = bytes;
        tampered[558] ^= 0x01;
        let t_src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(tampered));
        let s_t = unlock(
            t_src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        // read_at(len=0) still Ok(0) with 0 reads
        assert_eq!(read_at(&s_t, 2, 0, &mut empty_dst, &cancel).unwrap(), 0);
        // export(id=2) MUST return AUTH_FAILED(3) and NOT create empty.bin!
        let ep_t = plan_export(
            &s_t,
            &ExportSelection::ObjectIds(vec![2]),
            &TargetFsProfile::windows(),
            &ExportPolicy::default(),
            &cancel,
        )
        .unwrap();
        let mut exp_sink_t = SharedMemoryExportSink::new();
        let exp_err = export(&s_t, &ep_t, &mut exp_sink_t, &mut prog, &cancel).unwrap_err();
        assert_eq!(exp_err.code, ApateErrorCode::AuthFailed);
        assert!(!exp_sink_t.files.lock().unwrap().contains_key("empty.bin"));
        lock(&s_t).unwrap();

        // verify_all MUST return Failed(AUTH_FAILED, object_id=2, chunk_index=0)!
        let vr = verify_all(
            t_src,
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &mut prog,
            &cancel,
        )
        .unwrap();
        assert_eq!(vr.status, VerifyStatus::Failed);
        let ff = vr.first_failure.unwrap();
        assert_eq!(ff.object_id, 2);
        assert_eq!(ff.chunk_index, Some(0));
        assert_eq!(ff.error_code, ApateErrorCode::AuthFailed);
    });
}

#[test]
fn test_tv_s03_02_export_4_step_sanitization_pipeline() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();

        assert!(is_windows_reserved_name("CON"));
        assert!(is_windows_reserved_name("CON.txt"));
        assert!(is_windows_reserved_name("CON.a.b"));
        assert!(is_windows_reserved_name("CON .txt"));
        assert!(is_windows_reserved_name("nul"));
        assert!(is_windows_reserved_name("com9.tar.gz"));
        assert!(!is_windows_reserved_name("CONSOLE.txt"));
        assert!(contains_bidi_control("safe\u{202E}gpj.exe"));

        // Craft manifest with exact TV-S03-02 IDs + extra edge cases (CON.a.b, CON .txt, secondary collision, BiDi, 10-level 280 B path)
        let mut entries: Vec<ManifestEntry> = Vec::new();
        let make_empty_file = |id: u64, parent_id: u64, name: &str| {
            ManifestEntry::new_checked(
                id,
                parent_id,
                EntryKind::File,
                0,
                0,
                16,
                0,
                None,
                None,
                EMPTY_SHA256,
                name.to_owned(),
                String::new(),
            )
        };
        entries.push(make_empty_file(1, 0, "CON.txt"));
        entries.push(make_empty_file(2, 0, "NUL"));
        entries.push(make_empty_file(3, 0, "a:b*c?.txt"));
        entries.push(make_empty_file(4, 0, "Photo.JPG"));
        entries.push(make_empty_file(5, 0, "photo.jpg"));
        entries.push(make_empty_file(6, 0, "caf\u{00E9}.txt")); // NFC
        entries.push(make_empty_file(7, 0, "cafe\u{0301}.txt")); // NFD
        entries.push(make_empty_file(8, 0, "CON.a.b"));
        entries.push(make_empty_file(9, 0, "CON .txt"));
        entries.push(make_empty_file(10, 0, "trailing.. "));
        entries.push(make_empty_file(11, 0, "photo (id-12).jpg")); // triggers secondary collision for id=12
        entries.push(make_empty_file(12, 0, "PHOTO.jpg"));
        entries.push(make_empty_file(13, 0, "bidi_\u{202E}txt.exe"));

        // 9 dirs of 30 bytes + leaf "x" = 280 B total relative path
        let mut parent = 0u64;
        for lvl in 1..=9u64 {
            let id = 13 + lvl;
            let name = format!("level_{lvl:02}_xxxxxxxxxxxxxxxxxxxxx");
            assert_eq!(name.len(), 30);
            entries.push(ManifestEntry::new_checked(
                id,
                parent,
                EntryKind::Dir,
                0,
                0,
                0,
                0,
                None,
                None,
                [0u8; 32],
                name,
                String::new(),
            ));
            parent = id;
        }
        entries.push(make_empty_file(23, parent, "x"));

        // Assign contiguous payload offsets
        let plain_size: usize = 48 + entries.iter().map(|e| e.encoded_byte_len()).sum::<usize>();
        let manifest_ct_len = (plain_size + 40) as u64;
        let payload_start = 236 + manifest_ct_len;
        let mut cur = payload_start;
        let mut final_entries = Vec::new();
        for e in entries {
            if e.kind() == EntryKind::File {
                let off = cur;
                cur += 16;
                final_entries.push(ManifestEntry::new_checked(
                    e.object_id(),
                    e.parent_id(),
                    EntryKind::File,
                    0,
                    off,
                    16,
                    0,
                    None,
                    None,
                    EMPTY_SHA256,
                    e.name().to_owned(),
                    String::new(),
                ));
            } else {
                final_entries.push(e);
            }
        }
        let payload_len = cur - payload_start;
        let mplain = encode_manifest_plain(
            0,
            payload_start,
            payload_len,
            payload_start + payload_len,
            &final_entries,
        );
        let arc = craft_archive_with_raw_manifest(mplain.to_vec(), vec![0u8; payload_len as usize]);
        let session = unlock(
            Arc::new(MemorySource::new(arc)),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();

        let plan = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::windows(),
            &ExportPolicy::default(),
            &cancel,
        )
        .unwrap();

        let by_id: HashMap<u64, &str> = plan
            .items
            .iter()
            .map(|i| (i.object_id, i.mapped_rel_path.as_str()))
            .collect();

        assert_eq!(by_id[&1], "_CON.txt");
        assert_eq!(by_id[&2], "_NUL");
        assert_eq!(by_id[&3], "a_b_c_.txt");
        assert_eq!(by_id[&4], "Photo.JPG");
        assert_eq!(by_id[&5], "photo (id-5).jpg");
        assert_eq!(by_id[&6], "caf\u{00E9}.txt");
        assert_eq!(by_id[&7], "cafe\u{0301} (id-7).txt");
        assert_eq!(by_id[&8], "_CON.a.b");
        assert_eq!(by_id[&9], "_CON .txt");
        assert_eq!(by_id[&10], "trailing");
        assert_eq!(by_id[&11], "photo (id-12).jpg");
        // Secondary collision resolved cleanly without colliding with id=11!
        assert_eq!(by_id[&12], "PHOTO (id-12)-2.jpg");
        assert!(plan.bidi_warning_object_ids.contains(&13));
        // 10-level nested path (originally 280 B) truncated deterministically to <= 240 B!
        assert!(
            by_id[&23].len() <= TargetFsProfile::windows().max_path_bytes,
            "nested path len {} exceeded Windows max_path_bytes",
            by_id[&23].len()
        );

        // Policy RenamePolicy::RejectRename rejects with INVALID_PATH(15)
        let reject_policy = ExportPolicy {
            rename_policy: RenamePolicy::RejectRename,
            ..ExportPolicy::default()
        };
        assert_eq!(
            plan_export(
                &session,
                &ExportSelection::All,
                &TargetFsProfile::windows(),
                &reject_policy,
                &cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::InvalidPath
        );
        lock(&session).unwrap();
    });
}

#[test]
fn test_tv_s03_03_04_05_partial_export_symlinks_and_thumbnails() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();

        // Build archive with 2 files, 1 thumbnail (2 MiB) on file 1, and 1 excluded symlink!
        let thumb_bytes = vec![0x77u8; 2 * 1024 * 1024]; // 2 MiB
        let sources = vec![
            SourceInput {
                rel_path: "escape_link".to_owned(),
                kind: SourceInputKind::Symlink,
                entity_id: None,
            },
            SourceInput {
                rel_path: "photo.jpg".to_owned(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(b"JPEG_BYTES".to_vec())),
                    mime: Some("image/jpeg".to_owned()),
                    mtime_unix_ms: None,
                    capture_unix_ms: Some(1_766_000_000_000),
                    thumbnail: Some(ThumbnailInput {
                        mime: Some("image/jpeg".to_owned()),
                        data: Arc::new(MemoryDataSource::new(thumb_bytes.clone())),
                    }),
                },
                entity_id: None,
            },
            SourceInput {
                rel_path: "note.txt".to_owned(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(b"hello".to_vec())),
                    mime: Some("text/plain".to_owned()),
                    mtime_unix_ms: None,
                    capture_unix_ms: None,
                    thumbnail: None,
                },
                entity_id: None,
            },
        ];

        // Restricted budget (1 MiB thumbnail cap) MUST reject 2 MiB thumbnail during plan_create!
        let restricted = Budget::restricted();
        assert_eq!(
            plan_create(
                &sources,
                &AppearanceSpec::StandaloneApate,
                &TargetCapabilities::default(),
                &CreateOptions {
                    kdf_profile: KdfProfile::LowMemory,
                    ..CreateOptions::default()
                },
                &restricted,
                &cancel,
            )
            .err()
            .unwrap()
            .code,
            ApateErrorCode::ResourceLimit
        );

        let plan = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: true,
            },
            &CreateOptions {
                kdf_profile: KdfProfile::LowMemory,
                ..CreateOptions::default()
            },
            &budget,
            &cancel,
        )
        .unwrap();
        assert_eq!(plan.excluded_items.len(), 1);
        assert_eq!(plan.excluded_items[0].reason, ExclusionReason::SymlinkNotSupported);
        assert_eq!(plan.file_count, 2);
        assert_eq!(plan.thumbnail_count, 1);

        let mut sink = MemoryArchiveSink::new(true);
        let mut prog = NoopProgress;
        create(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut prog,
            &cancel,
        )
        .unwrap();
        let archive = sink.into_bytes();

        // TV-S03-05c: open with restricted max_thumbnail_bytes (1 MiB): unlock & main-file export OK,
        // ONLY read_at(thumbnail) returns RESOURCE_LIMIT(6)!
        let src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(archive.clone()));
        let s_r = unlock(
            src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &restricted,
            &cancel,
        )
        .unwrap();
        let page = list(&s_r, &ListQuery { sort_by: ListSort::ObjectIdAsc, ..ListQuery::default() }, &cancel).unwrap();
        // THUMBNAIL is NOT listed standalone; only 2 FILEs listed!
        assert_eq!(page.items.len(), 2);
        let photo_item = page.items.iter().find(|i| i.name == "photo.jpg").unwrap();
        let thumb_id = photo_item.thumbnail.as_ref().expect("thumbnail ref").object_id;

        let mut tb = [0u8; 16];
        assert_eq!(
            read_at(&s_r, thumb_id, 0, &mut tb, &cancel).unwrap_err().code,
            ApateErrorCode::ResourceLimit
        );

        // TV-S03-03: partial export of photo.jpg only -> PartialSelection, unverified_remaining = 1
        let ep = plan_export(
            &s_r,
            &ExportSelection::ObjectIds(vec![photo_item.object_id]),
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &cancel,
        )
        .unwrap();
        assert_eq!(ep.scope, ExportScope::PartialSelection);
        let mut exp_sink = SharedMemoryExportSink::new();
        let rep = export(&s_r, &ep, &mut exp_sink, &mut prog, &cancel).unwrap();
        assert_eq!(rep.scope, ExportScope::PartialSelection);
        assert_eq!(rep.unverified_remaining_count, 1);
        assert_eq!(
            exp_sink.files.lock().unwrap().get("photo.jpg").map(|v| v.as_slice()),
            Some(&b"JPEG_BYTES"[..])
        );
        lock(&s_r).unwrap();

        // TV-S03-05b: tamper thumbnail 1 bit -> verify_all fails on THUMBNAIL while photo export succeeds!
        let mut t_arc = archive;
        let thumb_off = {
            let s_std = unlock(
                Arc::new(MemorySource::new(t_arc.clone())),
                UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
                &budget,
                &cancel,
            )
            .unwrap();
            let off = s_std
                .get_entry(thumb_id)
                .unwrap()
                .unwrap()
                .payload_offset() as usize;
            lock(&s_std).unwrap();
            off
        };
        t_arc[thumb_off] ^= 0x01;
        let vr = verify_all(
            Arc::new(MemorySource::new(t_arc)),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &mut prog,
            &cancel,
        )
        .unwrap();
        assert_eq!(vr.status, VerifyStatus::Failed);
        let ff = vr.first_failure.unwrap();
        assert_eq!(ff.object_id, thumb_id);
        assert_eq!(ff.kind, EntryKind::Thumbnail);
        assert_eq!(ff.error_code, ApateErrorCode::AuthFailed);
    });
}

#[test]
fn test_tv_s04_01_02_03_04_05_cancel_cleanup_source_changed_same_source_unverified() {
    with_kdf_test_lock(|| {
        let budget = Budget::standard();
        let (two_chunk, _) = build_tv_s02_base_2chunk();
        let counting = Arc::new(CountingSource::new(Arc::new(MemorySource::new(two_chunk.clone()))));

        // TV-S04-01: Pre-cancelled token -> 0 reads, 0 writes across ALL operations!
        let pre_cancel = CancelToken::new();
        cancel(&pre_cancel).unwrap();
        assert_eq!(
            inspect(counting.as_ref(), InspectMode::Auto, &budget, &pre_cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Cancelled
        );
        assert_eq!(
            unlock(
                counting.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
                &budget,
                &pre_cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::Cancelled
        );
        let mut prog = NoopProgress;
        assert_eq!(
            verify_all(
                counting.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
                &budget,
                &mut prog,
                &pre_cancel
            )
            .unwrap_err()
            .code,
            ApateErrorCode::Cancelled
        );
        assert_eq!(
            plan_create(
                &[],
                &AppearanceSpec::StandaloneApate,
                &TargetCapabilities::default(),
                &CreateOptions::default(),
                &budget,
                &pre_cancel
            )
            .err()
            .unwrap()
            .code,
            ApateErrorCode::Cancelled
        );
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(counting.bytes_read(), 0);

        // Unlock normally, then test pre-cancel on list / read_at / plan_export / export
        let active_cancel = CancelToken::new();
        let session = unlock(
            counting.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
            &budget,
            &active_cancel,
        )
        .unwrap();
        let valid_plan = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active_cancel,
        )
        .unwrap();
        counting.reset();

        assert_eq!(
            list(&session, &ListQuery::default(), &pre_cancel).unwrap_err().code,
            ApateErrorCode::Cancelled
        );
        let mut buf = [0u8; 64];
        assert_eq!(
            read_at(&session, 1, 0, &mut buf, &pre_cancel).unwrap_err().code,
            ApateErrorCode::Cancelled
        );
        let mut exp_sink = SharedMemoryExportSink::new();
        assert_eq!(
            export(&session, &valid_plan, &mut exp_sink, &mut prog, &pre_cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Cancelled
        );
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(exp_sink.bytes_written.load(Ordering::SeqCst), 0);

        // TV-S04-02: mid-export cancel & disk-full abort_and_cleanup!
        let mid_cancel = CancelToken::new();
        let mut exp_cancel_sink = SharedMemoryExportSink::new();
        exp_cancel_sink.cancel_after_first_write = Some(mid_cancel.clone());
        let err_c = export(&session, &valid_plan, &mut exp_cancel_sink, &mut prog, &mid_cancel).unwrap_err();
        assert_eq!(err_c.code, ApateErrorCode::Cancelled);
        assert_eq!(err_c.cleanup, Some(CleanupReport::deleted()));
        assert_eq!(exp_cancel_sink.aborted_count.load(Ordering::SeqCst), 1);
        assert!(exp_cancel_sink.files.lock().unwrap().is_empty());

        let mut exp_full_sink = SharedMemoryExportSink::new();
        exp_full_sink.fail_after_bytes = Some(65_536);
        exp_full_sink.fail_error = Some(ApateErrorCode::ResourceLimit);
        let err_full = export(&session, &valid_plan, &mut exp_full_sink, &mut prog, &active_cancel).unwrap_err();
        assert_eq!(err_full.code, ApateErrorCode::ResourceLimit);
        assert_eq!(err_full.cleanup, Some(CleanupReport::deleted()));
        assert_eq!(exp_full_sink.aborted_count.load(Ordering::SeqCst), 1);
        lock(&session).unwrap();

        // TV-S04-03: SOURCE_CHANGED(12) on shrink, grow, and in-place same-length mutation!
        struct MutatingSource {
            pass1: Vec<u8>,
            pass2: Vec<u8>,
            opens: AtomicUsize,
        }
        impl ReopenableDataSource for MutatingSource {
            fn open_stream(&self) -> Result<Box<dyn Read + Send>, ApateError> {
                let n = self.opens.fetch_add(1, Ordering::SeqCst);
                let data = if n == 0 {
                    self.pass1.clone()
                } else {
                    self.pass2.clone()
                };
                Ok(Box::new(io::Cursor::new(data)))
            }
        }

        for (p1, p2) in [
            (vec![1u8; 70_000], vec![1u8; 69_000]), // shrank
            (vec![1u8; 70_000], vec![1u8; 71_000]), // grew
            (vec![1u8; 70_000], vec![2u8; 70_000]), // mutated in place (same length!)
            (Vec::new(), vec![1u8; 1]),             // grew from empty
        ] {
            let ms = Arc::new(MutatingSource {
                pass1: p1,
                pass2: p2,
                opens: AtomicUsize::new(0),
            });
            let srcs = vec![SourceInput {
                rel_path: "changing.bin".into(),
                kind: SourceInputKind::File {
                    data: ms,
                    mime: None,
                    mtime_unix_ms: None,
                    capture_unix_ms: None,
                    thumbnail: None,
                },
                entity_id: None,
            }];
            let pl = plan_create(
                &srcs,
                &AppearanceSpec::StandaloneApate,
                &TargetCapabilities::default(),
                &CreateOptions {
                    kdf_profile: KdfProfile::LowMemory,
                    ..CreateOptions::default()
                },
                &budget,
                &active_cancel,
            )
            .unwrap();
            let mut s = MemoryArchiveSink::new(true);
            let err = create(
                &pl,
                &CreateCredentials {
                    passphrase: Zeroizing::new(b"pw".to_vec()),
                    kdf_profile: KdfProfile::LowMemory,
                    enable_recovery_key: false,
                },
                &AppearanceSpec::StandaloneApate,
                &mut s,
                &mut prog,
                &active_cancel,
            )
            .err()
            .unwrap();
            assert_eq!(err.code, ApateErrorCode::SourceChanged);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            assert!(s.is_aborted());
            assert!(s.data().is_empty());
        }

        // TV-S04-04: SAME_SOURCE_TARGET(14) blocked before opening target!
        let eid = EntityIdentity::UnixDeviceInode { dev: 1, ino: 42 };
        let same_srcs = vec![SourceInput {
            rel_path: "same.bin".into(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(b"abc".to_vec()).with_entity_id(eid.clone())),
                mime: None,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: Some(eid.clone()),
        }];
        assert_eq!(
            plan_create(
                &same_srcs,
                &AppearanceSpec::StandaloneApate,
                &TargetCapabilities {
                    target_entity_id: Some(eid.clone()),
                    supports_readback: true,
                },
                &CreateOptions {
                    kdf_profile: KdfProfile::LowMemory,
                    ..CreateOptions::default()
                },
                &budget,
                &active_cancel,
            )
            .err()
            .unwrap()
            .code,
            ApateErrorCode::SameSourceTarget
        );

        // TV-S04-05: supports_readback == false -> Ok with VerificationStatus::WriteUnverified!
        let pl_unv = plan_create(
            &same_srcs,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: false,
            },
            &CreateOptions {
                kdf_profile: KdfProfile::LowMemory,
                ..CreateOptions::default()
            },
            &budget,
            &active_cancel,
        )
        .unwrap();
        let mut unv_sink = MemoryArchiveSink::new(false);
        let res_unv = create(
            &pl_unv,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut unv_sink,
            &mut prog,
            &active_cancel,
        )
        .unwrap();
        assert_eq!(res_unv.verification_status, VerificationStatus::WriteUnverified);
        assert_eq!(
            res_unv.verification_status.status_code(),
            Some(ApateErrorCode::WriteUnverified)
        );
    });
}

#[test]
fn test_tv_s04_06_concurrent_lock_during_blocking_io_stub() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let (two_chunk, _) = build_tv_s02_base_2chunk();

        // Blocking RandomReadAt stub that blocks reads >= payload_offset (442) on a Condvar.
        struct BlockingPayloadSource {
            inner: MemorySource,
            block_at_or_after: u64,
            entered_io: Barrier,
            release_pair: (Mutex<bool>, Condvar),
        }

        impl RandomReadAt for BlockingPayloadSource {
            fn len(&self) -> u64 {
                self.inner.len()
            }
            fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
                if offset >= self.block_at_or_after {
                    self.entered_io.wait();
                    let (lock, cvar) = &self.release_pair;
                    let mut released = lock.lock().unwrap();
                    while !*released {
                        released = cvar.wait(released).unwrap();
                    }
                }
                self.inner.read_exact_at(offset, buf)
            }
        }

        let blocking_src = Arc::new(BlockingPayloadSource {
            inner: MemorySource::new(two_chunk),
            block_at_or_after: 442,
            entered_io: Barrier::new(2),
            release_pair: (Mutex::new(false), Condvar::new()),
        });

        let session = unlock(
            blocking_src.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        assert!(!session.secrets_zeroized());

        let s_bg = session.clone();
        let c_bg = cancel.clone();
        let handle = thread::spawn(move || {
            let mut dst = vec![0xA5u8; 64];
            let res = read_at(&s_bg, 1, 0, &mut dst, &c_bg);
            (res, dst)
        });

        // Wait until background thread is INSIDE blocking read_exact_at (holding io_scratch!).
        blocking_src.entered_io.wait();

        // Call lock() concurrently while Thread 1 is blocked on I/O!
        let t0 = Instant::now();
        let lock_rep = lock(&session).unwrap();
        let lock_elapsed = t0.elapsed();

        assert!(
            lock_elapsed < Duration::from_millis(200),
            "lock() must NOT wait on io_scratch lock! took {:?}",
            lock_elapsed
        );
        assert!(!lock_rep.already_locked);
        assert!(lock_rep.secrets_cleared);
        assert!(session.is_locked());
        // Secrets MUST ALREADY be zeroized BEFORE the blocked I/O thread even wakes up!
        assert!(session.secrets_zeroized());

        // Idempotent repeat lock() returns Ok with already_locked == true.
        let lock_rep2 = lock(&session).unwrap();
        assert!(lock_rep2.already_locked);
        assert!(!lock_rep2.secrets_cleared);

        // Subsequent operations immediately return SESSION_LOCKED(16).
        assert_eq!(
            session.manifest_view().unwrap_err().code,
            ApateErrorCode::SessionLocked
        );
        assert_eq!(
            list(&session, &ListQuery::default(), &cancel).unwrap_err().code,
            ApateErrorCode::SessionLocked
        );
        let mut dummy = [0u8; 8];
        assert_eq!(
            read_at(&session, 1, 0, &mut dummy, &cancel).unwrap_err().code,
            ApateErrorCode::SessionLocked
        );

        // Now release blocked I/O thread and verify it returns SESSION_LOCKED(16) with 0xA5 untouched!
        {
            let (lock, cvar) = &blocking_src.release_pair;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let (bg_res, bg_dst) = handle.join().unwrap();
        assert_eq!(bg_res.unwrap_err().code, ApateErrorCode::SessionLocked);
        assert!(bg_dst.iter().all(|&b| b == 0xA5));
    });
}

#[test]
fn test_tv_d01_01_02_05_chunk_boundaries_and_hkdf_lru_cache() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();

        // TV-D01-01: 7 exact boundary lengths
        let lens = [0usize, 1, 65_535, 65_536, 65_537, 131_072, 131_073];
        let mut plains: Vec<Vec<u8>> = Vec::new();
        let mut sources: Vec<SourceInput> = Vec::new();
        for (i, &l) in lens.iter().enumerate() {
            let data = synth_stream(0x100 + i as u64, l);
            plains.push(data.clone());
            sources.push(SourceInput {
                rel_path: format!("f{i}.bin"),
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
        let plan = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: true,
            },
            &CreateOptions {
                kdf_profile: KdfProfile::LowMemory,
                ..CreateOptions::default()
            },
            &budget,
            &cancel,
        )
        .unwrap();
        assert_eq!(plan.estimated_payload_region_bytes, 458_930);

        let mut sink = MemoryArchiveSink::new(true);
        let mut prog = NoopProgress;
        create(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut prog,
            &cancel,
        )
        .unwrap();
        let s = unlock(
            Arc::new(MemorySource::new(sink.into_bytes())),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();

        // Cross-chunk read on f6.bin (131,073 B, object_id = 7)
        let mut out100 = vec![0u8; 100];
        assert_eq!(read_at(&s, 7, 65_500, &mut out100, &cancel).unwrap(), 100);
        assert_eq!(out100, plains[6][65_500..65_600]);
        let mut last1 = [0u8; 1];
        assert_eq!(read_at(&s, 7, 131_072, &mut last1, &cancel).unwrap(), 1);
        assert_eq!(last1[0], plains[6][131_072]);
        lock(&s).unwrap();

        // TV-D01-02 & TV-D01-05: 16 MiB (256-chunk) object -> 1 read for tail + 1 HKDF for all 256 chunks!
        let big = synth_stream(0xDEAD_BEEF, 16 * 1024 * 1024);
        let plan_big = plan_create(
            &[SourceInput {
                rel_path: "big16m.bin".into(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(big.clone())),
                    mime: None,
                    mtime_unix_ms: None,
                    capture_unix_ms: None,
                    thumbnail: None,
                },
                entity_id: None,
            }],
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: false,
            },
            &CreateOptions {
                kdf_profile: KdfProfile::LowMemory,
                ..CreateOptions::default()
            },
            &budget,
            &cancel,
        )
        .unwrap();
        let mut sink_big = MemoryArchiveSink::new(false);
        create(
            &plan_big,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink_big,
            &mut prog,
            &cancel,
        )
        .unwrap();
        let counting_big = Arc::new(CountingSource::new(Arc::new(MemorySource::new(
            sink_big.into_bytes(),
        ))));
        let sb = unlock(
            counting_big.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        counting_big.reset();

        // Tail 64 KiB read -> EXACTLY 1 read of 65,552 bytes!
        let mut tail = vec![0u8; 65_536];
        let tail_off = (255 * 65_536) as u64;
        assert_eq!(read_at(&sb, 1, tail_off, &mut tail, &cancel).unwrap(), 65_536);
        assert_eq!(tail, big[tail_off as usize..]);
        assert_eq!(counting_big.read_calls(), 1);
        assert_eq!(counting_big.bytes_read(), 65_552);
        assert_eq!(sb.object_hkdf_derivation_count(), 1);

        // Parallel reads of all 256 chunks across 4 threads -> STILL exactly 1 HKDF derivation!
        let big_arc = Arc::new(big);
        let mut handles = Vec::new();
        for t in 0..4u64 {
            let s_cl = sb.clone();
            let c_cl = cancel.clone();
            let b_cl = big_arc.clone();
            handles.push(thread::spawn(move || {
                let mut chunk_out = vec![0u8; 65_536];
                for ci in (t * 64)..((t + 1) * 64) {
                    let off = ci * 65_536;
                    let n = read_at(&s_cl, 1, off, &mut chunk_out, &c_cl).unwrap();
                    assert_eq!(n, 65_536);
                    assert_eq!(&chunk_out[..], &b_cl[off as usize..(off as usize + 65_536)]);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(sb.object_hkdf_derivation_count(), 1);
        lock(&sb).unwrap();
    });
}

#[test]
fn test_tv_d01_03_virtual_over_4gib_random_access_source() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();

        // Construct exact TV-D01-03 >4 GiB virtual RandomAccessSource (~15 KiB RAM!):
        // header_total_len = 236, manifest_plain_len = 405, manifest_ct_len = 445, payload_region_offset = 681
        // id=1 "sparse_pad.bin":    plain=4_293_914_199, encoded=4_294_962_519, [681 .. 4_294_963_200)
        // id=2 "straddle_4gib.bin": plain=8_192,         encoded=8_208,         [4_294_963_200 .. 4_294_971_408)
        // id=3 "after_4gib.bin":    plain=4_096,         encoded=4_112,         [4_294_971_408 .. 4_294_975_520)
        // payload_region_len = 4_294_974_839, archive_total_len = 4_294_975_520 (> 4 GiB!)
        let plain_a = synth_stream(0xAAA1, 8_192);
        let plain_b = synth_stream(0xBBB2, 4_096);
        let sha_a: [u8; 32] = Sha256::digest(&plain_a).into();
        let sha_b: [u8; 32] = Sha256::digest(&plain_b).into();

        let e1 = ManifestEntry::new_checked(
            1, 0, EntryKind::File, 4_293_914_199, 681, 4_294_962_519, 0, None, None, [0xAA; 32],
            "sparse_pad.bin".into(), String::new(),
        );
        let e2 = ManifestEntry::new_checked(
            2, 0, EntryKind::File, 8_192, 4_294_963_200, 8_208, 0, None, None, sha_a,
            "straddle_4gib.bin".into(), String::new(),
        );
        let e3 = ManifestEntry::new_checked(
            3, 0, EntryKind::File, 4_096, 4_294_971_408, 4_112, 0, None, None, sha_b,
            "after_4gib.bin".into(), String::new(),
        );
        let mplain = encode_manifest_plain(0, 681, 4_294_974_839, 4_294_975_520, &[e1, e2, e3]);
        assert_eq!(mplain.len(), 405);

        let mat = DeterministicCryptoMaterials::vector_plan_template_a(false);
        let (header, full_hdr) = PublicHeader::build_for_create(
            mat.snapshot_id,
            65_536,
            445,
            4_294_974_839,
            0,
            0,
            KdfProfile::LowMemory,
            mat.kdf_salt,
            mat.wrap_nonce_pass,
            b"pw",
            None,
            &mat.dek,
            MAX_KDF_MEM_KIB,
        )
        .unwrap();
        let mkey = derive_manifest_key(&mat.dek, header.snapshot_id()).unwrap();
        let menv = seal_manifest_envelope(
            &mkey,
            &mat.manifest_nonce,
            header.header_sha256(),
            mplain,
        )
        .unwrap();
        let mut prefix = Vec::with_capacity(681);
        prefix.extend_from_slice(&full_hdr);
        prefix.extend_from_slice(&menv);
        assert_eq!(prefix.len(), 681);

        // Encrypt object 2 (straddling 4 GiB) and object 3 (after 4 GiB)
        let ctx2 = derive_object_stream_context(&mat.dek, header.snapshot_id(), 2).unwrap();
        let mut ct2 = vec![0u8; 8_208];
        ct2[..8_192].copy_from_slice(&plain_a);
        seal_chunk_in_place(&ctx2, &header, 2, 0, true, 8_192, &mut ct2).unwrap();

        let ctx3 = derive_object_stream_context(&mat.dek, header.snapshot_id(), 3).unwrap();
        let mut ct3 = vec![0u8; 4_112];
        ct3[..4_096].copy_from_slice(&plain_b);
        seal_chunk_in_place(&ctx3, &header, 3, 0, true, 4_096, &mut ct3).unwrap();

        struct VirtualSparseSource {
            total_len: u64,
            segments: Vec<(u64, Vec<u8>)>,
            simulate_32bit_wrap: bool,
        }

        impl RandomAccessSource for VirtualSparseSource {
            fn len(&self) -> u64 {
                self.total_len
            }
            fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
                let effective_off = if self.simulate_32bit_wrap {
                    (offset as u32) as u64
                } else {
                    offset
                };
                buf.fill(0);
                let req_end = effective_off.checked_add(buf.len() as u64).ok_or_else(|| {
                    ApateError::out_of_bounds("virtual_overflow", "offset overflow")
                })?;
                if req_end > self.total_len {
                    return Err(ApateError::corrupt("virtual_eof", "past virtual EOF"));
                }
                for (seg_off, seg_bytes) in &self.segments {
                    let seg_end = seg_off + seg_bytes.len() as u64;
                    let ov_start = effective_off.max(*seg_off);
                    let ov_end = req_end.min(seg_end);
                    if ov_start < ov_end {
                        let dst_i = (ov_start - effective_off) as usize;
                        let src_i = (ov_start - *seg_off) as usize;
                        let len = (ov_end - ov_start) as usize;
                        buf[dst_i..dst_i + len].copy_from_slice(&seg_bytes[src_i..src_i + len]);
                    }
                }
                Ok(())
            }
        }

        let virtual_src = Arc::new(VirtualSparseSource {
            total_len: 4_294_975_520,
            segments: vec![
                (0, prefix.clone()),
                (4_294_963_200, ct2.clone()),
                (4_294_971_408, ct3.clone()),
            ],
            simulate_32bit_wrap: false,
        });

        let info = match inspect(virtual_src.as_ref(), InspectMode::Auto, &budget, &cancel).unwrap() {
            InspectResult::SafeV2Standalone(i) => i,
            _ => panic!("expected SafeV2Standalone"),
        };
        assert_eq!(info.archive_total_len, 4_294_975_520);

        let session = unlock(
            virtual_src,
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();

        // Read object A straddling 4 GiB boundary (4_294_967_296)!
        let mut got_a = vec![0u8; 8_192];
        assert_eq!(read_at(&session, 2, 0, &mut got_a, &cancel).unwrap(), 8_192);
        assert_eq!(got_a, plain_a);

        // Read object B completely > 4 GiB!
        let mut got_b = vec![0u8; 4_096];
        assert_eq!(read_at(&session, 3, 0, &mut got_b, &cancel).unwrap(), 4_096);
        assert_eq!(got_b, plain_b);

        // u64::MAX - 8 + len 16 -> OUT_OF_BOUNDS(4)
        let mut small = [0u8; 16];
        assert_eq!(
            read_at(&session, 3, u64::MAX - 8, &mut small, &cancel).unwrap_err().code,
            ApateErrorCode::OutOfBounds
        );
        lock(&session).unwrap();

        // 32-bit wraparound failure -> AUTH_FAILED(3)
        let wrapped_src = Arc::new(VirtualSparseSource {
            total_len: 4_294_975_520,
            segments: vec![(0, prefix), (4_294_963_200, ct2), (4_294_971_408, ct3)],
            simulate_32bit_wrap: true,
        });
        let s_wrap = unlock(
            wrapped_src,
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let mut got_wrap = vec![0xA5u8; 4_096];
        assert_eq!(
            read_at(&s_wrap, 3, 0, &mut got_wrap, &cancel).unwrap_err().code,
            ApateErrorCode::AuthFailed
        );
        assert!(got_wrap.iter().all(|&b| b == 0xA5));
        lock(&s_wrap).unwrap();
    });
}

#[test]
fn test_mp4_inspect_boundaries_and_auto_budget_no_v1_fallback() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let (apate_bytes, _) = build_tv_s01_01_archive();

        let make_ftyp = || -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(&20u32.to_be_bytes());
            b.extend_from_slice(b"ftyp");
            b.extend_from_slice(b"isom");
            b.extend_from_slice(&0u32.to_be_bytes());
            b.extend_from_slice(b"isom");
            b
        };

        // 1. Valid MP4 with 32-bit Apate UUID box -> SafeV2Mp4Wrapped
        let mut mp4_32 = make_ftyp();
        let uuid_size = (24 + apate_bytes.len()) as u32;
        mp4_32.extend_from_slice(&uuid_size.to_be_bytes());
        mp4_32.extend_from_slice(b"uuid");
        mp4_32.extend_from_slice(&APATE_V2_CANDIDATE_UUID);
        mp4_32.extend_from_slice(&apate_bytes);
        match inspect(&MemorySource::new(mp4_32.clone()), InspectMode::Auto, &budget, &cancel).unwrap() {
            InspectResult::SafeV2Mp4Wrapped {
                public_info,
                box_payload_offset,
                box_payload_len,
                used_largesize,
                mp4_box_count,
            } => {
                assert!(!used_largesize);
                assert_eq!(mp4_box_count, 2);
                assert_eq!(box_payload_offset, 44);
                assert_eq!(box_payload_len, 556);
                assert_eq!(public_info.archive_total_len, 556);
            }
            other => panic!("expected SafeV2Mp4Wrapped, got {other:?}"),
        }

        // 2. Valid MP4 with 64-bit largesize Apate UUID box -> used_largesize == true
        let mut mp4_64 = make_ftyp();
        let largesize = (32 + apate_bytes.len()) as u64;
        mp4_64.extend_from_slice(&1u32.to_be_bytes());
        mp4_64.extend_from_slice(b"uuid");
        mp4_64.extend_from_slice(&largesize.to_be_bytes());
        mp4_64.extend_from_slice(&APATE_V2_CANDIDATE_UUID);
        mp4_64.extend_from_slice(&apate_bytes);
        match inspect(&MemorySource::new(mp4_64), InspectMode::Auto, &budget, &cancel).unwrap() {
            InspectResult::SafeV2Mp4Wrapped { used_largesize, box_payload_offset, .. } => {
                assert!(used_largesize);
                assert_eq!(box_payload_offset, 52);
            }
            other => panic!("expected SafeV2Mp4Wrapped(64), got {other:?}"),
        }

        // 3. Valid MP4 without Apate UUID -> Mp4NoApatePayload in Auto (with legacy_v1_structure_hint!),
        //    and Err(NO_APATE_PAYLOAD(13)) in SafeV2Only
        let mut plain_mp4 = make_ftyp();
        plain_mp4.extend_from_slice(&12u32.to_be_bytes());
        plain_mp4.extend_from_slice(b"free");
        plain_mp4.extend_from_slice(&8i32.to_le_bytes()); // satisfies V1 mathematical structure hint!
        match inspect(&MemorySource::new(plain_mp4.clone()), InspectMode::Auto, &budget, &cancel).unwrap() {
            InspectResult::Mp4NoApatePayload {
                mp4_box_count,
                legacy_v1_structure_hint,
            } => {
                assert_eq!(mp4_box_count, 2);
                assert!(legacy_v1_structure_hint);
            }
            other => panic!("expected Mp4NoApatePayload, got {other:?}"),
        }
        assert_eq!(
            inspect(&MemorySource::new(plain_mp4), InspectMode::SafeV2Only, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::NoApatePayload
        );

        // 4. Review #3: Auto exceeding max_mp4_top_level_boxes -> RESOURCE_LIMIT(6) (NEVER fallback V1!)
        let mut flood_mp4 = make_ftyp();
        for _ in 0..10 {
            flood_mp4.extend_from_slice(&8u32.to_be_bytes());
            flood_mp4.extend_from_slice(b"free");
        }
        let small_box_budget = Budget {
            max_mp4_top_level_boxes: 5,
            ..Budget::standard()
        };
        assert_eq!(
            inspect(&MemorySource::new(flood_mp4), InspectMode::Auto, &small_box_budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::ResourceLimit
        );

        // 5. Review #3: ftyp < 16 B rejected as CORRUPT(2) in SafeV2Only
        let mut bad_ftyp = Vec::new();
        bad_ftyp.extend_from_slice(&12u32.to_be_bytes());
        bad_ftyp.extend_from_slice(b"ftyp");
        bad_ftyp.extend_from_slice(b"isom");
        assert_eq!(
            inspect(&MemorySource::new(bad_ftyp), InspectMode::SafeV2Only, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );

        // 6. Truncated 5 B trailing box after Apate UUID (TV-M01-06f) -> CORRUPT(2), no V1 fallback
        let mut mp4_trunc = mp4_32.clone();
        mp4_trunc.extend_from_slice(&[0, 0, 0, 8, b'f']);
        assert_eq!(
            inspect(&MemorySource::new(mp4_trunc), InspectMode::Auto, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
    });
}

#[test]
fn test_budget_validate_hard_ceilings_and_tv_s02_13f_14() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();

        // Budget::validate() rejects any ceiling override with INVALID_ARGUMENT(17)
        let bad_budgets = [
            Budget { max_header_bytes: MAX_HEADER_BYTES + 1, ..Budget::standard() },
            Budget { max_kdf_mem_kib: MAX_KDF_MEM_KIB + 1, ..Budget::standard() },
            Budget { max_manifest_bytes: MAX_MANIFEST_CIPHERTEXT_BYTES + 1, ..Budget::standard() },
            Budget { max_manifest_entries: MAX_MANIFEST_ENTRIES + 1, ..Budget::standard() },
            Budget { max_chunk_size: MAX_CHUNK_SIZE + 1, ..Budget::standard() },
            Budget { max_dir_depth: MAX_DIR_DEPTH + 1, ..Budget::standard() },
            Budget { max_thumbnail_bytes: MAX_THUMBNAIL_BYTES + 1, ..Budget::standard() },
            Budget { max_single_read_at_bytes: MAX_SINGLE_READ_AT_BYTES_HARD + 1, ..Budget::standard() },
            Budget { max_mp4_top_level_boxes: MAX_MP4_TOP_LEVEL_BOXES_HARD + 1, ..Budget::standard() },
            Budget { max_object_key_cache: MAX_OBJECT_KEY_CACHE_ENTRIES + 1, ..Budget::standard() },
        ];
        for b in &bad_budgets {
            assert_eq!(b.validate().unwrap_err().code, ApateErrorCode::InvalidArgument);
        }

        // TV-S02-13f + review #2: empty file with bad content_sha256 in manifest:
        // - unlock succeeds (deferred until final block authentication)
        // - with intact 16 B final block: export & verify_all fail with CORRUPT(2)
        // - with tampered 16 B final block AND bad content_sha256: AUTH_FAILED(3) takes priority!
        let mut bad_sha = EMPTY_SHA256;
        bad_sha[0] ^= 0xFF;
        let p_off = 236 + 48 + 113 + 40; // 1 entry "empty.bin" (9 B) -> 104 + 9 = 113 B
        let entry_bad_sha = ManifestEntry::new_checked(
            1, 0, EntryKind::File, 0, p_off as u64, 16, 0, None, None, bad_sha,
            "empty.bin".into(), String::new(),
        );
        let mplain = encode_manifest_plain(0, p_off as u64, 16, (p_off + 16) as u64, &[entry_bad_sha]);
        let mat = DeterministicCryptoMaterials::vector_plan_template_a(false);
        let (hdr, full_hdr) = PublicHeader::build_for_create(
            mat.snapshot_id, 65_536, (mplain.len() + 40) as u64, 16, 0, 0,
            KdfProfile::LowMemory, mat.kdf_salt, mat.wrap_nonce_pass, b"pw", None,
            &mat.dek, MAX_KDF_MEM_KIB,
        ).unwrap();
        let mkey = derive_manifest_key(&mat.dek, hdr.snapshot_id()).unwrap();
        let menv = seal_manifest_envelope(&mkey, &mat.manifest_nonce, hdr.header_sha256(), mplain).unwrap();
        let ctx1 = derive_object_stream_context(&mat.dek, hdr.snapshot_id(), 1).unwrap();
        let mut final_blk = vec![0u8; 16];
        seal_chunk_in_place(&ctx1, &hdr, 1, 0, true, 0, &mut final_blk).unwrap();
        let mut arc_bad_sha = Vec::new();
        arc_bad_sha.extend_from_slice(&full_hdr);
        arc_bad_sha.extend_from_slice(&menv);
        arc_bad_sha.extend_from_slice(&final_blk);

        // Intact final block + bad content_sha256 -> verify_all Failed(CORRUPT), export Err(CORRUPT)
        let mut prog = NoopProgress;
        let rep = verify_all(
            Arc::new(MemorySource::new(arc_bad_sha.clone())),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &mut prog,
            &cancel,
        ).unwrap();
        assert_eq!(rep.status, VerifyStatus::Failed);
        assert_eq!(rep.first_failure.as_ref().unwrap().error_code, ApateErrorCode::Corrupt);

        let s_bad = unlock(
            Arc::new(MemorySource::new(arc_bad_sha.clone())),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        ).unwrap();
        let ep = plan_export(&s_bad, &ExportSelection::All, &TargetFsProfile::linux(), &ExportPolicy::default(), &cancel).unwrap();
        let mut exp_sink = SharedMemoryExportSink::new();
        assert_eq!(export(&s_bad, &ep, &mut exp_sink, &mut prog, &cancel).unwrap_err().code, ApateErrorCode::Corrupt);
        assert!(exp_sink.files.lock().unwrap().is_empty());
        lock(&s_bad).unwrap();

        // Now ALSO tamper 1 bit in final block -> AUTH_FAILED(3) takes priority over CORRUPT(2)!
        let mut arc_both = arc_bad_sha;
        let last = arc_both.len() - 1;
        arc_both[last] ^= 0x01;
        let rep_both = verify_all(
            Arc::new(MemorySource::new(arc_both)),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &mut prog,
            &cancel,
        ).unwrap();
        assert_eq!(rep_both.status, VerifyStatus::Failed);
        assert_eq!(rep_both.first_failure.as_ref().unwrap().error_code, ApateErrorCode::AuthFailed);

        // TV-S02-14: 2 files, file 1 intact, file 2 tampered -> read_at(file 1) OK, verify_all Failed(file 2)!
        let plan2 = plan_create(
            &[
                SourceInput {
                    rel_path: "file1.bin".into(),
                    kind: SourceInputKind::File {
                        data: Arc::new(MemoryDataSource::new(b"INTACT_1".to_vec())),
                        mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                    },
                    entity_id: None,
                },
                SourceInput {
                    rel_path: "file2.bin".into(),
                    kind: SourceInputKind::File {
                        data: Arc::new(MemoryDataSource::new(b"TAMPER_2".to_vec())),
                        mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                    },
                    entity_id: None,
                },
            ],
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities { target_entity_id: None, supports_readback: true },
            &CreateOptions { kdf_profile: KdfProfile::LowMemory, ..CreateOptions::default() },
            &budget,
            &cancel,
        ).unwrap();
        let mut sink2 = MemoryArchiveSink::new(true);
        create(
            &plan2,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink2,
            &mut prog,
            &cancel,
        ).unwrap();
        let mut bytes2 = sink2.into_bytes();
        let b2_last = bytes2.len() - 1;
        bytes2[b2_last] ^= 0x01; // tamper file 2
        let src2: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(bytes2));
        let s2 = unlock(
            src2.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        ).unwrap();
        let mut got1 = [0u8; 8];
        assert_eq!(read_at(&s2, 1, 0, &mut got1, &cancel).unwrap(), 8);
        assert_eq!(&got1, b"INTACT_1");
        lock(&s2).unwrap();

        let rep14 = verify_all(
            src2,
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &mut prog,
            &cancel,
        ).unwrap();
        assert_eq!(rep14.status, VerifyStatus::Failed);
        assert_eq!(rep14.files_verified_count, 1);
        assert_eq!(rep14.files_total_count, 2);
        let ff14 = rep14.first_failure.unwrap();
        assert_eq!(ff14.object_id, 2);
        assert_eq!(ff14.error_code, ApateErrorCode::AuthFailed);
    });
}

#[test]
fn test_p106_sec05_manifest_view_revoked_immediately_on_lock_and_blocking_io() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let (archive, _) = build_tv_s01_01_archive();

        struct BlockingSrc {
            inner: MemorySource,
            block_at_or_after: u64,
            entered: Barrier,
            release: (Mutex<bool>, Condvar),
        }
        impl RandomReadAt for BlockingSrc {
            fn len(&self) -> u64 {
                self.inner.len()
            }
            fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
                if offset >= self.block_at_or_after {
                    self.entered.wait();
                    let (m, cv) = &self.release;
                    let mut g = m.lock().unwrap();
                    while !*g {
                        g = cv.wait(g).unwrap();
                    }
                }
                self.inner.read_exact_at(offset, buf)
            }
        }

        let bsrc = Arc::new(BlockingSrc {
            inner: MemorySource::new(archive),
            block_at_or_after: 527,
            entered: Barrier::new(2),
            release: (Mutex::new(false), Condvar::new()),
        });

        let session = unlock(
            bsrc.clone(),
            UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();

        // Retain a revocable ManifestView BEFORE locking (and before blocking I/O starts).
        let view = session.manifest_view().expect("manifest_view while unlocked");
        assert_eq!(view.entry_count().unwrap(), 1);
        assert_eq!(view.get_by_id(1).unwrap().unwrap().name(), "hello.txt");
        assert_eq!(view.rel_path(1).unwrap().as_deref(), Some("hello.txt"));
        assert_eq!(view.find_by_name("hello.txt").unwrap().unwrap().object_id(), 1);

        // Also capture an internal Weak<Manifest> to prove Manifest is dropped immediately during
        // lock() EVEN WHILE read_at is blocked in I/O!
        let weak_manifest = Arc::downgrade(&session.manifest_arc().unwrap());
        assert!(weak_manifest.upgrade().is_some());

        // Start a blocking read_at in background thread.
        let s_bg = session.clone();
        let c_bg = cancel.clone();
        let bg = thread::spawn(move || {
            let mut dst = vec![0xA5u8; 13];
            let r = read_at(&s_bg, 1, 0, &mut dst, &c_bg);
            (r, dst)
        });
        bsrc.entered.wait();

        // Call lock() concurrently while Thread 1 is blocked inside I/O!
        let t0 = Instant::now();
        let rep = lock(&session).unwrap();
        assert!(t0.elapsed() < Duration::from_millis(200));
        assert!(!rep.already_locked);
        assert!(rep.secrets_cleared);
        assert!(session.secrets_zeroized());

        // Because read_at does NOT hold Arc<Manifest> across I/O and ManifestView holds NO Arc<Manifest>,
        // Manifest is ALREADY dropped and zeroized BEFORE the blocked I/O thread even returns!
        assert!(
            weak_manifest.upgrade().is_none(),
            "Manifest must be dropped immediately on lock() even with retained ManifestView and blocked read_at"
        );

        // Pre-retained ManifestView MUST immediately fail EVERY query with SESSION_LOCKED(16)!
        assert_eq!(view.entry_count().unwrap_err().code, ApateErrorCode::SessionLocked);
        assert_eq!(view.get_by_id(1).unwrap_err().code, ApateErrorCode::SessionLocked);
        assert_eq!(view.rel_path(1).unwrap_err().code, ApateErrorCode::SessionLocked);
        assert_eq!(view.header().unwrap_err().code, ApateErrorCode::SessionLocked);
        assert_eq!(view.entries_cloned().unwrap_err().code, ApateErrorCode::SessionLocked);
        assert_eq!(
            view.find_by_name("hello.txt").unwrap_err().code,
            ApateErrorCode::SessionLocked
        );
        assert_eq!(session.manifest_view().unwrap_err().code, ApateErrorCode::SessionLocked);
        assert_eq!(session.get_entry(1).unwrap_err().code, ApateErrorCode::SessionLocked);

        // Release blocked thread: late result must return SESSION_LOCKED(16) and leave 0xA5 untouched!
        {
            let (m, cv) = &bsrc.release;
            *m.lock().unwrap() = true;
            cv.notify_all();
        }
        let (bg_res, bg_dst) = bg.join().unwrap();
        assert_eq!(bg_res.unwrap_err().code, ApateErrorCode::SessionLocked);
        assert!(bg_dst.iter().all(|&b| b == 0xA5));
    });
}

#[test]
fn test_p106_s03_01_plan_export_with_existing_probe_all_policies() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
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
        let plan_c = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities { target_entity_id: None, supports_readback: true },
            &CreateOptions { kdf_profile: KdfProfile::LowMemory, ..CreateOptions::default() },
            &budget,
            &cancel,
        )
        .unwrap();
        let mut sink_c = MemoryArchiveSink::new(true);
        let mut prog = NoopProgress;
        create(
            &plan_c,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink_c,
            &mut prog,
            &cancel,
        )
        .unwrap();

        let session = unlock(
            Arc::new(MemorySource::new(sink_c.into_bytes())),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();

        struct SetProbe(std::collections::HashSet<String>);
        impl ExistingTargetProbe for SetProbe {
            fn exists_readonly(&self, target_rel_path: &str) -> Result<bool, ApateError> {
                Ok(self.0.contains(target_rel_path))
            }
        }

        let mut existing = std::collections::HashSet::new();
        existing.insert("empty.bin".to_owned());
        existing.insert("empty (copy-1).bin".to_owned()); // tests secondary collision!
        let probe = SetProbe(existing);

        // 1. Fail policy -> preview reports blocking conflict, export refuses with 0 writes
        let fail_plan = plan_export_with_probe(
            &session,
            &ExportSelection::ObjectIds(vec![2]),
            &TargetFsProfile::linux(),
            &ExportPolicy { existing_file_policy: ExistingFilePolicy::Fail, ..ExportPolicy::default() },
            &probe,
            &cancel,
        )
        .unwrap();
        assert!(fail_plan.has_blocking_conflicts);
        assert_eq!(fail_plan.existing_conflicts.len(), 1);
        assert_eq!(fail_plan.existing_conflicts[0].action, PlannedItemAction::FailExistingConflict);
        let mut exp_sink_fail = SharedMemoryExportSink::new();
        assert_eq!(
            export(&session, &fail_plan, &mut exp_sink_fail, &mut prog, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::InvalidPath
        );
        assert!(exp_sink_fail.files.lock().unwrap().is_empty());

        // 2. Skip policy -> preview marks SkipExisting, export skips cleanly
        let skip_plan = plan_export_with_probe(
            &session,
            &ExportSelection::ObjectIds(vec![2]),
            &TargetFsProfile::linux(),
            &ExportPolicy { existing_file_policy: ExistingFilePolicy::Skip, ..ExportPolicy::default() },
            &probe,
            &cancel,
        )
        .unwrap();
        assert!(!skip_plan.has_blocking_conflicts);
        assert_eq!(skip_plan.existing_conflicts.len(), 1);
        assert_eq!(skip_plan.existing_conflicts[0].action, PlannedItemAction::SkipExisting);
        let mut exp_sink_skip = SharedMemoryExportSink::new();
        let skip_rep = export(&session, &skip_plan, &mut exp_sink_skip, &mut prog, &cancel).unwrap();
        assert_eq!(skip_rep.skipped_items, vec![2]);
        assert!(exp_sink_skip.files.lock().unwrap().is_empty());

        // 3. Rename policy -> skips existing empty.bin AND empty (copy-1).bin -> maps to empty (copy-2).bin!
        let rename_plan = plan_export_with_probe(
            &session,
            &ExportSelection::ObjectIds(vec![2]),
            &TargetFsProfile::linux(),
            &ExportPolicy {
                existing_file_policy: ExistingFilePolicy::RenameWithSuffix,
                ..ExportPolicy::default()
            },
            &probe,
            &cancel,
        )
        .unwrap();
        assert!(!rename_plan.has_blocking_conflicts);
        assert_eq!(rename_plan.existing_conflicts.len(), 1);
        assert_eq!(rename_plan.existing_conflicts[0].action, PlannedItemAction::RenameExisting);
        assert_eq!(
            rename_plan.existing_conflicts[0].resolved_rel_path.as_deref(),
            Some("empty (copy-2).bin")
        );
        assert_eq!(rename_plan.name_mappings.len(), 1);
        assert!(rename_plan.name_mappings[0]
            .reasons
            .contains(&RenameReason::ExistingTargetConflict));

        let mut exp_sink_ren = SharedMemoryExportSink::new();
        exp_sink_ren
            .files
            .lock()
            .unwrap()
            .insert("empty.bin".to_owned(), b"KEEP_ME".to_vec());
        let ren_rep = export(&session, &rename_plan, &mut exp_sink_ren, &mut prog, &cancel).unwrap();
        assert_eq!(ren_rep.succeeded_items, vec![2]);
        assert_eq!(
            exp_sink_ren.files.lock().unwrap().get("empty.bin").unwrap(),
            b"KEEP_ME"
        );
        assert_eq!(
            exp_sink_ren.files.lock().unwrap().get("empty (copy-2).bin").unwrap(),
            &Vec::<u8>::new()
        );
        lock(&session).unwrap();
    });
}

#[test]
fn test_p106_s04_01_honest_cleanup_report_on_commit_and_delete_failure() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let sources = vec![
            SourceInput {
                rel_path: "empty.bin".into(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(Vec::new())),
                    mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                },
                entity_id: None,
            },
            SourceInput {
                rel_path: "data.bin".into(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(b"hello world".to_vec())),
                    mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                },
                entity_id: None,
            },
        ];
        let pc = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities { target_entity_id: None, supports_readback: true },
            &CreateOptions { kdf_profile: KdfProfile::LowMemory, ..CreateOptions::default() },
            &budget,
            &cancel,
        )
        .unwrap();
        let mut sc = MemoryArchiveSink::new(true);
        let mut prog = NoopProgress;
        create(
            &pc,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sc,
            &mut prog,
            &cancel,
        )
        .unwrap();
        let session = unlock(
            Arc::new(MemorySource::new(sc.into_bytes())),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();

        struct FailingCommitWriter {
            commit_err: ApateError,
        }
        impl ExportFileWriter for FailingCommitWriter {
            fn write_all(&mut self, _buf: &[u8]) -> Result<(), ApateError> {
                Ok(())
            }
            fn commit(self: Box<Self>) -> Result<(), ApateError> {
                Err(self.commit_err)
            }
            fn abort_and_cleanup(self: Box<Self>) -> CleanupReport {
                CleanupReport::failed(ApateErrorCode::ReauthRequired)
            }
        }
        struct FailingCommitSink {
            commit_err: ApateError,
        }
        impl ExportTargetSink for FailingCommitSink {
            fn exists(&self, _p: &str) -> Result<bool, ApateError> {
                Ok(false)
            }
            fn create_dir(&mut self, _p: &str) -> Result<(), ApateError> {
                Ok(())
            }
            fn begin_file(&mut self, _p: &str, _m: Option<i64>) -> Result<Box<dyn ExportFileWriter>, ApateError> {
                Ok(Box::new(FailingCommitWriter {
                    commit_err: self.commit_err.clone(),
                }))
            }
        }

        // Empty file commit failure with cleanup failure MUST NOT fabricate target_deleted = true!
        let ep_empty = plan_export(
            &session,
            &ExportSelection::ObjectIds(vec![1]),
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &cancel,
        )
        .unwrap();
        let mut bad_cleanup_sink = FailingCommitSink {
            commit_err: ApateError::reauth_required("perm_revoked", "permission revoked")
                .with_cleanup(CleanupReport::failed(ApateErrorCode::ReauthRequired)),
        };
        let err_e = export(&session, &ep_empty, &mut bad_cleanup_sink, &mut prog, &cancel).unwrap_err();
        assert_eq!(err_e.code, ApateErrorCode::ReauthRequired);
        let cr = err_e.cleanup.expect("cleanup report");
        assert!(!cr.target_deleted);
        assert!(cr.residual_bytes_possible);
        assert_eq!(cr.cleanup_error, Some(ApateErrorCode::ReauthRequired));

        // Non-empty file commit failure where temp WAS deleted MUST preserve target_deleted = true!
        let ep_data = plan_export(
            &session,
            &ExportSelection::ObjectIds(vec![2]),
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &cancel,
        )
        .unwrap();
        let mut clean_commit_fail_sink = FailingCommitSink {
            commit_err: ApateError::invalid_path("target_already_exists", "exists")
                .with_cleanup(CleanupReport::deleted()),
        };
        let err_d = export(&session, &ep_data, &mut clean_commit_fail_sink, &mut prog, &cancel).unwrap_err();
        assert_eq!(err_d.code, ApateErrorCode::InvalidPath);
        assert_eq!(err_d.cleanup, Some(CleanupReport::deleted()));
        lock(&session).unwrap();
    });
}

#[test]
fn test_p106_cancel_01_late_cancel_and_lock_between_last_write_and_commit() {
    with_kdf_test_lock(|| {
        let budget = Budget::standard();
        let cancel_ok = CancelToken::new();

        // Build archive with 1 empty file (id=1), 1 single-chunk file (id=2), 1 two-chunk file (id=3)
        let two_chunk_plain = synth_stream(0x9999, 70_000);
        let sources = vec![
            SourceInput {
                rel_path: "a_empty.bin".into(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(Vec::new())),
                    mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                },
                entity_id: None,
            },
            SourceInput {
                rel_path: "b_single.bin".into(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(b"single chunk data".to_vec())),
                    mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                },
                entity_id: None,
            },
            SourceInput {
                rel_path: "c_multi.bin".into(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(two_chunk_plain)),
                    mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                },
                entity_id: None,
            },
        ];
        let plan_c = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities { target_entity_id: None, supports_readback: true },
            &CreateOptions { kdf_profile: KdfProfile::LowMemory, ..CreateOptions::default() },
            &budget,
            &cancel_ok,
        )
        .unwrap();
        let mut sink_c = MemoryArchiveSink::new(true);
        let mut noop = NoopProgress;
        create(
            &plan_c,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink_c,
            &mut noop,
            &cancel_ok,
        )
        .unwrap();
        let arc_bytes = sink_c.into_bytes();

        struct CancelOnProgress {
            target_calls: usize,
            seen: usize,
            cancel: Option<CancelToken>,
            lock_session: Option<crate::session::SessionHandle>,
        }
        impl ProgressSink for CancelOnProgress {
            fn on_progress(&mut self, _event: ProgressEvent) {
                self.seen += 1;
                if self.seen == self.target_calls {
                    if let Some(ref tok) = self.cancel {
                        tok.cancel();
                    }
                    if let Some(ref s) = self.lock_session {
                        let _ = lock(s);
                    }
                }
            }
        }

        // 1. Export: cancel on final progress BEFORE commit for empty (id=1), single-chunk (id=2), multi-chunk (id=3)
        for (oid, trigger_call) in [(1u64, 1usize), (2u64, 1usize), (3u64, 2usize)] {
            let s = unlock(
                Arc::new(MemorySource::new(arc_bytes.clone())),
                UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
                &budget,
                &cancel_ok,
            )
            .unwrap();
            let ep = plan_export(
                &s,
                &ExportSelection::ObjectIds(vec![oid]),
                &TargetFsProfile::linux(),
                &ExportPolicy::default(),
                &cancel_ok,
            )
            .unwrap();
            let c = CancelToken::new();
            let mut p = CancelOnProgress {
                target_calls: trigger_call,
                seen: 0,
                cancel: Some(c.clone()),
                lock_session: None,
            };
            let mut exp_sink = SharedMemoryExportSink::new();
            let err = export(&s, &ep, &mut exp_sink, &mut p, &c).unwrap_err();
            assert_eq!(err.code, ApateErrorCode::Cancelled, "oid={oid}");
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            assert_eq!(exp_sink.aborted_count.load(Ordering::SeqCst), 1);
            assert!(exp_sink.files.lock().unwrap().is_empty());
            lock(&s).unwrap();
        }

        // 2. Export: session.lock() inside final progress callback right before commit!
        for oid in [1u64, 2u64] {
            let s = unlock(
                Arc::new(MemorySource::new(arc_bytes.clone())),
                UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
                &budget,
                &cancel_ok,
            )
            .unwrap();
            let ep = plan_export(
                &s,
                &ExportSelection::ObjectIds(vec![oid]),
                &TargetFsProfile::linux(),
                &ExportPolicy::default(),
                &cancel_ok,
            )
            .unwrap();
            let mut p = CancelOnProgress {
                target_calls: 1,
                seen: 0,
                cancel: None,
                lock_session: Some(s.clone()),
            };
            let mut exp_sink = SharedMemoryExportSink::new();
            let err = export(&s, &ep, &mut exp_sink, &mut p, &cancel_ok).unwrap_err();
            assert_eq!(err.code, ApateErrorCode::SessionLocked, "oid={oid}");
            assert_eq!(exp_sink.aborted_count.load(Ordering::SeqCst), 1);
            assert!(exp_sink.files.lock().unwrap().is_empty());
        }

        // 3. Create: cancel inside finish() on BOTH readback=true AND readback=false sinks -> aborts, never commits!
        struct CancelInFinishSink {
            inner: MemoryArchiveSink,
            cancel: CancelToken,
        }
        impl ArchiveTargetSink for CancelInFinishSink {
            fn supports_readback(&self) -> bool {
                self.inner.supports_readback()
            }
            fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
                self.inner.write_all(buf)
            }
            fn flush(&mut self) -> Result<(), ApateError> {
                self.inner.flush()
            }
            fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError> {
                let r = self.inner.finish();
                self.cancel.cancel();
                r
            }
            fn commit(&mut self) -> Result<(), ApateError> {
                self.inner.commit()
            }
            fn abort_and_cleanup(&mut self) -> CleanupReport {
                self.inner.abort_and_cleanup()
            }
        }

        for readback in [false, true] {
            let c = CancelToken::new();
            let mut sink_f = CancelInFinishSink {
                inner: MemoryArchiveSink::new(readback),
                cancel: c.clone(),
            };
            let err = create(
                &plan_c,
                &CreateCredentials {
                    passphrase: Zeroizing::new(b"pw".to_vec()),
                    kdf_profile: KdfProfile::LowMemory,
                    enable_recovery_key: false,
                },
                &AppearanceSpec::StandaloneApate,
                &mut sink_f,
                &mut noop,
                &c,
            )
            .err()
            .unwrap();
            assert_eq!(err.code, ApateErrorCode::Cancelled);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            assert!(sink_f.inner.is_aborted());
            assert!(!sink_f.inner.is_committed());
        }
    });
}

#[test]
fn test_p106_io_02_validate_read_at_priority_and_plan_create_header_budget_zero_reads() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let (archive, _) = build_tv_s01_01_archive();
        let session = unlock(
            Arc::new(MemorySource::new(archive)),
            UnlockCredential::Passphrase(Zeroizing::new(b"apate-v2-test-passphrase".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();

        // P1-06-IO-02 4-case matrix on 13-byte hello.txt (object_id = 1):
        assert_eq!(session.validate_read_at(1, 13, 1, &cancel).unwrap(), 0);
        assert_eq!(
            session.validate_read_at(1, 14, 0, &cancel).unwrap_err().code,
            ApateErrorCode::OutOfBounds
        );
        assert_eq!(
            session.validate_read_at(1, 14, 4_194_305, &cancel).unwrap_err().code,
            ApateErrorCode::OutOfBounds
        );
        assert_eq!(
            session.validate_read_at(1, 0, 4_194_305, &cancel).unwrap_err().code,
            ApateErrorCode::ResourceLimit
        );
        lock(&session).unwrap();

        // plan_create with known header budget exceeded MUST fail BEFORE opening/reading any source!
        struct CountingReopenSource {
            opens: AtomicU64,
        }
        impl ReopenableDataSource for CountingReopenSource {
            fn open_stream(&self) -> Result<Box<dyn Read + Send>, ApateError> {
                self.opens.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(io::Cursor::new(b"should never be read".to_vec())))
            }
        }
        let csrc = Arc::new(CountingReopenSource {
            opens: AtomicU64::new(0),
        });
        let srcs = vec![SourceInput {
            rel_path: "a.txt".into(),
            kind: SourceInputKind::File {
                data: csrc.clone(),
                mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
            },
            entity_id: None,
        }];
        let small_hdr_1slot = Budget {
            max_header_bytes: 235,
            ..Budget::standard()
        };
        assert_eq!(
            plan_create(
                &srcs,
                &AppearanceSpec::StandaloneApate,
                &TargetCapabilities::default(),
                &CreateOptions {
                    enable_recovery_key: false,
                    kdf_profile: KdfProfile::LowMemory,
                    ..CreateOptions::default()
                },
                &small_hdr_1slot,
                &cancel,
            )
            .err()
            .unwrap()
            .code,
            ApateErrorCode::ResourceLimit
        );
        assert_eq!(csrc.opens.load(Ordering::SeqCst), 0);

        let small_hdr_2slot = Budget {
            max_header_bytes: 315,
            ..Budget::standard()
        };
        assert_eq!(
            plan_create(
                &srcs,
                &AppearanceSpec::StandaloneApate,
                &TargetCapabilities::default(),
                &CreateOptions {
                    enable_recovery_key: true,
                    kdf_profile: KdfProfile::LowMemory,
                    ..CreateOptions::default()
                },
                &small_hdr_2slot,
                &cancel,
            )
            .err()
            .unwrap()
            .code,
            ApateErrorCode::ResourceLimit
        );
        assert_eq!(csrc.opens.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn test_p106_r2_carbon_blk02_plan_export_with_probe_checks_dir_readonly() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let sources = vec![
            SourceInput {
                rel_path: "empty_dir".into(),
                kind: SourceInputKind::Dir,
                entity_id: None,
            },
            SourceInput {
                rel_path: "empty.bin".into(),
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
        let plan_c = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: true,
            },
            &CreateOptions {
                kdf_profile: KdfProfile::LowMemory,
                ..CreateOptions::default()
            },
            &budget,
            &cancel,
        )
        .unwrap();
        let mut sink = MemoryArchiveSink::new(true);
        let mut prog = NoopProgress;
        create(
            &plan_c,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut prog,
            &cancel,
        )
        .unwrap();
        let session = unlock(
            Arc::new(MemorySource::new(sink.into_bytes())),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();

        struct RejectDirProbe {
            rejected_dir: String,
            dir_checks: AtomicU64,
        }
        impl ExistingTargetProbe for RejectDirProbe {
            fn exists_readonly(&self, _target_rel_path: &str) -> Result<bool, ApateError> {
                Ok(false)
            }
            fn check_dir_readonly(&self, target_rel_path: &str) -> Result<(), ApateError> {
                self.dir_checks.fetch_add(1, Ordering::SeqCst);
                if target_rel_path == self.rejected_dir {
                    return Err(ApateError::invalid_path(
                        "export_target_symlink_forbidden",
                        "directory target is a symlink or non-directory",
                    ));
                }
                Ok(())
            }
        }

        // Rejected empty_dir MUST fail preview across Fail, Skip, and RenameWithSuffix!
        for existing_policy in [
            ExistingFilePolicy::Fail,
            ExistingFilePolicy::Skip,
            ExistingFilePolicy::RenameWithSuffix,
        ] {
            let probe = RejectDirProbe {
                rejected_dir: "empty_dir".to_owned(),
                dir_checks: AtomicU64::new(0),
            };
            let err = plan_export_with_probe(
                &session,
                &ExportSelection::All,
                &TargetFsProfile::linux(),
                &ExportPolicy {
                    existing_file_policy: existing_policy,
                    ..ExportPolicy::default()
                },
                &probe,
                &cancel,
            )
            .unwrap_err();
            assert_eq!(err.code, ApateErrorCode::InvalidPath);
            assert_eq!(probe.dir_checks.load(Ordering::SeqCst), 1);
        }

        // Non-conflicting dir passes check_dir_readonly.
        let ok_probe = RejectDirProbe {
            rejected_dir: "other_dir".to_owned(),
            dir_checks: AtomicU64::new(0),
        };
        let plan_ok = plan_export_with_probe(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &ok_probe,
            &cancel,
        )
        .unwrap();
        assert_eq!(ok_probe.dir_checks.load(Ordering::SeqCst), 1);
        assert_eq!(plan_ok.items.len(), 2);

        lock(&session).unwrap();
    });
}

#[test]
fn test_p106_r3_sec05_plan_export_probe_lock_revocation_and_no_manifest_ref() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();
        let sources = vec![
            SourceInput {
                rel_path: "empty_dir".into(),
                kind: SourceInputKind::Dir,
                entity_id: None,
            },
            SourceInput {
                rel_path: "empty.bin".into(),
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
        let plan_c = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: true,
            },
            &CreateOptions {
                kdf_profile: KdfProfile::LowMemory,
                ..CreateOptions::default()
            },
            &budget,
            &cancel,
        )
        .unwrap();
        let mut sink = MemoryArchiveSink::new(true);
        let mut prog = NoopProgress;
        create(
            &plan_c,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut prog,
            &cancel,
        )
        .unwrap();
        let archive_bytes = sink.into_bytes();

        // Subtest A (R2 §4.2): lock() inside check_dir_readonly while caller CancelToken stays uncancelled!
        let session_a = unlock(
            Arc::new(MemorySource::new(archive_bytes.clone())),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();

        struct LockInDirProbe {
            session: SessionHandle,
            seen_files: Mutex<Vec<String>>,
        }
        impl ExistingTargetProbe for LockInDirProbe {
            fn exists_readonly(&self, target_rel_path: &str) -> Result<bool, ApateError> {
                self.seen_files
                    .lock()
                    .unwrap()
                    .push(target_rel_path.to_owned());
                Ok(false)
            }
            fn check_dir_readonly(&self, _target_rel_path: &str) -> Result<(), ApateError> {
                let _ = lock(&self.session);
                Ok(())
            }
        }
        let probe_a = LockInDirProbe {
            session: session_a.clone(),
            seen_files: Mutex::new(Vec::new()),
        };
        let err_a = plan_export_with_probe(
            &session_a,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &probe_a,
            &cancel,
        )
        .unwrap_err();
        assert_eq!(err_a.code, ApateErrorCode::SessionLocked);
        assert!(!cancel.is_cancelled());
        assert!(session_a.secrets_zeroized());
        assert!(
            probe_a.seen_files.lock().unwrap().is_empty(),
            "probe must NEVER receive subsequent private filenames like empty.bin after lock()"
        );

        // Subtest B: blocking probe proves Arc<Manifest> is NOT held across external probe I/O!
        let session_b = unlock(
            Arc::new(MemorySource::new(archive_bytes)),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();
        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let seen_files_b = Arc::new(Mutex::new(Vec::<String>::new()));

        struct BlockingDirProbe {
            entered: Arc<AtomicBool>,
            release: Arc<AtomicBool>,
            seen_files: Arc<Mutex<Vec<String>>>,
        }
        impl ExistingTargetProbe for BlockingDirProbe {
            fn exists_readonly(&self, target_rel_path: &str) -> Result<bool, ApateError> {
                self.seen_files
                    .lock()
                    .unwrap()
                    .push(target_rel_path.to_owned());
                Ok(false)
            }
            fn check_dir_readonly(&self, _target_rel_path: &str) -> Result<(), ApateError> {
                self.entered.store(true, Ordering::SeqCst);
                while !self.release.load(Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Ok(())
            }
        }

        let s_bg = session_b.clone();
        let c_bg = cancel.clone();
        let ent_bg = entered.clone();
        let rel_bg = release.clone();
        let sf_bg = seen_files_b.clone();
        let handle = std::thread::spawn(move || {
            let probe = BlockingDirProbe {
                entered: ent_bg,
                release: rel_bg,
                seen_files: sf_bg,
            };
            plan_export_with_probe(
                &s_bg,
                &ExportSelection::All,
                &TargetFsProfile::linux(),
                &ExportPolicy::default(),
                &probe,
                &c_bg,
            )
        });

        while !entered.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        // Only SessionSecrets holds Arc<Manifest> (strong_count == 1), NOT plan_export_with_probe!
        assert_eq!(session_b.manifest_strong_count(), Some(1));
        let lr = lock(&session_b).unwrap();
        assert!(lr.secrets_cleared);
        assert!(session_b.secrets_zeroized());
        assert_eq!(session_b.manifest_strong_count(), None);

        release.store(true, Ordering::SeqCst);
        let err_b = handle.join().unwrap().unwrap_err();
        assert_eq!(err_b.code, ApateErrorCode::SessionLocked);
        assert!(seen_files_b.lock().unwrap().is_empty());

        // Subtest C: list() after lock() returns SessionLocked(16).
        let list_err = list(&session_b, &ListQuery::default(), &cancel).unwrap_err();
        assert_eq!(list_err.code, ApateErrorCode::SessionLocked);
    });
}

#[test]
fn test_p106_r3_s03_02_existing_conflict_budget_255_240_unicode_and_runtime_reject_rename() {
    with_kdf_test_lock(|| {
        let cancel = CancelToken::new();
        let budget = Budget::standard();

        let long_linux_255 = format!("{}.txt", "a".repeat(251));
        assert_eq!(long_linux_255.len(), 255);

        let unicode_253 = format!("{}.txt", "汉".repeat(83));
        assert_eq!(unicode_253.len(), 253);

        // Windows 240 B relative path: 200 B dir + '/' + 39 B file = 240 B!
        let win_dir_200 = "d".repeat(200);
        let win_file_39 = format!("{}.bin", "x".repeat(35));
        let win_rel_240 = format!("{win_dir_200}/{win_file_39}");
        assert_eq!(win_rel_240.len(), 240);

        // Extreme exhausted budget on Windows: 236 B dir + '/' + 3 B file = 240 B -> only 3 B for segment!
        let win_dir_236 = "e".repeat(236);
        let win_rel_tight = format!("{win_dir_236}/a.x");
        assert_eq!(win_rel_tight.len(), 240);

        let sources = vec![
            SourceInput {
                rel_path: long_linux_255.clone(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(b"linux255".to_vec())),
                    mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                },
                entity_id: None,
            },
            SourceInput {
                rel_path: unicode_253.clone(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(b"uni253".to_vec())),
                    mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                },
                entity_id: None,
            },
            SourceInput {
                rel_path: win_rel_240.clone(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(b"win240".to_vec())),
                    mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                },
                entity_id: None,
            },
            SourceInput {
                rel_path: win_rel_tight.clone(),
                kind: SourceInputKind::File {
                    data: Arc::new(MemoryDataSource::new(b"tight".to_vec())),
                    mime: None, mtime_unix_ms: None, capture_unix_ms: None, thumbnail: None,
                },
                entity_id: None,
            },
        ];

        let plan_c = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities {
                target_entity_id: None,
                supports_readback: true,
            },
            &CreateOptions {
                kdf_profile: KdfProfile::LowMemory,
                ..CreateOptions::default()
            },
            &budget,
            &cancel,
        )
        .unwrap();
        let mut sink = MemoryArchiveSink::new(true);
        let mut prog = NoopProgress;
        create(
            &plan_c,
            &CreateCredentials {
                passphrase: Zeroizing::new(b"pw".to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut prog,
            &cancel,
        )
        .unwrap();
        let session = unlock(
            Arc::new(MemorySource::new(sink.into_bytes())),
            UnlockCredential::Passphrase(Zeroizing::new(b"pw".to_vec())),
            &budget,
            &cancel,
        )
        .unwrap();

        let mv = session.manifest_view().unwrap();
        let oid_linux = mv.find_by_name(&long_linux_255).unwrap().unwrap().object_id();
        let oid_uni = mv.find_by_name(&unicode_253).unwrap().unwrap().object_id();
        let oid_win240 = mv.find_by_name(&win_file_39).unwrap().unwrap().object_id();
        let oid_tight = mv.find_by_name("a.x").unwrap().unwrap().object_id();

        struct SetProbe(HashSet<String>);
        impl ExistingTargetProbe for SetProbe {
            fn exists_readonly(&self, target_rel_path: &str) -> Result<bool, ApateError> {
                Ok(self.0.contains(target_rel_path))
            }
        }

        // 1. 255 B Linux segment + secondary collision (copy-1 also exists) -> copy-2 <= 255 B, preserves .txt!
        let mut occupied = HashSet::new();
        occupied.insert(long_linux_255.clone());
        let expected_copy1 = format!("{} (copy-1).txt", "a".repeat(242));
        assert_eq!(expected_copy1.len(), 255);
        occupied.insert(expected_copy1);
        let ep_linux = plan_export_with_probe(
            &session,
            &ExportSelection::ObjectIds(vec![oid_linux]),
            &TargetFsProfile::linux(),
            &ExportPolicy {
                rename_policy: RenamePolicy::SanitizeAndDisambiguate,
                existing_file_policy: ExistingFilePolicy::RenameWithSuffix,
                continue_on_error: false,
            },
            &SetProbe(occupied),
            &cancel,
        )
        .unwrap();
        let mapped_linux = &ep_linux.items[0].mapped_rel_path;
        assert!(mapped_linux.len() <= 255, "got len {}", mapped_linux.len());
        assert!(mapped_linux.ends_with(" (copy-2).txt"));
        assert!(ep_linux.name_mappings[0]
            .reasons
            .contains(&RenameReason::ExistingTargetConflict));
        assert!(ep_linux.name_mappings[0]
            .reasons
            .contains(&RenameReason::PathOrSegmentTruncated));

        // 2. Unicode 253 B filename -> valid UTF-8 boundary, <= 255 B, preserves .txt!
        let mut occ_uni = HashSet::new();
        occ_uni.insert(unicode_253.clone());
        let ep_uni = plan_export_with_probe(
            &session,
            &ExportSelection::ObjectIds(vec![oid_uni]),
            &TargetFsProfile::linux(),
            &ExportPolicy {
                rename_policy: RenamePolicy::SanitizeAndDisambiguate,
                existing_file_policy: ExistingFilePolicy::RenameWithSuffix,
                continue_on_error: false,
            },
            &SetProbe(occ_uni),
            &cancel,
        )
        .unwrap();
        let mapped_uni = &ep_uni.items[0].mapped_rel_path;
        assert!(mapped_uni.len() <= 255);
        assert!(mapped_uni.ends_with(" (copy-1).txt"));
        assert!(mapped_uni.starts_with("汉"));

        // 3. Windows 240 B relative path -> stays <= 240 B and preserves .bin!
        let mut occ_win = HashSet::new();
        occ_win.insert(win_rel_240.clone());
        let ep_win = plan_export_with_probe(
            &session,
            &ExportSelection::ObjectIds(vec![oid_win240]),
            &TargetFsProfile::windows(),
            &ExportPolicy {
                rename_policy: RenamePolicy::SanitizeAndDisambiguate,
                existing_file_policy: ExistingFilePolicy::RenameWithSuffix,
                continue_on_error: false,
            },
            &SetProbe(occ_win),
            &cancel,
        )
        .unwrap();
        let mapped_win = ep_win
            .items
            .iter()
            .find(|i| i.object_id == oid_win240)
            .unwrap()
            .mapped_rel_path
            .as_str();
        assert!(mapped_win.len() <= 240, "got len {}", mapped_win.len());
        assert!(mapped_win.ends_with(" (copy-1).bin"));

        // 4. Tight 3 B remaining budget on Windows -> fails BEFORE any writes with InvalidPath(15)!
        let mut occ_tight = HashSet::new();
        occ_tight.insert(win_rel_tight.clone());
        let err_tight = plan_export_with_probe(
            &session,
            &ExportSelection::ObjectIds(vec![oid_tight]),
            &TargetFsProfile::windows(),
            &ExportPolicy {
                rename_policy: RenamePolicy::SanitizeAndDisambiguate,
                existing_file_policy: ExistingFilePolicy::RenameWithSuffix,
                continue_on_error: false,
            },
            &SetProbe(occ_tight),
            &cancel,
        )
        .unwrap_err();
        assert_eq!(err_tight.code, ApateErrorCode::InvalidPath);

        // 5. Runtime TOCTOU conflict + RejectRename + RenameWithSuffix -> MUST fail with InvalidPath(15), 0 writes!
        let ep_reject = plan_export_with_probe(
            &session,
            &ExportSelection::ObjectIds(vec![oid_linux]),
            &TargetFsProfile::linux(),
            &ExportPolicy {
                rename_policy: RenamePolicy::RejectRename,
                existing_file_policy: ExistingFilePolicy::RenameWithSuffix,
                continue_on_error: false,
            },
            &NoopExistingTargetProbe,
            &cancel,
        )
        .unwrap();
        let mut sink_reject = SharedMemoryExportSink::new();
        sink_reject
            .files
            .lock()
            .unwrap()
            .insert(long_linux_255.clone(), b"PREEXISTING".to_vec());
        let err_rt = export(&session, &ep_reject, &mut sink_reject, &mut prog, &cancel).unwrap_err();
        assert_eq!(err_rt.code, ApateErrorCode::InvalidPath);
        assert_eq!(sink_reject.files.lock().unwrap().len(), 1);
        assert_eq!(
            sink_reject.files.lock().unwrap().get(&long_linux_255).unwrap(),
            b"PREEXISTING"
        );

        // 6. Runtime TOCTOU conflict on 255 B name with SanitizeAndDisambiguate -> renames <= 255 B & reports mapping!
        let ep_allow = plan_export_with_probe(
            &session,
            &ExportSelection::ObjectIds(vec![oid_linux]),
            &TargetFsProfile::linux(),
            &ExportPolicy {
                rename_policy: RenamePolicy::SanitizeAndDisambiguate,
                existing_file_policy: ExistingFilePolicy::RenameWithSuffix,
                continue_on_error: false,
            },
            &NoopExistingTargetProbe,
            &cancel,
        )
        .unwrap();
        let mut sink_allow = SharedMemoryExportSink::new();
        sink_allow
            .files
            .lock()
            .unwrap()
            .insert(long_linux_255.clone(), b"PREEXISTING".to_vec());
        let report_rt = export(&session, &ep_allow, &mut sink_allow, &mut prog, &cancel).unwrap();
        assert_eq!(report_rt.name_mappings.len(), 1);
        let rt_mapped = &report_rt.name_mappings[0].mapped_rel_path;
        assert!(rt_mapped.len() <= 255);
        assert!(rt_mapped.ends_with(" (copy-1).txt"));
        assert_eq!(
            sink_allow.files.lock().unwrap().get(rt_mapped).unwrap(),
            b"linux255"
        );

        lock(&session).unwrap();
    });
}

#[test]
fn test_p106_r3_io_03_plan_create_known_manifest_budget_zero_opens_and_reads() {
    let cancel = CancelToken::new();

    struct CountingBytesSource {
        data: Vec<u8>,
        opens: AtomicU64,
        bytes_read: Arc<AtomicU64>,
    }
    struct CountingReader {
        cursor: io::Cursor<Vec<u8>>,
        bytes_read: Arc<AtomicU64>,
    }
    impl Read for CountingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.cursor.read(buf)?;
            self.bytes_read.fetch_add(n as u64, Ordering::SeqCst);
            Ok(n)
        }
    }
    impl ReopenableDataSource for CountingBytesSource {
        fn open_stream(&self) -> Result<Box<dyn Read + Send>, ApateError> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(CountingReader {
                cursor: io::Cursor::new(self.data.clone()),
                bytes_read: Arc::clone(&self.bytes_read),
            }))
        }
    }

    let file1 = Arc::new(CountingBytesSource {
        data: b"Hello, Apate!".to_vec(),
        opens: AtomicU64::new(0),
        bytes_read: Arc::new(AtomicU64::new(0)),
    });
    let file2 = Arc::new(CountingBytesSource {
        data: b"Second file payload".to_vec(),
        opens: AtomicU64::new(0),
        bytes_read: Arc::new(AtomicU64::new(0)),
    });
    let thumb = Arc::new(CountingBytesSource {
        data: b"\xff\xd8\xff\xe0thumb".to_vec(),
        opens: AtomicU64::new(0),
        bytes_read: Arc::new(AtomicU64::new(0)),
    });

    // Exact encoded manifest length:
    // header (48) + DIR "sub" (104+3=107) + FILE "sub/hello.txt" mime "text/plain" (104+9+10=123)
    // + THUMB mime "image/jpeg" (104+10=114) + FILE "b.bin" mime "" (104+5=109) + AEAD (40) = 541 B!
    let expected_manifest_bytes: u64 = 48 + (104 + 3) + (104 + 9 + 10) + (104 + 10) + (104 + 5) + 40;
    assert_eq!(expected_manifest_bytes, 541);

    let sources = vec![
        SourceInput {
            rel_path: "sub/hello.txt".into(),
            kind: SourceInputKind::File {
                data: file1.clone(),
                mime: Some("text/plain".into()),
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: Some(ThumbnailInput {
                    data: thumb.clone(),
                    mime: Some("image/jpeg".into()),
                }),
            },
            entity_id: None,
        },
        SourceInput {
            rel_path: "b.bin".into(),
            kind: SourceInputKind::File {
                data: file2.clone(),
                mime: None,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        },
    ];
    let opts = CreateOptions {
        kdf_profile: KdfProfile::LowMemory,
        ..CreateOptions::default()
    };

    // 1. Budget < MANIFEST_MIN_CIPHERTEXT_LEN (87 B) -> ResourceLimit(6), 0 opens, 0 reads.
    let err_min = plan_create(
        &sources,
        &AppearanceSpec::StandaloneApate,
        &TargetCapabilities::default(),
        &opts,
        &Budget {
            max_manifest_bytes: 87,
            ..Budget::standard()
        },
        &cancel,
    )
    .err()
    .unwrap();
    assert_eq!(err_min.code, ApateErrorCode::ResourceLimit);
    assert_eq!(file1.opens.load(Ordering::SeqCst), 0);
    assert_eq!(file2.opens.load(Ordering::SeqCst), 0);
    assert_eq!(thumb.opens.load(Ordering::SeqCst), 0);
    assert_eq!(file1.bytes_read.load(Ordering::SeqCst), 0);

    // 2. Budget == 88 B (>= min, < actual 541 B) -> ResourceLimit(6) with detail=541, 0 opens, 0 reads!
    let err_88 = plan_create(
        &sources,
        &AppearanceSpec::StandaloneApate,
        &TargetCapabilities::default(),
        &opts,
        &Budget {
            max_manifest_bytes: 88,
            ..Budget::standard()
        },
        &cancel,
    )
    .err()
    .unwrap();
    assert_eq!(err_88.code, ApateErrorCode::ResourceLimit);
    assert_eq!(err_88.detail_u64, Some(expected_manifest_bytes));
    assert_eq!(file1.opens.load(Ordering::SeqCst), 0);
    assert_eq!(file2.opens.load(Ordering::SeqCst), 0);
    assert_eq!(thumb.opens.load(Ordering::SeqCst), 0);
    assert_eq!(file1.bytes_read.load(Ordering::SeqCst), 0);

    // 3. Budget == exact_need - 1 (540 B) -> ResourceLimit(6) with detail=541, 0 opens, 0 reads!
    let err_540 = plan_create(
        &sources,
        &AppearanceSpec::StandaloneApate,
        &TargetCapabilities::default(),
        &opts,
        &Budget {
            max_manifest_bytes: expected_manifest_bytes - 1,
            ..Budget::standard()
        },
        &cancel,
    )
    .err()
    .unwrap();
    assert_eq!(err_540.code, ApateErrorCode::ResourceLimit);
    assert_eq!(err_540.detail_u64, Some(expected_manifest_bytes));
    assert_eq!(file1.opens.load(Ordering::SeqCst), 0);
    assert_eq!(file2.opens.load(Ordering::SeqCst), 0);
    assert_eq!(thumb.opens.load(Ordering::SeqCst), 0);

    // 4. Budget == exact_need (541 B) -> plan_create SUCCEEDS and scans all 3 streams once!
    let ok_plan = plan_create(
        &sources,
        &AppearanceSpec::StandaloneApate,
        &TargetCapabilities::default(),
        &opts,
        &Budget {
            max_manifest_bytes: expected_manifest_bytes,
            ..Budget::standard()
        },
        &cancel,
    )
    .unwrap();
    assert_eq!(ok_plan.estimated_manifest_ciphertext_bytes, expected_manifest_bytes);
    assert_eq!(file1.opens.load(Ordering::SeqCst), 1);
    assert_eq!(file2.opens.load(Ordering::SeqCst), 1);
    assert_eq!(thumb.opens.load(Ordering::SeqCst), 1);
    assert_eq!(file1.bytes_read.load(Ordering::SeqCst), 13);
}
