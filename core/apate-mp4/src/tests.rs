//! Comprehensive unit test suite for `apate-mp4` (`TV-M01-*`, `P1-05-MP4-01`,
//! `P1-05-32BIT-01`, `P1-05-IO-01`, `P1-05-CANCEL-01`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use apate_core::constants::{APATE_V2_CANDIDATE_UUID as CORE_UUID, SAFE_V2_MAGIC};
use apate_core::{
    create, list, lock, plan_create, read_at, ApateError, ApateErrorCode, AppearanceSpec, Budget,
    CancelToken, CreateCredentials, CreateOptions, EntityIdentity, InspectMode, InspectResult,
    KdfProfile, ListQuery, MemoryArchiveSink, MemoryDataSource, MemorySource, NoopProgress,
    RandomReadAt, SourceInput, SourceInputKind, TargetCapabilities, UnlockCredential,
    V1Confidence, VerificationStatus, VerifyStatus,
};

use crate::{
    create_mp4_wrapped, encode_apate_uuid_box_header, encode_apate_uuid_box_header_with_options,
    extract_standalone_apate, inspect_container, open_apate_payload, rewrap_mp4_cover,
    scan_mp4_top_level, unlock_container, validate_cover_mp4_for_wrap, verify_container,
    CopyVerificationStatus, EncodedUuidBoxHeader, Mp4ScanOutcome, WrapOptions,
    APATE_V2_CANDIDATE_UUID, APATE_V2_CANDIDATE_UUID_STR, MP4_UUID_32_MAX_PAYLOAD_LEN,
};

/// Serialize Argon2id calls across parallel unit tests (`max_concurrent_kdf = 1`).
static TEST_KDF_LOCK: Mutex<()> = Mutex::new(());

fn with_kdf_lock<R>(f: impl FnOnce() -> R) -> R {
    let _g = TEST_KDF_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

/// Adobe XMP third-party UUID (`be7acfcb-97a9-42e8-9c71-999491e3afac`) per `TV-M01-05`.
const XMP_UUID: [u8; 16] = [
    0xbe, 0x7a, 0xcf, 0xcb, 0x97, 0xa9, 0x42, 0xe8, 0x9c, 0x71, 0x99, 0x94, 0x91, 0xe3, 0xaf, 0xac,
];

/// Constructs a valid 32-bit ISO BMFF box.
fn make_box(box_type: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let size = (8 + body.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(box_type);
    out.extend_from_slice(body);
    out
}

/// Constructs a valid 64-bit `largesize` ISO BMFF box.
fn make_large_box(box_type: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let largesize = (16 + body.len()) as u64;
    let mut out = Vec::with_capacity(largesize as usize);
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(box_type);
    out.extend_from_slice(&largesize.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Constructs a valid `uuid` box (32-bit or forced 64-bit `largesize`).
fn make_uuid_box(uuid: &[u8; 16], payload: &[u8], force_largesize: bool) -> Vec<u8> {
    if !force_largesize {
        let size = (24 + payload.len()) as u32;
        let mut out = Vec::with_capacity(size as usize);
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(b"uuid");
        out.extend_from_slice(uuid);
        out.extend_from_slice(payload);
        out
    } else {
        let largesize = (32 + payload.len()) as u64;
        let mut out = Vec::with_capacity(largesize as usize);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(b"uuid");
        out.extend_from_slice(&largesize.to_be_bytes());
        out.extend_from_slice(uuid);
        out.extend_from_slice(payload);
        out
    }
}

/// Constructs a valid synthetic MP4 with `ftyp` + `mdat` + `moov` (moov-after-mdat, `TV-M01-01`).
fn make_synthetic_mp4_moov_after_mdat() -> Vec<u8> {
    let mut out = Vec::new();
    // ftyp: major=isom, minor=0x200, compatible=[isom, iso2, mp41] (28 B)
    out.extend_from_slice(&make_box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2mp41"));
    out.extend_from_slice(&make_box(b"mdat", &[0xAA; 128]));
    out.extend_from_slice(&make_box(b"moov", &[0xBB; 64]));
    out
}

/// Constructs a valid synthetic `faststart` MP4 with `ftyp` + `moov` + `mdat` (`TV-M01-02`).
fn make_synthetic_mp4_faststart() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&make_box(b"ftyp", b"isom\x00\x00\x02\x00isommp41"));
    out.extend_from_slice(&make_box(b"moov", &[0xCC; 96]));
    out.extend_from_slice(&make_box(b"mdat", &[0xDD; 256]));
    out
}

/// Constructs a real standalone Safe V2 `.apate` archive (LowMemory for fast unit tests).
fn make_real_standalone_apate(passphrase: &[u8], file_name: &str, content: &[u8]) -> Vec<u8> {
    with_kdf_lock(|| {
        let budget = Budget::standard();
        let cancel = CancelToken::new();
        let sources = vec![SourceInput {
            rel_path: file_name.to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(content.to_vec())),
                mime: Some("text/plain".to_owned()),
                mtime_unix_ms: Some(1_766_448_000_000),
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        }];
        let options = CreateOptions {
            chunk_size: 65_536,
            enable_recovery_key: false,
            kdf_profile: KdfProfile::LowMemory,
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
        .unwrap();
        let creds = CreateCredentials {
            passphrase: passphrase.to_vec().into(),
            kdf_profile: KdfProfile::LowMemory,
            enable_recovery_key: false,
        };
        let mut sink = MemoryArchiveSink::new(true);
        let mut progress = NoopProgress;
        let res = create(
            &plan,
            &creds,
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut progress,
            &cancel,
        )
        .unwrap();
        assert_eq!(res.verification_status, VerificationStatus::VerifiedAll);
        assert!(sink.is_committed());
        sink.into_bytes()
    })
}

/// Counting `RandomReadAt` wrapper to assert exact 0-read pre-cancellation (`P1-05-CANCEL-01`).
struct CountingReader {
    inner: MemorySource,
    read_calls: AtomicU64,
    bytes_read: AtomicU64,
}

impl CountingReader {
    fn new(data: Vec<u8>) -> Self {
        Self {
            inner: MemorySource::new(data),
            read_calls: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
        }
    }

    fn calls(&self) -> u64 {
        self.read_calls.load(Ordering::SeqCst)
    }

    fn bytes(&self) -> u64 {
        self.bytes_read.load(Ordering::SeqCst)
    }
}

impl RandomReadAt for CountingReader {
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

/// Sparse virtual >4 GiB `RandomReadAt` for O(1)-RAM 64-bit `largesize` verification (`P1-05-32BIT-01`).
struct SparseOver4GiBMp4 {
    total_len: u64,
    segments: Vec<(u64, Vec<u8>)>,
    read_calls: AtomicU64,
}

impl SparseOver4GiBMp4 {
    fn new(total_len: u64, segments: Vec<(u64, Vec<u8>)>) -> Self {
        Self {
            total_len,
            segments,
            read_calls: AtomicU64::new(0),
        }
    }
}

impl RandomReadAt for SparseOver4GiBMp4 {
    fn len(&self) -> u64 {
        self.total_len
    }
    fn can_seek(&self) -> bool {
        true
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| ApateError::out_of_bounds("sparse_overflow", "overflow"))?;
        if end > self.total_len {
            return Err(ApateError::corrupt("sparse_eof", "past EOF"));
        }
        buf.fill(0);
        for (seg_start, seg_bytes) in &self.segments {
            let seg_end = seg_start + seg_bytes.len() as u64;
            let ov_start = offset.max(*seg_start);
            let ov_end = end.min(seg_end);
            if ov_start < ov_end {
                let dst_s = (ov_start - offset) as usize;
                let src_s = (ov_start - *seg_start) as usize;
                let len = (ov_end - ov_start) as usize;
                buf[dst_s..dst_s + len].copy_from_slice(&seg_bytes[src_s..src_s + len]);
            }
        }
        Ok(())
    }
}

#[test]
fn uuid_constant_matches_spec_and_core() {
    assert_eq!(APATE_V2_CANDIDATE_UUID, CORE_UUID);
    assert_eq!(
        APATE_V2_CANDIDATE_UUID,
        [
            0x41, 0x50, 0x41, 0x54, 0x45, 0x56, 0x42, 0x30, 0x80, 0x01, 0x61, 0x70, 0x61, 0x74,
            0x65, 0x32
        ]
    );
    assert_eq!(
        APATE_V2_CANDIDATE_UUID_STR,
        "41504154-4556-4230-8001-617061746532"
    );
}

#[test]
fn header_encoding_32bit_and_64bit_largesize_boundaries() {
    // Small payload uses 32-bit 24-byte header by default.
    let h_small = encode_apate_uuid_box_header(556).unwrap();
    assert!(!h_small.used_largesize());
    assert_eq!(h_small.len(), 24);
    assert_eq!(&h_small.as_slice()[0..4], &580u32.to_be_bytes());
    assert_eq!(&h_small.as_slice()[4..8], b"uuid");
    assert_eq!(&h_small.as_slice()[8..24], &APATE_V2_CANDIDATE_UUID);

    // Exact 32-bit ceiling: `24 + apate_len == u32::MAX` stays 32-bit.
    let h_max32 = encode_apate_uuid_box_header(MP4_UUID_32_MAX_PAYLOAD_LEN).unwrap();
    assert!(matches!(h_max32, EncodedUuidBoxHeader::Standard32(_)));
    assert_eq!(&h_max32.as_slice()[0..4], &u32::MAX.to_be_bytes());

    // Exact 64-bit crossover: `24 + apate_len == u32::MAX + 1` switches to 32-byte `largesize`!
    let over32 = MP4_UUID_32_MAX_PAYLOAD_LEN + 1;
    let h_over32 = encode_apate_uuid_box_header(over32).unwrap();
    assert!(h_over32.used_largesize());
    assert_eq!(h_over32.len(), 32);
    assert_eq!(&h_over32.as_slice()[0..4], &1u32.to_be_bytes());
    assert_eq!(&h_over32.as_slice()[4..8], b"uuid");
    assert_eq!(&h_over32.as_slice()[8..16], &(32 + over32).to_be_bytes());
    assert_eq!(&h_over32.as_slice()[16..32], &APATE_V2_CANDIDATE_UUID);

    // Forced largesize for TV-M01-03 (`apate_len = 556` -> `largesize = 588`).
    let h_forced = encode_apate_uuid_box_header_with_options(
        556,
        &WrapOptions {
            force_largesize: true,
        },
    )
    .unwrap();
    assert!(h_forced.used_largesize());
    assert_eq!(h_forced.len(), 32);
    assert_eq!(&h_forced.as_slice()[0..4], &1u32.to_be_bytes());
    assert_eq!(&h_forced.as_slice()[8..16], &588u64.to_be_bytes());
}

#[test]
fn tv_m01_01_02_03_moov_after_mdat_faststart_and_largesize_roundtrip() {
    let apate_bytes = make_real_standalone_apate(b"mp4-pw", "hello.txt", b"Hello, Apate!");
    let budget = Budget::standard();
    let cancel = CancelToken::new();

    for (label, cover, force_largesize) in [
        ("TV-M01-01 moov-after-mdat 32-bit", make_synthetic_mp4_moov_after_mdat(), false),
        ("TV-M01-02 faststart 32-bit", make_synthetic_mp4_faststart(), false),
        ("TV-M01-03 faststart 64-bit largesize", make_synthetic_mp4_faststart(), true),
    ] {
        let cover_len = cover.len() as u64;
        let hdr_len = if force_largesize { 32u64 } else { 24u64 };
        let mut wrapped = cover.clone();
        wrapped.extend_from_slice(&make_uuid_box(
            &APATE_V2_CANDIDATE_UUID,
            &apate_bytes,
            force_largesize,
        ));
        let src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(wrapped));

        // 1. scan_mp4_top_level
        let scan = scan_mp4_top_level(src.as_ref(), InspectMode::Auto, &budget, &cancel)
            .unwrap_or_else(|e| panic!("{label}: scan failed: {e}"));
        assert_eq!(
            scan,
            Mp4ScanOutcome::ApatePayload {
                box_offset: cover_len,
                box_len: hdr_len + apate_bytes.len() as u64,
                payload_offset: cover_len + hdr_len,
                payload_len: apate_bytes.len() as u64,
                used_largesize: force_largesize,
                mp4_box_count: 4,
            }
        );

        // 2. inspect_container
        let ins = inspect_container(src.as_ref(), InspectMode::Auto, &budget, &cancel).unwrap();
        match ins {
            InspectResult::SafeV2Mp4Wrapped {
                public_info,
                box_payload_offset,
                box_payload_len,
                used_largesize,
                mp4_box_count,
            } => {
                assert_eq!(box_payload_offset, cover_len + hdr_len);
                assert_eq!(box_payload_len, apate_bytes.len() as u64);
                assert_eq!(used_largesize, force_largesize);
                assert_eq!(mp4_box_count, 4);
                assert_eq!(public_info.archive_total_len, apate_bytes.len() as u64);
            }
            other => panic!("{label}: unexpected inspect result: {other:?}"),
        }

        // 3. unlock_container + list + read_at + verify_container
        with_kdf_lock(|| {
            let (opened, session) = unlock_container(
                Arc::clone(&src),
                UnlockCredential::Passphrase(b"mp4-pw".to_vec().into()),
                &budget,
                &cancel,
            )
            .unwrap();
            assert!(opened.is_mp4_wrapped());
            let page = list(&session, &ListQuery::default(), &cancel).unwrap();
            assert_eq!(page.items.len(), 1);
            assert_eq!(page.items[0].name, "hello.txt");
            let mut dst = vec![0u8; 13];
            let n = read_at(&session, page.items[0].object_id, 0, &mut dst, &cancel).unwrap();
            assert_eq!(&dst[..n], b"Hello, Apate!");
            let _ = lock(&session);

            let mut progress = NoopProgress;
            let (_opened2, report) = verify_container(
                Arc::clone(&src),
                UnlockCredential::Passphrase(b"mp4-pw".to_vec().into()),
                &budget,
                &mut progress,
                &cancel,
            )
            .unwrap();
            assert_eq!(report.status, VerifyStatus::VerifiedAll);
            assert_eq!(
                report
                    .appearance_note
                    .as_ref()
                    .map(|n| n.public_media_not_cryptographically_authenticated),
                Some(true)
            );
        });
    }
}

#[test]
fn over_4gib_virtual_largesize_mp4_scans_and_unlocks_in_o1_memory() {
    let apate_bytes = make_real_standalone_apate(b"big-pw", "over4g.txt", b"beyond 4GiB!");
    let ftyp = make_box(b"ftyp", b"isom\x00\x00\x02\x00isommp41"); // 24 B
    let ftyp_len = ftyp.len() as u64;

    // 4 GiB + 4096 B virtual `mdat` box (size=1, largesize=4_294_971_392)
    let mdat_len: u64 = 4_294_967_296 + 4096;
    let mut mdat_hdr = [0u8; 16];
    mdat_hdr[0..4].copy_from_slice(&1u32.to_be_bytes());
    mdat_hdr[4..8].copy_from_slice(b"mdat");
    mdat_hdr[8..16].copy_from_slice(&mdat_len.to_be_bytes());

    let uuid_box_offset = ftyp_len + mdat_len;
    let uuid_box = make_uuid_box(&APATE_V2_CANDIDATE_UUID, &apate_bytes, true);
    let total_len = uuid_box_offset + uuid_box.len() as u64;
    assert!(uuid_box_offset > u32::MAX as u64);

    let virtual_mp4 = Arc::new(SparseOver4GiBMp4::new(
        total_len,
        vec![
            (0, ftyp),
            (ftyp_len, mdat_hdr.to_vec()),
            (uuid_box_offset, uuid_box),
        ],
    ));

    let budget = Budget::standard();
    let cancel = CancelToken::new();
    let scan = scan_mp4_top_level(virtual_mp4.as_ref(), InspectMode::SafeV2Only, &budget, &cancel)
        .unwrap();
    assert_eq!(
        scan,
        Mp4ScanOutcome::ApatePayload {
            box_offset: uuid_box_offset,
            box_len: 32 + apate_bytes.len() as u64,
            payload_offset: uuid_box_offset + 32,
            payload_len: apate_bytes.len() as u64,
            used_largesize: true,
            mp4_box_count: 3,
        }
    );
    // O(1) header reads only — NEVER read the 4 GiB mdat body!
    assert!(virtual_mp4.read_calls.load(Ordering::SeqCst) <= 10);

    with_kdf_lock(|| {
        let mut progress = NoopProgress;
        let (_opened, report) = verify_container(
            virtual_mp4.clone(),
            UnlockCredential::Passphrase(b"big-pw".to_vec().into()),
            &budget,
            &mut progress,
            &cancel,
        )
        .unwrap();
        assert_eq!(report.status, VerifyStatus::VerifiedAll);
    });
}

#[test]
fn tv_m01_04_fmp4_1200_boxes_passes_and_box_flood_65537_returns_resource_limit() {
    let apate_bytes = make_real_standalone_apate(b"fmp4-pw", "seg.txt", b"fragmented ok");
    let budget = Budget::standard();
    let cancel = CancelToken::new();

    // TV-M01-04a: fMP4 with >1,200 top-level boxes (ftyp + moov + 600*(moof+mdat) + uuid = 1,203 boxes).
    let mut fmp4 = Vec::new();
    fmp4.extend_from_slice(&make_box(b"ftyp", b"isom\x00\x00\x02\x00iso5dash"));
    fmp4.extend_from_slice(&make_box(b"moov", &[1u8; 32]));
    for _ in 0..600 {
        fmp4.extend_from_slice(&make_box(b"moof", &[2u8; 16]));
        fmp4.extend_from_slice(&make_box(b"mdat", &[3u8; 24]));
    }
    let cover_fmp4_len = fmp4.len() as u64;
    // Also validate fMP4 as a valid cover MP4!
    let cover_val =
        validate_cover_mp4_for_wrap(&MemorySource::new(fmp4.clone()), &budget, &cancel).unwrap();
    assert_eq!(cover_val.mp4_box_count, 1202);

    fmp4.extend_from_slice(&make_uuid_box(&APATE_V2_CANDIDATE_UUID, &apate_bytes, false));
    let src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(fmp4));
    let scan = scan_mp4_top_level(src.as_ref(), InspectMode::Auto, &budget, &cancel).unwrap();
    assert_eq!(
        scan,
        Mp4ScanOutcome::ApatePayload {
            box_offset: cover_fmp4_len,
            box_len: 24 + apate_bytes.len() as u64,
            payload_offset: cover_fmp4_len + 24,
            payload_len: apate_bytes.len() as u64,
            used_largesize: false,
            mp4_box_count: 1203,
        }
    );

    // TV-M01-04b: 65,537 top-level boxes (1 ftyp + 65,536 8-byte `free` boxes) -> RESOURCE_LIMIT(6)
    // in BOTH Auto and SafeV2Only (never V1 fallback!), and in validate_cover_mp4_for_wrap!
    let mut flood = Vec::with_capacity(16 + 65_536 * 8);
    flood.extend_from_slice(&make_box(b"ftyp", b"isom\x00\x00\x00\x00"));
    let free_box = make_box(b"free", b"");
    for _ in 0..65_536 {
        flood.extend_from_slice(&free_box);
    }
    let flood_src = MemorySource::new(flood);
    for mode in [InspectMode::Auto, InspectMode::SafeV2Only] {
        let err = scan_mp4_top_level(&flood_src, mode, &budget, &cancel).unwrap_err();
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        let ins_err = inspect_container(&flood_src, mode, &budget, &cancel).unwrap_err();
        assert_eq!(ins_err.code, ApateErrorCode::ResourceLimit);
    }
    let cover_err = validate_cover_mp4_for_wrap(&flood_src, &budget, &cancel).unwrap_err();
    assert_eq!(cover_err.code, ApateErrorCode::ResourceLimit);
}

#[test]
fn tv_m01_05_plain_mp4_and_third_party_xmp_uuid_coexistence() {
    let apate_bytes = make_real_standalone_apate(b"xmp-pw", "doc.txt", b"xmp coexist");
    let budget = Budget::standard();
    let cancel = CancelToken::new();

    // TV-M01-05a: pure plain MP4 -> NO_APATE_PAYLOAD(13)
    let plain = MemorySource::new(make_synthetic_mp4_faststart());
    let auto_res = scan_mp4_top_level(&plain, InspectMode::Auto, &budget, &cancel).unwrap();
    assert!(matches!(
        auto_res,
        Mp4ScanOutcome::NoApatePayload {
            mp4_box_count: 3,
            ..
        }
    ));
    let v2_err = scan_mp4_top_level(&plain, InspectMode::SafeV2Only, &budget, &cancel).unwrap_err();
    assert_eq!(v2_err.code, ApateErrorCode::NoApatePayload);
    let open_err = open_apate_payload(Arc::new(plain.clone()), &budget, &cancel)
        .err()
        .expect("must fail with NoApatePayload");
    assert_eq!(open_err.code, ApateErrorCode::NoApatePayload);

    // TV-M01-05b: MP4 with third-party Adobe XMP UUID only -> NO_APATE_PAYLOAD(13) (not CORRUPT!)
    let mut xmp_only = make_synthetic_mp4_faststart();
    xmp_only.extend_from_slice(&make_uuid_box(&XMP_UUID, b"<x:xmpmeta/>", false));
    // Also valid as a cover MP4 for wrapping!
    let cover_ok =
        validate_cover_mp4_for_wrap(&MemorySource::new(xmp_only.clone()), &budget, &cancel)
            .unwrap();
    assert_eq!(cover_ok.mp4_box_count, 4);

    let xmp_src = MemorySource::new(xmp_only.clone());
    assert!(matches!(
        scan_mp4_top_level(&xmp_src, InspectMode::Auto, &budget, &cancel).unwrap(),
        Mp4ScanOutcome::NoApatePayload {
            mp4_box_count: 4,
            ..
        }
    ));
    assert_eq!(
        scan_mp4_top_level(&xmp_src, InspectMode::SafeV2Only, &budget, &cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::NoApatePayload
    );

    // TV-M01-05c: third-party XMP UUID + unique Apate UUID -> ignores XMP, recovers Apate!
    let mut xmp_plus_apate = xmp_only;
    let apate_box_off = xmp_plus_apate.len() as u64;
    xmp_plus_apate.extend_from_slice(&make_uuid_box(
        &APATE_V2_CANDIDATE_UUID,
        &apate_bytes,
        false,
    ));
    let src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(xmp_plus_apate));
    let scan = scan_mp4_top_level(src.as_ref(), InspectMode::Auto, &budget, &cancel).unwrap();
    assert_eq!(
        scan,
        Mp4ScanOutcome::ApatePayload {
            box_offset: apate_box_off,
            box_len: 24 + apate_bytes.len() as u64,
            payload_offset: apate_box_off + 24,
            payload_len: apate_bytes.len() as u64,
            used_largesize: false,
            mp4_box_count: 5,
        }
    );
    with_kdf_lock(|| {
        let mut progress = NoopProgress;
        let (_opened, report) = verify_container(
            src,
            UnlockCredential::Passphrase(b"xmp-pw".to_vec().into()),
            &budget,
            &mut progress,
            &cancel,
        )
        .unwrap();
        assert_eq!(report.status, VerifyStatus::VerifiedAll);
    });
}

#[test]
fn tv_m01_06_malformed_duplicate_size_zero_truncated_and_anti_v1_fallback() {
    let apate_bytes = make_real_standalone_apate(b"neg-pw", "a.txt", b"payload");
    let budget = Budget::standard();
    let cancel = CancelToken::new();

    // 6a: Duplicate Apate UUID boxes -> CORRUPT(2) in BOTH Auto and SafeV2Only (never V1 fallback!)
    let mut dup = make_synthetic_mp4_faststart();
    dup.extend_from_slice(&make_uuid_box(&APATE_V2_CANDIDATE_UUID, &apate_bytes, false));
    dup.extend_from_slice(&make_uuid_box(&APATE_V2_CANDIDATE_UUID, &apate_bytes, false));
    let dup_src = MemorySource::new(dup);
    for mode in [InspectMode::Auto, InspectMode::SafeV2Only] {
        assert_eq!(
            inspect_container(&dup_src, mode, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
    }

    // 6b-1: Apate UUID with non-APATEV2 magic inside -> CORRUPT(2) (NOT Unsupported(1), NO V1 fallback!)
    let mut bad_magic = make_synthetic_mp4_faststart();
    let mut corrupted_payload = apate_bytes.clone();
    corrupted_payload[0] ^= 0xFF;
    bad_magic.extend_from_slice(&make_uuid_box(
        &APATE_V2_CANDIDATE_UUID,
        &corrupted_payload,
        false,
    ));
    let bad_magic_arc: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(bad_magic));
    for mode in [InspectMode::Auto, InspectMode::SafeV2Only] {
        assert_eq!(
            inspect_container(bad_magic_arc.as_ref(), mode, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
    }
    assert_eq!(
        open_apate_payload(Arc::clone(&bad_magic_arc), &budget, &cancel)
            .err()
            .unwrap()
            .code,
        ApateErrorCode::Corrupt
    );

    // 6b-2: Apate UUID box truncated by 1 byte at EOF -> CORRUPT(2) EVEN in Auto mode!
    let mut trunc_apate = make_synthetic_mp4_faststart();
    trunc_apate.extend_from_slice(&make_uuid_box(&APATE_V2_CANDIDATE_UUID, &apate_bytes, false));
    trunc_apate.pop();
    let trunc_src = MemorySource::new(trunc_apate);
    for mode in [InspectMode::Auto, InspectMode::SafeV2Only] {
        assert_eq!(
            scan_mp4_top_level(&trunc_src, mode, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
        assert_eq!(
            inspect_container(&trunc_src, mode, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
    }

    // 6b-3: Apate UUID box with unsupported future format_major inside -> UNSUPPORTED(1) (no V1 fallback)
    let mut future_ver_payload = apate_bytes.clone();
    future_ver_payload[8..10].copy_from_slice(&1u16.to_le_bytes()); // format_major = 1
    let mut future_mp4 = make_synthetic_mp4_faststart();
    future_mp4.extend_from_slice(&make_uuid_box(
        &APATE_V2_CANDIDATE_UUID,
        &future_ver_payload,
        false,
    ));
    let future_arc: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(future_mp4));
    for mode in [InspectMode::Auto, InspectMode::SafeV2Only] {
        assert_eq!(
            inspect_container(future_arc.as_ref(), mode, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Unsupported
        );
    }

    // 6c: Apate UUID box itself declaring size == 0 -> CORRUPT(2) in ALL modes!
    let mut apate_sz0 = make_synthetic_mp4_faststart();
    apate_sz0.extend_from_slice(&0u32.to_be_bytes());
    apate_sz0.extend_from_slice(b"uuid");
    apate_sz0.extend_from_slice(&APATE_V2_CANDIDATE_UUID);
    apate_sz0.extend_from_slice(&apate_bytes);
    let apate_sz0_src = MemorySource::new(apate_sz0);
    for mode in [InspectMode::Auto, InspectMode::SafeV2Only] {
        assert_eq!(
            scan_mp4_top_level(&apate_sz0_src, mode, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
    }
    assert_eq!(
        validate_cover_mp4_for_wrap(&apate_sz0_src, &budget, &cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::Corrupt
    );

    // 6d: Non-Apate box with size == 0:
    // - Write-side `validate_cover_mp4_for_wrap` rejects with UNSUPPORTED(1)!
    // - Read-side `scan_mp4_top_level` cleanly terminates at EOF -> NoApatePayload!
    let mut non_apate_sz0 = Vec::new();
    non_apate_sz0.extend_from_slice(&make_box(b"ftyp", b"isom\x00\x00\x02\x00isommp41"));
    non_apate_sz0.extend_from_slice(&make_box(b"moov", &[0x11; 32]));
    non_apate_sz0.extend_from_slice(&0u32.to_be_bytes()); // mdat extend-to-EOF
    non_apate_sz0.extend_from_slice(b"mdat");
    non_apate_sz0.extend_from_slice(&[0x22; 64]);
    let sz0_src = MemorySource::new(non_apate_sz0);
    assert_eq!(
        validate_cover_mp4_for_wrap(&sz0_src, &budget, &cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::Unsupported
    );
    assert!(matches!(
        scan_mp4_top_level(&sz0_src, InspectMode::Auto, &budget, &cancel).unwrap(),
        Mp4ScanOutcome::NoApatePayload {
            mp4_box_count: 3,
            ..
        }
    ));
    assert_eq!(
        scan_mp4_top_level(&sz0_src, InspectMode::SafeV2Only, &budget, &cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::NoApatePayload
    );

    // 6f: Valid Apate UUID box followed by 5-byte truncated trailing box -> CORRUPT(2) in BOTH modes!
    let mut tail5 = make_synthetic_mp4_faststart();
    tail5.extend_from_slice(&make_uuid_box(&APATE_V2_CANDIDATE_UUID, &apate_bytes, false));
    tail5.extend_from_slice(&[0x00, 0x00, 0x00, 0x10, 0x66]); // 5 bytes (< 8)
    let tail5_src = MemorySource::new(tail5);
    for mode in [InspectMode::Auto, InspectMode::SafeV2Only] {
        assert_eq!(
            inspect_container(&tail5_src, mode, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
    }

    // Additional malformed box lengths (`2..=7`, `largesize < 16`, `uuid < 24`, `uuid64 < 32`, `ftyp < 16`)
    for bad_box in [
        // box_size = 5
        {
            let mut v = make_synthetic_mp4_faststart();
            v.extend_from_slice(&5u32.to_be_bytes());
            v.extend_from_slice(b"free");
            v
        },
        // largesize = 12 (< 16)
        {
            let mut v = make_synthetic_mp4_faststart();
            v.extend_from_slice(&1u32.to_be_bytes());
            v.extend_from_slice(b"free");
            v.extend_from_slice(&12u64.to_be_bytes());
            v
        },
        // uuid 32-bit size = 20 (< 24)
        {
            let mut v = make_synthetic_mp4_faststart();
            v.extend_from_slice(&20u32.to_be_bytes());
            v.extend_from_slice(b"uuid");
            v.extend_from_slice(&[0u8; 12]);
            v
        },
        // uuid 64-bit largesize = 28 (< 32)
        {
            let mut v = make_synthetic_mp4_faststart();
            v.extend_from_slice(&1u32.to_be_bytes());
            v.extend_from_slice(b"uuid");
            v.extend_from_slice(&28u64.to_be_bytes());
            v.extend_from_slice(&[0u8; 12]);
            v
        },
        // ftyp < 16 bytes (12 B)
        make_box(b"ftyp", b"isom"),
        // 64-bit largesize ftyp < 24 bytes (20 B = 16 B header + only 4 B body)
        make_large_box(b"ftyp", b"isom"),
    ] {
        let s = MemorySource::new(bad_box);
        assert_eq!(
            scan_mp4_top_level(&s, InspectMode::SafeV2Only, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
        assert_eq!(
            validate_cover_mp4_for_wrap(&s, &budget, &cancel)
                .unwrap_err()
                .code,
            ApateErrorCode::Corrupt
        );
    }

    // Legacy V1 masked MP4 (valid ftyp + broken tail with valid V1 4-byte LE M trailer, NO Apate UUID):
    // Auto scan returns TruncatedTailNoApatePayload; inspect_container reports LegacyV1 StructureOnly (never auto-restores);
    // SafeV2Only returns CORRUPT(2)!
    let mut v1_like_mp4 = make_synthetic_mp4_faststart();
    let mask_len = v1_like_mp4.len() as i32;
    v1_like_mp4.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01]); // breaks box framing
    v1_like_mp4.extend_from_slice(&mask_len.to_le_bytes());
    let v1_src = MemorySource::new(v1_like_mp4);
    assert!(matches!(
        scan_mp4_top_level(&v1_src, InspectMode::Auto, &budget, &cancel).unwrap(),
        Mp4ScanOutcome::TruncatedTailNoApatePayload {
            valid_boxes_before_break: 3,
            ..
        }
    ));
    assert_eq!(
        scan_mp4_top_level(&v1_src, InspectMode::SafeV2Only, &budget, &cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::Corrupt
    );
    assert!(matches!(
        inspect_container(&v1_src, InspectMode::Auto, &budget, &cancel).unwrap(),
        InspectResult::LegacyV1 {
            confidence: V1Confidence::StructureOnly,
            ..
        }
    ));
}

#[test]
fn payload_tamper_inside_mp4_returns_auth_failed_never_v1_fallback() {
    let mut apate_bytes = make_real_standalone_apate(b"tamper-pw", "secret.txt", b"top secret data");
    // Flip last byte of encrypted payload (Poly1305 tag bit).
    let last = apate_bytes.len() - 1;
    apate_bytes[last] ^= 0x01;

    let mut wrapped = make_synthetic_mp4_faststart();
    wrapped.extend_from_slice(&make_uuid_box(&APATE_V2_CANDIDATE_UUID, &apate_bytes, false));
    let src: Arc<dyn RandomReadAt> = Arc::new(MemorySource::new(wrapped));
    let budget = Budget::standard();
    let cancel = CancelToken::new();

    with_kdf_lock(|| {
        let mut progress = NoopProgress;
        let (_opened, report) = verify_container(
            Arc::clone(&src),
            UnlockCredential::Passphrase(b"tamper-pw".to_vec().into()),
            &budget,
            &mut progress,
            &cancel,
        )
        .unwrap();
        assert_eq!(report.status, VerifyStatus::Failed);
        assert_eq!(
            report.first_failure.as_ref().map(|f| f.error_code),
            Some(ApateErrorCode::AuthFailed)
        );
    });
}

#[test]
fn pre_cancelled_and_unseekable_invariants_zero_reads_zero_writes() {
    let cover = make_synthetic_mp4_faststart();
    let budget = Budget::standard();

    // 1. Pre-cancelled -> 0 reads, 0 writes, CANCELLED(5) across all entry points!
    let pre_cancel = CancelToken::new();
    pre_cancel.cancel();

    let counter = Arc::new(CountingReader::new(cover.clone()));
    assert_eq!(
        scan_mp4_top_level(counter.as_ref(), InspectMode::Auto, &budget, &pre_cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::Cancelled
    );
    assert_eq!(
        validate_cover_mp4_for_wrap(counter.as_ref(), &budget, &pre_cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::Cancelled
    );
    assert_eq!(
        inspect_container(counter.as_ref(), InspectMode::Auto, &budget, &pre_cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::Cancelled
    );
    assert_eq!(
        open_apate_payload(counter.clone(), &budget, &pre_cancel)
            .err()
            .unwrap()
            .code,
        ApateErrorCode::Cancelled
    );
    let mut sink = MemoryArchiveSink::new(true);
    let mut progress = NoopProgress;
    assert_eq!(
        rewrap_mp4_cover(
            counter.clone(),
            counter.clone(),
            &WrapOptions::default(),
            &budget,
            None,
            &mut sink,
            None,
            &mut progress,
            &pre_cancel,
        )
        .err()
        .unwrap()
        .code,
        ApateErrorCode::Cancelled
    );
    assert_eq!(
        extract_standalone_apate(
            counter.clone(),
            &budget,
            None,
            &mut sink,
            None,
            &mut progress,
            &pre_cancel,
        )
        .err()
        .unwrap()
        .code,
        ApateErrorCode::Cancelled
    );
    assert_eq!(counter.calls(), 0);
    assert_eq!(counter.bytes(), 0);
    assert!(sink.data().is_empty());

    // 2. Unseekable source -> LOCAL_COPY_REQUIRED(10)
    let cancel = CancelToken::new();
    let unseekable = Arc::new(MemorySource::new(cover).with_can_seek(false));
    assert_eq!(
        scan_mp4_top_level(unseekable.as_ref(), InspectMode::Auto, &budget, &cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::LocalCopyRequired
    );
    assert_eq!(
        validate_cover_mp4_for_wrap(unseekable.as_ref(), &budget, &cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::LocalCopyRequired
    );
}

#[test]
fn create_mp4_wrapped_rewrap_extract_and_same_source_target_blocking() {
    let cover1 = make_synthetic_mp4_moov_after_mdat();
    let cover2 = make_synthetic_mp4_faststart();
    let budget = Budget::standard();
    let cancel = CancelToken::new();

    let cover1_eid = EntityIdentity::UnixDeviceInode { dev: 1, ino: 100 };
    let cover2_eid = EntityIdentity::UnixDeviceInode { dev: 1, ino: 200 };
    let wrapped1_eid = EntityIdentity::UnixDeviceInode { dev: 1, ino: 300 };

    let sources = vec![SourceInput {
        rel_path: "notes.txt".to_owned(),
        kind: SourceInputKind::File {
            data: Arc::new(MemoryDataSource::new(b"MP4 wrapped note!".to_vec())),
            mime: Some("text/plain".to_owned()),
            mtime_unix_ms: None,
            capture_unix_ms: None,
            thumbnail: None,
        },
        entity_id: Some(EntityIdentity::UnixDeviceInode { dev: 1, ino: 50 }),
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
        passphrase: b"wrap-secret".to_vec().into(),
        kdf_profile: KdfProfile::LowMemory,
        enable_recovery_key: false,
    };

    // TV-M01-06e: SameSourceTarget against cover MP4 is blocked BEFORE writing!
    let cover1_src: Arc<dyn RandomReadAt> =
        Arc::new(MemorySource::new(cover1.clone()).with_entity_id(cover1_eid.clone()));
    let same_sink = MemoryArchiveSink::new(true).with_entity_id(cover1_eid.clone());
    let mut progress = NoopProgress;
    let same_err = create_mp4_wrapped(
        &plan,
        &creds,
        Arc::clone(&cover1_src),
        &WrapOptions::default(),
        &budget,
        Some(&cover1_eid),
        same_sink,
        &mut progress,
        &cancel,
    )
    .err()
    .unwrap();
    assert_eq!(same_err.code, ApateErrorCode::SameSourceTarget);

    // 1. Create MP4-wrapped archive with cover1
    let standalone_for_rewrap =
        make_real_standalone_apate(b"wrap-secret", "notes.txt", b"MP4 wrapped note!");
    let mut wrapped1_bytes = Vec::new();
    with_kdf_lock(|| {
        let sink = MemoryArchiveSink::new(true);
        let mut progress = NoopProgress;
        let res = create_mp4_wrapped(
            &plan,
            &creds,
            Arc::clone(&cover1_src),
            &WrapOptions::default(),
            &budget,
            None,
            sink,
            &mut progress,
            &cancel,
        )
        .unwrap();
        assert_eq!(res.create_result.verification_status, VerificationStatus::VerifiedAll);
        assert_eq!(res.cover_len, cover1.len() as u64);
        assert_eq!(res.box_offset, cover1.len() as u64);
        assert_eq!(res.payload_offset, cover1.len() as u64 + 24);
        assert!(!res.used_largesize);
        assert_eq!(res.mp4_box_count, 4);
        assert_eq!(
            res.create_result
                .verify_report
                .as_ref()
                .and_then(|r| r.appearance_note.as_ref())
                .map(|n| n.public_media_not_cryptographically_authenticated),
            Some(true)
        );
        // Re-create via a fresh sink so we can inspect its raw bytes too
        let mut raw_sink = MemoryArchiveSink::new(true);
        let mut p2 = NoopProgress;
        let _ = rewrap_mp4_cover(
            Arc::new(MemorySource::new(standalone_for_rewrap)),
            Arc::clone(&cover1_src),
            &WrapOptions::default(),
            &budget,
            None,
            &mut raw_sink,
            None,
            &mut p2,
            &cancel,
        )
        .unwrap();
        wrapped1_bytes = raw_sink.into_bytes();
    });

    // Reject double wrapping (passing wrapped1 as a cover MP4 -> CORRUPT(2))!
    assert_eq!(
        validate_cover_mp4_for_wrap(&MemorySource::new(wrapped1_bytes.clone()), &budget, &cancel)
            .unwrap_err()
            .code,
        ApateErrorCode::Corrupt
    );

    // 2. Extract standalone .apate from wrapped1
    let wrapped1_src: Arc<dyn RandomReadAt> =
        Arc::new(MemorySource::new(wrapped1_bytes.clone()).with_entity_id(wrapped1_eid.clone()));

    // SameSourceTarget on extract-apate blocked!
    let mut same_ex_sink = MemoryArchiveSink::new(true).with_entity_id(wrapped1_eid.clone());
    assert_eq!(
        extract_standalone_apate(
            Arc::clone(&wrapped1_src),
            &budget,
            Some(&wrapped1_eid),
            &mut same_ex_sink,
            None,
            &mut progress,
            &cancel,
        )
        .err()
        .unwrap()
        .code,
        ApateErrorCode::SameSourceTarget
    );

    let mut ex_sink = MemoryArchiveSink::new(true);
    let ex_res = extract_standalone_apate(
        Arc::clone(&wrapped1_src),
        &budget,
        None,
        &mut ex_sink,
        None,
        &mut progress,
        &cancel,
    )
    .unwrap();
    assert_eq!(
        ex_res.verification_status,
        CopyVerificationStatus::ReopenByteVerified
    );
    let extracted_apate = ex_sink.into_bytes();
    assert_eq!(&extracted_apate[0..8], &SAFE_V2_MAGIC);
    assert_eq!(
        extracted_apate.as_slice(),
        &wrapped1_bytes[cover1.len() + 24..]
    );

    // 3. Rewrap wrapped1 onto cover2 (forced largesize + cryptographic verify_all!)
    let cover2_src: Arc<dyn RandomReadAt> =
        Arc::new(MemorySource::new(cover2.clone()).with_entity_id(cover2_eid.clone()));
    // Block SameSourceTarget against new cover AND against old archive!
    let mut same_rw_sink = MemoryArchiveSink::new(true).with_entity_id(cover2_eid.clone());
    assert_eq!(
        rewrap_mp4_cover(
            Arc::clone(&wrapped1_src),
            Arc::clone(&cover2_src),
            &WrapOptions::default(),
            &budget,
            Some(&cover2_eid),
            &mut same_rw_sink,
            None,
            &mut progress,
            &cancel,
        )
        .err()
        .unwrap()
        .code,
        ApateErrorCode::SameSourceTarget
    );

    let rewrapped_bytes = with_kdf_lock(|| {
        let mut rw_sink = MemoryArchiveSink::new(true);
        let mut p = NoopProgress;
        let rw_res = rewrap_mp4_cover(
            Arc::clone(&wrapped1_src),
            Arc::clone(&cover2_src),
            &WrapOptions {
                force_largesize: true,
            },
            &budget,
            None,
            &mut rw_sink,
            Some(UnlockCredential::Passphrase(b"wrap-secret".to_vec().into())),
            &mut p,
            &cancel,
        )
        .unwrap();
        assert!(rw_res.source_was_mp4_wrapped);
        assert!(rw_res.used_largesize);
        assert_eq!(rw_res.verification_status, CopyVerificationStatus::VerifiedAll);
        assert_eq!(rw_res.cover_len, cover2.len() as u64);
        assert_eq!(rw_res.payload_len, extracted_apate.len() as u64);
        rw_sink.into_bytes()
    });

    // Byte-for-byte identity of inner `.apate` payload across rewrap!
    assert_eq!(&rewrapped_bytes[..cover2.len()], cover2.as_slice());
    assert_eq!(
        &rewrapped_bytes[cover2.len() + 32..],
        extracted_apate.as_slice()
    );

    // Extracting from standalone `.apate` is cleanly rejected with UNSUPPORTED(1).
    let mut bad_ex_sink = MemoryArchiveSink::new(true);
    assert_eq!(
        extract_standalone_apate(
            Arc::new(MemorySource::new(extracted_apate)),
            &budget,
            None,
            &mut bad_ex_sink,
            None,
            &mut progress,
            &cancel,
        )
        .err()
        .unwrap()
        .code,
        ApateErrorCode::Unsupported
    );
}
