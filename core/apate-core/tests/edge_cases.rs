//! Independent boundary, anti-OOM, and security regression tests for `apate-core`
//! (`P1-06-R1` boundary suite, author: DeepSeek Max).
//!
//! Only `apate-core` public API and `std` are used (no additional crates/features).
//! All cryptographic inputs are synthetic test data; every real archive is produced
//! through the public `create` API using the LowMemory KDF profile for speed.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, ErrorKind, Read};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use apate_core::constants::*;
use apate_core::{
    cancel, contains_bidi_control, create, export, format_recovery_key, inspect,
    is_valid_mime_bytes, is_windows_reserved_name, list, lock, object_encoded_len,
    parse_recovery_key, plan_create, plan_export, plan_export_with_probe, read_at, unlock,
    verify_all, ApateError, ApateErrorCode, AppearanceSpec, ArchiveTargetSink, Budget,
    CancelToken, CleanupReport, CreateCredentials, CreateOptions, DirOrFile, EntityIdentity,
    EntryKind, ExistingFilePolicy, ExistingTargetProbe, ExportFileWriter, ExportPlan,
    ExportPolicy, ExportSelection, ExportTargetSink, GlobalKdfGuard, InspectMode, InspectResult,
    KdfProfile, ListQuery, Manifest, ManifestEntry, MemoryArchiveSink, MemoryDataSource,
    MemorySource, NameMapping, NoopProgress, PlannedExportItem, PlannedItemAction,
    ProgressEvent, ProgressSink, PublicHeader, RandomReadAt, RenamePolicy, RenameReason,
    ReopenableDataSource, SessionHandle, SessionState, SourceInput, SourceInputKind,
    TargetCapabilities, TargetFsProfile, ThumbnailInput, UnlockCredential, V1Confidence,
    VerificationStatus, VerifyStatus, STATUS_OK,
};

// ---------------------------------------------------------------------------
// Thread-local allocation tracker (proves anti-OOM zero large allocations)
// ---------------------------------------------------------------------------

thread_local! {
    static TRACK_ALLOC: Cell<bool> = const { Cell::new(false) };
    static MAX_SINGLE_ALLOC: Cell<usize> = const { Cell::new(0) };
}

struct TrackingAllocator;

fn record_alloc(size: usize) {
    let _ = TRACK_ALLOC.try_with(|tracking| {
        if tracking.get() {
            MAX_SINGLE_ALLOC.with(|max| {
                if size > max.get() {
                    max.set(size);
                }
            });
        }
    });
}

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: TrackingAllocator = TrackingAllocator;

fn measure_max_single_alloc<R>(f: impl FnOnce() -> R) -> (R, usize) {
    MAX_SINGLE_ALLOC.with(|c| c.set(0));
    TRACK_ALLOC.with(|c| c.set(true));
    let result = f();
    TRACK_ALLOC.with(|c| c.set(false));
    let max = MAX_SINGLE_ALLOC.with(|c| c.get());
    (result, max)
}

// ---------------------------------------------------------------------------
// Global KDF serialization (apate-core enforces process-global max_concurrent_kdf = 1)
// ---------------------------------------------------------------------------

static TEST_KDF_MUTEX: Mutex<()> = Mutex::new(());

fn with_kdf_lock<R>(f: impl FnOnce() -> R) -> R {
    let _guard = TEST_KDF_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

// ---------------------------------------------------------------------------
// Sentinels + sanitization assertions
// ---------------------------------------------------------------------------

const SENTINEL_FILE: &str = "CANARY_SECRET_FILE_7f2a.txt";
const SENTINEL_DIR: &str = "/Users/canary-private/dir-a91b";
const SENTINEL_PASS: &str = "Canary-Pass-9d3e";
const SENTINEL_CONTENT: &str = "PLAINTEXT_CANARY_CONTENT_5e8c";
const SENTINEL_URI: &str = "content://canary.provider/secret-doc-42";

fn base_sentinels() -> Vec<String> {
    vec![
        SENTINEL_FILE.to_owned(),
        SENTINEL_DIR.to_owned(),
        SENTINEL_PASS.to_owned(),
        SENTINEL_CONTENT.to_owned(),
        SENTINEL_URI.to_owned(),
    ]
}

fn assert_sanitized(err: &ApateError, sentinels: &[String]) {
    let display = err.to_string();
    for sentinel in sentinels {
        assert!(!sentinel.is_empty());
        assert!(
            !err.reason.contains(sentinel.as_str()),
            "reason leaked sentinel {sentinel:?}: {err:?}"
        );
        assert!(
            !err.safe_message.contains(sentinel.as_str()),
            "safe_message leaked sentinel {sentinel:?}: {err:?}"
        );
        assert!(
            !display.contains(sentinel.as_str()),
            "Display leaked sentinel {sentinel:?}: {display}"
        );
    }
}

trait ResultErrOrExt<T> {
    fn err_or(self, context: &str) -> ApateError;
}

impl<T> ResultErrOrExt<T> for Result<T, ApateError> {
    fn err_or(self, context: &str) -> ApateError {
        match self {
            Ok(_) => panic!("{context}: expected error, got Ok"),
            Err(err) => err,
        }
    }
}

fn record_error(
    err: ApateError,
    expected: ApateErrorCode,
    sentinels: &[String],
    seen: &mut HashSet<u32>,
) {
    assert_eq!(
        err.code, expected,
        "expected {expected}, got {}",
        err.code
    );
    assert_eq!(err.code.as_u32(), expected.as_u32());
    assert_sanitized(&err, sentinels);
    seen.insert(expected.as_u32());
}

// ---------------------------------------------------------------------------
// Small helpers and credential constructors (Zeroizing constructed via Into)
// ---------------------------------------------------------------------------

fn pass_cred(passphrase: &[u8]) -> UnlockCredential {
    UnlockCredential::Passphrase(passphrase.to_vec().into())
}

fn recovery_cred(key: &str) -> UnlockCredential {
    UnlockCredential::RecoveryKey(key.to_owned().into())
}

fn create_creds(passphrase: &[u8], enable_recovery_key: bool) -> CreateCredentials {
    CreateCredentials {
        passphrase: passphrase.to_vec().into(),
        kdf_profile: KdfProfile::LowMemory,
        enable_recovery_key,
    }
}

fn low_memory_options(enable_recovery_key: bool) -> CreateOptions {
    CreateOptions {
        chunk_size: DEFAULT_CHUNK_SIZE,
        enable_recovery_key,
        kdf_profile: KdfProfile::LowMemory,
        created_unix_ms: 0,
    }
}

fn caps_no_readback() -> TargetCapabilities {
    TargetCapabilities {
        target_entity_id: None,
        supports_readback: false,
    }
}

fn memory_source_arc(bytes: Vec<u8>) -> Arc<dyn RandomReadAt> {
    Arc::new(MemorySource::new(bytes))
}

fn file_source(rel_path: &str, content: &[u8], mime: Option<&str>) -> SourceInput {
    SourceInput {
        rel_path: rel_path.to_owned(),
        kind: SourceInputKind::File {
            data: Arc::new(MemoryDataSource::new(content.to_vec())),
            mime: mime.map(str::to_owned),
            mtime_unix_ms: None,
            capture_unix_ms: None,
            thumbnail: None,
        },
        entity_id: None,
    }
}

fn parse_header(bytes: &[u8], budget: &Budget) -> Result<PublicHeader, ApateError> {
    let source = MemorySource::new(bytes.to_vec());
    PublicHeader::parse_and_validate(&source, budget, &CancelToken::new(), false)
}

fn parse_manifest(
    plain: &[u8],
    header: &PublicHeader,
    budget: &Budget,
) -> Result<Manifest, ApateError> {
    Manifest::parse_and_validate(plain, header, budget, &CancelToken::new())
}

fn flip_alphabet_char(input: &str, idx: usize) -> String {
    let mut chars: Vec<char> = input.chars().collect();
    chars[idx] = if chars[idx] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Counting / instrumentation I/O doubles
// ---------------------------------------------------------------------------

struct CountingSource {
    inner: Arc<dyn RandomReadAt>,
    read_calls: AtomicU64,
    bytes_read: AtomicU64,
}

impl CountingSource {
    fn new(inner: Arc<dyn RandomReadAt>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            read_calls: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
        })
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

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        self.bytes_read.fetch_add(buf.len() as u64, Ordering::SeqCst);
        self.inner.read_exact_at(offset, buf)
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        self.inner.entity_id()
    }
}

struct CountingReader {
    inner: Cursor<Vec<u8>>,
    bytes_read: Arc<AtomicU64>,
}

impl Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }
}

struct CountingDataSource {
    bytes: Vec<u8>,
    open_calls: AtomicU64,
    bytes_read: Arc<AtomicU64>,
}

impl CountingDataSource {
    fn new(bytes: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            bytes,
            open_calls: AtomicU64::new(0),
            bytes_read: Arc::new(AtomicU64::new(0)),
        })
    }

    fn reset(&self) {
        self.open_calls.store(0, Ordering::SeqCst);
        self.bytes_read.store(0, Ordering::SeqCst);
    }

    fn open_calls(&self) -> u64 {
        self.open_calls.load(Ordering::SeqCst)
    }

    fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::SeqCst)
    }
}

impl ReopenableDataSource for CountingDataSource {
    fn open_stream(&self) -> Result<Box<dyn Read + Send>, ApateError> {
        self.open_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(CountingReader {
            inner: Cursor::new(self.bytes.clone()),
            bytes_read: self.bytes_read.clone(),
        }))
    }
}

struct TrackingArchiveSink {
    data: Vec<u8>,
    supports_readback: bool,
    writes: u64,
    bytes_written_total: u64,
    aborted: bool,
    abort_calls: u32,
    committed: bool,
}

impl TrackingArchiveSink {
    fn new(supports_readback: bool) -> Self {
        Self {
            data: Vec::new(),
            supports_readback,
            writes: 0,
            bytes_written_total: 0,
            aborted: false,
            abort_calls: 0,
            committed: false,
        }
    }

    fn data(&self) -> &[u8] {
        &self.data
    }

    fn writes(&self) -> u64 {
        self.writes
    }

    fn bytes_written_total(&self) -> u64 {
        self.bytes_written_total
    }

    fn aborted(&self) -> bool {
        self.aborted
    }

    fn abort_calls(&self) -> u32 {
        self.abort_calls
    }

    fn committed(&self) -> bool {
        self.committed
    }
}

impl ArchiveTargetSink for TrackingArchiveSink {
    fn supports_readback(&self) -> bool {
        self.supports_readback
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        self.writes += 1;
        self.bytes_written_total += buf.len() as u64;
        self.data.extend_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ApateError> {
        Ok(())
    }

    fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError> {
        if self.supports_readback {
            Ok(Some(Arc::new(MemorySource::new(self.data.clone()))))
        } else {
            Ok(None)
        }
    }

    fn commit(&mut self) -> Result<(), ApateError> {
        self.committed = true;
        Ok(())
    }

    fn abort_and_cleanup(&mut self) -> CleanupReport {
        self.aborted = true;
        self.abort_calls += 1;
        self.data.clear();
        CleanupReport::deleted()
    }
}

#[derive(Default)]
struct ExportSinkState {
    dirs: Vec<String>,
    files: HashMap<String, Vec<u8>>,
    begin_file_calls: u32,
    bytes_written: u64,
    aborted_writers: u32,
}

#[derive(Clone, Default)]
struct SharedExportSink {
    state: Arc<Mutex<ExportSinkState>>,
}

impl SharedExportSink {
    fn new() -> Self {
        Self::default()
    }

    fn files(&self) -> HashMap<String, Vec<u8>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).files.clone()
    }

    fn dirs(&self) -> Vec<String> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).dirs.clone()
    }

    fn file(&self, path: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .files
            .get(path)
            .cloned()
    }

    fn begin_file_calls(&self) -> u32 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .begin_file_calls
    }

    fn bytes_written(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bytes_written
    }

    fn aborted_writers(&self) -> u32 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .aborted_writers
    }
}

struct SharedExportWriter {
    rel_path: String,
    buf: Vec<u8>,
    state: Arc<Mutex<ExportSinkState>>,
}

impl ExportFileWriter for SharedExportWriter {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        self.buf.extend_from_slice(buf);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bytes_written += buf.len() as u64;
        Ok(())
    }

    fn commit(self: Box<Self>) -> Result<(), ApateError> {
        let me = *self;
        me.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .files
            .insert(me.rel_path, me.buf);
        Ok(())
    }

    fn abort_and_cleanup(mut self: Box<Self>) -> CleanupReport {
        self.buf.clear();
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .aborted_writers += 1;
        CleanupReport::deleted()
    }
}

impl ExportTargetSink for SharedExportSink {
    fn exists(&self, target_rel_path: &str) -> Result<bool, ApateError> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(state.files.contains_key(target_rel_path)
            || state.dirs.iter().any(|d| d == target_rel_path))
    }

    fn create_dir(&mut self, target_rel_path: &str) -> Result<(), ApateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.dirs.iter().any(|d| d == target_rel_path) {
            state.dirs.push(target_rel_path.to_owned());
        }
        Ok(())
    }

    fn begin_file(
        &mut self,
        target_rel_path: &str,
        _mtime_unix_ms: Option<i64>,
    ) -> Result<Box<dyn ExportFileWriter>, ApateError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .begin_file_calls += 1;
        Ok(Box::new(SharedExportWriter {
            rel_path: target_rel_path.to_owned(),
            buf: Vec::new(),
            state: self.state.clone(),
        }))
    }
}

#[derive(Clone, Copy)]
enum SourceMutation {
    Shrink,
    Grow,
    SameLenChange,
}

struct MutatingSource {
    original: Vec<u8>,
    mutated: Vec<u8>,
    open_calls: AtomicUsize,
}

impl MutatingSource {
    fn new(original: &[u8], mutation: SourceMutation) -> Arc<Self> {
        let mutated = match mutation {
            SourceMutation::Shrink => original[..original.len() - 4].to_vec(),
            SourceMutation::Grow => {
                let mut grown = original.to_vec();
                grown.extend_from_slice(b"GROWTH");
                grown
            }
            SourceMutation::SameLenChange => {
                let mut changed = original.to_vec();
                changed[0] ^= 0x01;
                changed
            }
        };
        Arc::new(Self {
            original: original.to_vec(),
            mutated,
            open_calls: AtomicUsize::new(0),
        })
    }

    fn open_calls(&self) -> usize {
        self.open_calls.load(Ordering::SeqCst)
    }

    fn original(&self) -> &[u8] {
        &self.original
    }
}

impl ReopenableDataSource for MutatingSource {
    fn open_stream(&self) -> Result<Box<dyn Read + Send>, ApateError> {
        let call = self.open_calls.fetch_add(1, Ordering::SeqCst);
        let bytes = if call == 0 {
            self.original.clone()
        } else {
            self.mutated.clone()
        };
        Ok(Box::new(Cursor::new(bytes)))
    }
}

// ---------------------------------------------------------------------------
// Shared fixtures
// ---------------------------------------------------------------------------

const NOTE_CONTENT: &[u8] = b"Hello, Apate edge cases!";

struct Fixture {
    bytes: Vec<u8>,
    header: PublicHeader,
    recovery_key: Option<String>,
    passphrase: Vec<u8>,
}

fn build_fixture(
    sources: &[SourceInput],
    passphrase: &[u8],
    enable_recovery_key: bool,
    supports_readback: bool,
) -> Fixture {
    let budget = Budget::standard();
    let cancel = CancelToken::new();
    let options = low_memory_options(enable_recovery_key);
    let target_caps = TargetCapabilities {
        target_entity_id: None,
        supports_readback,
    };
    let plan = plan_create(
        sources,
        &AppearanceSpec::StandaloneApate,
        &target_caps,
        &options,
        &budget,
        &cancel,
    )
    .expect("plan_create fixture");
    let creds = create_creds(passphrase, enable_recovery_key);
    let mut sink = MemoryArchiveSink::new(supports_readback);
    let mut progress = NoopProgress;
    let result = create(
        &plan,
        &creds,
        &AppearanceSpec::StandaloneApate,
        &mut sink,
        &mut progress,
        &cancel,
    )
    .expect("create fixture");
    let expected_status = if supports_readback {
        VerificationStatus::VerifiedAll
    } else {
        VerificationStatus::WriteUnverified
    };
    assert_eq!(result.verification_status, expected_status);
    let bytes = sink.into_bytes();
    assert_eq!(result.archive_total_len, bytes.len() as u64);
    let header = parse_header(&bytes, &Budget::standard()).expect("parse fixture header");
    let recovery_key = result
        .recovery_key
        .as_ref()
        .map(|rk| rk.as_str().to_owned());
    Fixture {
        bytes,
        header,
        recovery_key,
        passphrase: passphrase.to_vec(),
    }
}

fn simple_sources() -> Vec<SourceInput> {
    vec![
        SourceInput {
            rel_path: "folder".to_owned(),
            kind: SourceInputKind::Dir,
            entity_id: None,
        },
        file_source("empty.bin", b"", None),
        file_source("note.txt", NOTE_CONTENT, Some("text/plain")),
    ]
}

static BASIC_FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn basic_fixture() -> &'static Fixture {
    BASIC_FIXTURE.get_or_init(|| {
        build_fixture(
            &simple_sources(),
            b"apate-edge-passphrase",
            true,
            true,
        )
    })
}

static EMPTY_FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn empty_fixture() -> &'static Fixture {
    EMPTY_FIXTURE.get_or_init(|| {
        build_fixture(
            &[] as &[SourceInput],
            b"apate-empty-passphrase",
            false,
            false,
        )
    })
}

fn thumbnail_file_content() -> Vec<u8> {
    (0..300).map(|i| (i % 251) as u8).collect()
}

fn thumbnail_thumb_content() -> Vec<u8> {
    (0..2048).map(|i| ((i * 7) % 251) as u8).collect()
}

fn thumbnail_sources() -> Vec<SourceInput> {
    vec![SourceInput {
        rel_path: "photo.jpg".to_owned(),
        kind: SourceInputKind::File {
            data: Arc::new(MemoryDataSource::new(thumbnail_file_content())),
            mime: Some("image/jpeg".to_owned()),
            mtime_unix_ms: None,
            capture_unix_ms: None,
            thumbnail: Some(ThumbnailInput {
                mime: Some("image/jpeg".to_owned()),
                data: Arc::new(MemoryDataSource::new(thumbnail_thumb_content())),
            }),
        },
        entity_id: None,
    }]
}

static THUMBNAIL_FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn thumbnail_fixture() -> &'static Fixture {
    THUMBNAIL_FIXTURE.get_or_init(|| {
        build_fixture(
            &thumbnail_sources(),
            b"apate-thumbnail-passphrase",
            false,
            false,
        )
    })
}

fn long_export_name() -> String {
    format!("{}.txt", "a".repeat(250))
}

fn export_name_sources() -> Vec<SourceInput> {
    let names: [(&str, &[u8]); 10] = [
        ("CON.a.b", b"con"),
        ("CON .txt", b"con-sp"),
        ("note. ", b"note"),
        ("Photo.JPG", b"upper"),
        ("photo.jpg", b"lower"),
        ("caf\u{00e9}.txt", b"nfc"),
        ("cafe\u{0301}.txt", b"nfd"),
        ("evil\u{202e}txt", b"bidi"),
        ("a:b.txt", b"colon"),
        ("a?b.txt", b"question"),
    ];
    let mut sources: Vec<SourceInput> = names
        .iter()
        .map(|(name, content)| file_source(name, content, None))
        .collect();
    sources.push(file_source(&long_export_name(), b"long", None));
    sources
}

static EXPORT_NAMES_FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn export_names_fixture() -> &'static Fixture {
    EXPORT_NAMES_FIXTURE.get_or_init(|| {
        build_fixture(
            &export_name_sources(),
            b"apate-names-passphrase",
            false,
            false,
        )
    })
}

fn entry_by_name<'a>(entries: &'a [ManifestEntry], name: &str) -> &'a ManifestEntry {
    entries
        .iter()
        .find(|e| e.name() == name)
        .unwrap_or_else(|| panic!("entry {name:?} not found"))
}

fn object_id_by_name(session: &SessionHandle, name: &str) -> u64 {
    let view = session.manifest_view().expect("manifest view");
    let entries = view.entries_cloned().expect("entries");
    entry_by_name(&entries, name).object_id()
}

fn plan_item(plan: &ExportPlan, object_id: u64) -> &PlannedExportItem {
    plan.items
        .iter()
        .find(|item| item.object_id == object_id)
        .unwrap_or_else(|| panic!("planned export item {object_id} not found"))
}

fn plan_mapping(plan: &ExportPlan, object_id: u64) -> Option<&NameMapping> {
    plan.name_mappings
        .iter()
        .find(|m| m.object_id == object_id)
}

// ---------------------------------------------------------------------------
// Synthetic manifest encoder (public Manifest::parse_and_validate inputs)
// ---------------------------------------------------------------------------

fn manifest_header_bytes(
    entry_count: u32,
    reserved_0: u32,
    payload_region_offset: u64,
    payload_region_len: u64,
    archive_total_len: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MANIFEST_HEADER_LEN);
    out.extend_from_slice(&MANIFEST_MAGIC);
    out.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0i64.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&reserved_0.to_le_bytes());
    out.extend_from_slice(&payload_region_offset.to_le_bytes());
    out.extend_from_slice(&payload_region_len.to_le_bytes());
    out.extend_from_slice(&archive_total_len.to_le_bytes());
    assert_eq!(out.len(), MANIFEST_HEADER_LEN);
    out
}

struct TestEntry {
    object_id: u64,
    parent_id: u64,
    kind: u8,
    entry_flags: u8,
    name: Vec<u8>,
    mime: Vec<u8>,
    entry_reserved: u16,
    plain_len: u64,
    payload_offset: u64,
    payload_encoded_len: u64,
    thumbnail_object_id: u64,
    mtime_unix_ms: i64,
    capture_unix_ms: i64,
    content_sha256: [u8; 32],
}

impl TestEntry {
    fn dir(object_id: u64, parent_id: u64, name: &[u8]) -> Self {
        Self {
            object_id,
            parent_id,
            kind: ENTRY_KIND_DIR,
            entry_flags: 0,
            name: name.to_vec(),
            mime: Vec::new(),
            entry_reserved: 0,
            plain_len: 0,
            payload_offset: 0,
            payload_encoded_len: 0,
            thumbnail_object_id: 0,
            mtime_unix_ms: 0,
            capture_unix_ms: 0,
            content_sha256: [0u8; 32],
        }
    }

    fn file(
        object_id: u64,
        parent_id: u64,
        name: &[u8],
        mime: &[u8],
        plain_len: u64,
        payload_offset: u64,
        chunk_size: u32,
    ) -> Self {
        let payload_encoded_len =
            object_encoded_len(plain_len, chunk_size).expect("test entry encoded len");
        Self {
            object_id,
            parent_id,
            kind: ENTRY_KIND_FILE,
            entry_flags: 0,
            name: name.to_vec(),
            mime: mime.to_vec(),
            entry_reserved: 0,
            plain_len,
            payload_offset,
            payload_encoded_len,
            thumbnail_object_id: 0,
            mtime_unix_ms: 0,
            capture_unix_ms: 0,
            content_sha256: [0x33u8; 32],
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            MANIFEST_ENTRY_FIXED_LEN + self.name.len() + self.mime.len(),
        );
        out.extend_from_slice(&self.object_id.to_le_bytes());
        out.extend_from_slice(&self.parent_id.to_le_bytes());
        out.push(self.kind);
        out.push(self.entry_flags);
        out.extend_from_slice(&(self.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.mime.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.entry_reserved.to_le_bytes());
        out.extend_from_slice(&self.plain_len.to_le_bytes());
        out.extend_from_slice(&self.payload_offset.to_le_bytes());
        out.extend_from_slice(&self.payload_encoded_len.to_le_bytes());
        out.extend_from_slice(&self.thumbnail_object_id.to_le_bytes());
        out.extend_from_slice(&self.mtime_unix_ms.to_le_bytes());
        out.extend_from_slice(&self.capture_unix_ms.to_le_bytes());
        out.extend_from_slice(&self.content_sha256);
        out.extend_from_slice(&self.name);
        out.extend_from_slice(&self.mime);
        out
    }
}

fn manifest_plain(
    entry_count_declared: u32,
    reserved_0: u32,
    payload_region_offset: u64,
    payload_region_len: u64,
    archive_total_len: u64,
    entries: &[TestEntry],
) -> Vec<u8> {
    let mut out = manifest_header_bytes(
        entry_count_declared,
        reserved_0,
        payload_region_offset,
        payload_region_len,
        archive_total_len,
    );
    for entry in entries {
        out.extend_from_slice(&entry.encode());
    }
    out
}

fn empty_manifest(header: &PublicHeader, entries: &[TestEntry]) -> Vec<u8> {
    manifest_plain(
        entries.len() as u32,
        0,
        header.payload_region_offset(),
        header.payload_region_len(),
        header.archive_total_len(),
        entries,
    )
}

fn basic_manifest_baseline(fixture: &Fixture) -> Vec<u8> {
    let header = &fixture.header;
    let payload_offset = header.payload_region_offset();
    let chunk_size = header.chunk_size();
    let empty_enc = object_encoded_len(0, chunk_size).expect("empty encoded len");
    let note_enc =
        object_encoded_len(NOTE_CONTENT.len() as u64, chunk_size).expect("note encoded len");
    assert_eq!(header.payload_region_len(), empty_enc + note_enc);
    let entries = [
        TestEntry::file(1, 0, b"empty.bin", b"", 0, payload_offset, chunk_size),
        TestEntry::file(
            2,
            0,
            b"note.txt",
            b"text/plain",
            NOTE_CONTENT.len() as u64,
            payload_offset + empty_enc,
            chunk_size,
        ),
    ];
    manifest_plain(
        2,
        0,
        payload_offset,
        header.payload_region_len(),
        header.archive_total_len(),
        &entries,
    )
}

fn legacy_v1_structure_bytes() -> Vec<u8> {
    // L = 10, M = 3, N = 3 -> H = 3, T = 3, T + H + 4 == 10 (STRUCTURE_ONLY match).
    let mut bytes = vec![0u8; 10];
    bytes[6..10].copy_from_slice(&3i32.to_le_bytes());
    bytes
}

fn mp4_without_apate_payload(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // ftyp box: 20 bytes total (valid >= 16 B minimum).
    out.extend_from_slice(&20u32.to_be_bytes());
    out.extend_from_slice(b"ftyp");
    out.extend_from_slice(b"isom");
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"isom");
    // free box carrying arbitrary (sentinel) bytes.
    let size = 8 + payload.len();
    out.extend_from_slice(&(size as u32).to_be_bytes());
    out.extend_from_slice(b"free");
    out.extend_from_slice(payload);
    out
}

// ---------------------------------------------------------------------------
// 1. Error codes 0..=17 and diagnostic sanitization
// ---------------------------------------------------------------------------

#[test]
fn error_code_table_covers_0_to_17_and_budget_hard_caps() {
    assert_eq!(STATUS_OK, 0);
    assert_eq!(ApateErrorCode::ALL.len(), 17);
    let expected_names = [
        "UNSUPPORTED",
        "CORRUPT",
        "AUTH_FAILED",
        "OUT_OF_BOUNDS",
        "CANCELLED",
        "RESOURCE_LIMIT",
        "IO",
        "STRUCTURE_ONLY_V1",
        "REAUTH_REQUIRED",
        "LOCAL_COPY_REQUIRED",
        "WRITE_UNVERIFIED",
        "SOURCE_CHANGED",
        "NO_APATE_PAYLOAD",
        "SAME_SOURCE_TARGET",
        "INVALID_PATH",
        "SESSION_LOCKED",
        "INVALID_ARGUMENT",
    ];
    let mut names = HashSet::new();
    for (index, code) in ApateErrorCode::ALL.iter().enumerate() {
        let expected_num = index as u32 + 1;
        assert_eq!(code.as_u32(), expected_num);
        assert_eq!(code.as_exit_code(), expected_num as i32);
        assert_eq!(code.constant_name(), expected_names[index]);
        assert!(names.insert(code.constant_name()));
        assert_eq!(ApateErrorCode::from_u32(expected_num), Some(*code));
        assert_eq!(
            format!("{code}"),
            format!("{}({expected_num})", expected_names[index])
        );
    }
    // Canonical mapping in this crate: CANCELLED = 5, IO = 7.
    assert_eq!(ApateErrorCode::Cancelled.as_u32(), 5);
    assert_eq!(ApateErrorCode::Io.as_u32(), 7);
    assert_eq!(ApateErrorCode::from_u32(0), None);
    assert_eq!(ApateErrorCode::from_u32(18), None);

    // Budget::validate allows max_header_bytes < 128 (read-time RESOURCE_LIMIT instead).
    let tiny_budget = Budget {
        max_header_bytes: 127,
        ..Budget::standard()
    };
    assert!(tiny_budget.validate().is_ok());
    assert!(Budget::restricted().validate().is_ok());

    let over_cap = [
        (
            "max_header_bytes",
            Budget {
                max_header_bytes: MAX_HEADER_BYTES + 1,
                ..Budget::standard()
            },
        ),
        (
            "max_kdf_mem_kib",
            Budget {
                max_kdf_mem_kib: MAX_KDF_MEM_KIB + 1,
                ..Budget::standard()
            },
        ),
        (
            "max_manifest_bytes",
            Budget {
                max_manifest_bytes: MAX_MANIFEST_CIPHERTEXT_BYTES + 1,
                ..Budget::standard()
            },
        ),
        (
            "max_manifest_entries",
            Budget {
                max_manifest_entries: MAX_MANIFEST_ENTRIES + 1,
                ..Budget::standard()
            },
        ),
        (
            "max_chunk_size",
            Budget {
                max_chunk_size: MAX_CHUNK_SIZE + 1,
                ..Budget::standard()
            },
        ),
        (
            "max_dir_depth",
            Budget {
                max_dir_depth: MAX_DIR_DEPTH + 1,
                ..Budget::standard()
            },
        ),
        (
            "max_thumbnail_bytes",
            Budget {
                max_thumbnail_bytes: MAX_THUMBNAIL_BYTES + 1,
                ..Budget::standard()
            },
        ),
        (
            "max_single_read_at_bytes",
            Budget {
                max_single_read_at_bytes: MAX_SINGLE_READ_AT_BYTES_HARD + 1,
                ..Budget::standard()
            },
        ),
        (
            "max_mp4_top_level_boxes",
            Budget {
                max_mp4_top_level_boxes: MAX_MP4_TOP_LEVEL_BOXES_HARD + 1,
                ..Budget::standard()
            },
        ),
        (
            "max_object_key_cache",
            Budget {
                max_object_key_cache: MAX_OBJECT_KEY_CACHE_ENTRIES + 1,
                ..Budget::standard()
            },
        ),
    ];
    for (label, budget) in over_cap {
        let err = budget.validate().expect_err(label);
        assert_eq!(err.code, ApateErrorCode::InvalidArgument, "case {label}");
        assert_sanitized(&err, &base_sentinels());
    }
}

#[test]
fn io_error_mapping_branches_never_embed_os_messages_or_sentinels() {
    let sentinels = base_sentinels();
    let sensitive_io_text = format!(
        "OS failure at {SENTINEL_DIR}/{SENTINEL_FILE} pass={SENTINEL_PASS} uri={SENTINEL_URI} content={SENTINEL_CONTENT}"
    );
    let kind_cases = [
        (ErrorKind::OutOfMemory, ApateErrorCode::ResourceLimit),
        (ErrorKind::StorageFull, ApateErrorCode::ResourceLimit),
        (ErrorKind::PermissionDenied, ApateErrorCode::ReauthRequired),
        (ErrorKind::UnexpectedEof, ApateErrorCode::Io),
        (ErrorKind::NotFound, ApateErrorCode::Io),
        (ErrorKind::AlreadyExists, ApateErrorCode::Io),
        (ErrorKind::Interrupted, ApateErrorCode::Io),
        (ErrorKind::WriteZero, ApateErrorCode::Io),
        (ErrorKind::Other, ApateErrorCode::Io),
    ];
    for (kind, expected) in kind_cases {
        let io_err = std::io::Error::new(kind, sensitive_io_text.clone());
        let err = ApateError::from_io_error(&io_err, "canary_io_reason");
        assert_eq!(err.code, expected, "kind {kind:?}");
        assert_sanitized(&err, &sentinels);
    }
    #[cfg(unix)]
    {
        for raw in [12, 28, 69, 122] {
            let io_err = std::io::Error::from_raw_os_error(raw);
            let err = ApateError::from_io_error(&io_err, "canary_raw_os_reason");
            assert_eq!(err.code, ApateErrorCode::ResourceLimit, "raw {raw}");
            assert_sanitized(&err, &sentinels);
        }
    }
}

#[test]
fn representative_operation_errors_never_leak_sentinels() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let mut sentinels = base_sentinels();
        let recovery_key = fixture
            .recovery_key
            .as_ref()
            .expect("basic fixture has recovery slot");
        sentinels.push(recovery_key.clone());
        sentinels.push(recovery_key[5..9].to_owned());
        let mut seen: HashSet<u32> = HashSet::new();

        // 1 UNSUPPORTED
        let err = inspect(
            &MemorySource::new(vec![0xAB; 64]),
            InspectMode::SafeV2Only,
            &budget,
            &active,
        )
        .err_or("invalid magic must fail");
        record_error(err, ApateErrorCode::Unsupported, &sentinels, &mut seen);

        // 2 CORRUPT (forged fixed header body without updating header_sha256)
        let mut corrupt_bytes = fixture.bytes.clone();
        corrupt_bytes[24] ^= 0x01;
        let err = inspect(
            &MemorySource::new(corrupt_bytes),
            InspectMode::Auto,
            &budget,
            &active,
        )
        .err_or("forged header must fail");
        record_error(err, ApateErrorCode::Corrupt, &sentinels, &mut seen);

        // 3 AUTH_FAILED (wrong passphrase containing a sentinel)
        let wrong_pass = format!("{SENTINEL_PASS}-wrong");
        let err = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(wrong_pass.as_bytes()),
            &budget,
            &active,
        )
        .err_or("wrong passphrase must fail");
        record_error(err, ApateErrorCode::AuthFailed, &sentinels, &mut seen);

        let flipped_recovery = flip_alphabet_char(recovery_key, recovery_key.len() - 1);
        let err = unlock(
            memory_source_arc(fixture.bytes.clone()),
            recovery_cred(&flipped_recovery),
            &budget,
            &active,
        )
        .err_or("wrong recovery key must fail");
        record_error(err, ApateErrorCode::AuthFailed, &sentinels, &mut seen);

        // Unlock a valid session for read_at / lock assertions below.
        let session = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("basic unlock");
        let note_id = object_id_by_name(&session, "note.txt");

        // 4 OUT_OF_BOUNDS
        let mut one_byte = [0u8; 1];
        let err = read_at(&session, 999_999, 0, &mut one_byte, &active)
            .err_or("unknown object must fail");
        record_error(
            err,
            ApateErrorCode::OutOfBounds,
            &sentinels,
            &mut seen,
        );

        // 5 CANCELLED
        let cancelled = CancelToken::new();
        cancelled.cancel();
        assert!(cancel(&cancelled).is_ok());
        let err = inspect(
            &MemorySource::new(fixture.bytes.clone()),
            InspectMode::Auto,
            &budget,
            &cancelled,
        )
        .err_or("cancelled inspect must fail");
        record_error(
            err,
            ApateErrorCode::Cancelled,
            &sentinels,
            &mut seen,
        );

        // 6 RESOURCE_LIMIT
        let tiny_budget = Budget {
            max_header_bytes: 127,
            ..Budget::standard()
        };
        let err = inspect(
            &MemorySource::new(fixture.bytes.clone()),
            InspectMode::Auto,
            &tiny_budget,
            &active,
        )
        .err_or("tiny header budget must fail");
        record_error(
            err,
            ApateErrorCode::ResourceLimit,
            &sentinels,
            &mut seen,
        );

        // 7 IO
        let io_err = std::io::Error::other(
            format!("{SENTINEL_DIR}/{SENTINEL_FILE} {SENTINEL_PASS} {SENTINEL_URI}"),
        );
        let err = ApateError::from_io_error(&io_err, "canary_io_reason");
        record_error(err, ApateErrorCode::Io, &sentinels, &mut seen);

        // 8 STRUCTURE_ONLY_V1
        let legacy = legacy_v1_structure_bytes();
        let inspected = inspect(
            &MemorySource::new(legacy),
            InspectMode::Auto,
            &budget,
            &active,
        )
        .expect("legacy structure inspection");
        assert!(matches!(
            inspected,
            InspectResult::LegacyV1 {
                confidence: V1Confidence::StructureOnly,
                ..
            }
        ));
        assert!(inspected.require_confirmed_v1(true).is_ok());
        let err = inspected
            .require_confirmed_v1(false)
            .expect_err("unconfirmed structure-only V1 must fail");
        record_error(
            err,
            ApateErrorCode::StructureOnlyV1,
            &sentinels,
            &mut seen,
        );

        // 9 REAUTH_REQUIRED
        let perm_err = std::io::Error::new(
            ErrorKind::PermissionDenied,
            format!("permission denied for {SENTINEL_DIR}/{SENTINEL_FILE}"),
        );
        let err = ApateError::from_io_error(&perm_err, "canary_permission_reason");
        record_error(
            err,
            ApateErrorCode::ReauthRequired,
            &sentinels,
            &mut seen,
        );

        // 10 LOCAL_COPY_REQUIRED
        let non_seekable = MemorySource::new(fixture.bytes.clone()).with_can_seek(false);
        let err = inspect(
            &non_seekable,
            InspectMode::Auto,
            &budget,
            &active,
        )
        .err_or("non-seekable inspect must fail");
        record_error(
            err,
            ApateErrorCode::LocalCopyRequired,
            &sentinels,
            &mut seen,
        );

        // 11 WRITE_UNVERIFIED
        let err = ApateError::write_unverified(
            "canary_write_unverified",
            "archive written without independent verification",
        );
        record_error(
            err,
            ApateErrorCode::WriteUnverified,
            &sentinels,
            &mut seen,
        );
        assert_eq!(
            VerificationStatus::WriteUnverified.status_code(),
            Some(ApateErrorCode::WriteUnverified)
        );
        assert_eq!(VerificationStatus::VerifiedAll.status_code(), None);

        // 12 SOURCE_CHANGED (source mutates between pass 1 and pass 2)
        let source_content = format!("{SENTINEL_CONTENT}-original-payload-bytes").into_bytes();
        let mutating = MutatingSource::new(&source_content, SourceMutation::Shrink);
        let data: Arc<dyn ReopenableDataSource> = mutating.clone();
        let sources = vec![SourceInput {
            rel_path: SENTINEL_FILE.to_owned(),
            kind: SourceInputKind::File {
                data,
                mime: None,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        }];
        let plan = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &caps_no_readback(),
            &low_memory_options(false),
            &budget,
            &active,
        )
        .expect("source_changed plan");
        let mut sink = TrackingArchiveSink::new(false);
        let mut progress = NoopProgress;
        let err = create(
            &plan,
            &create_creds(b"canary-source-passphrase", false),
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut progress,
            &active,
        )
        .err_or("mutated source must fail");
        record_error(
            err,
            ApateErrorCode::SourceChanged,
            &sentinels,
            &mut seen,
        );

        // 13 NO_APATE_PAYLOAD
        let mp4 = mp4_without_apate_payload(
            format!("{SENTINEL_FILE} {SENTINEL_DIR} {SENTINEL_URI}").as_bytes(),
        );
        let err = inspect(
            &MemorySource::new(mp4),
            InspectMode::SafeV2Only,
            &budget,
            &active,
        )
        .err_or("mp4 without Apate payload must fail");
        record_error(
            err,
            ApateErrorCode::NoApatePayload,
            &sentinels,
            &mut seen,
        );

        // 14 SAME_SOURCE_TARGET
        let entity = EntityIdentity::OpaqueKey([0x5A; 32]);
        let mut same_src = file_source(
            &format!("{SENTINEL_DIR}/{SENTINEL_FILE}"),
            b"payload",
            None,
        );
        same_src.entity_id = Some(entity.clone());
        let same_sources = vec![same_src];
        let target_caps = TargetCapabilities {
            target_entity_id: Some(entity),
            supports_readback: false,
        };
        let err = plan_create(
            &same_sources,
            &AppearanceSpec::StandaloneApate,
            &target_caps,
            &low_memory_options(false),
            &budget,
            &active,
        )
        .err_or("same source target must fail");
        record_error(
            err,
            ApateErrorCode::SameSourceTarget,
            &sentinels,
            &mut seen,
        );

        // 15 INVALID_PATH
        let bad_path_src = file_source(&format!("../{SENTINEL_FILE}"), b"x", None);
        let bad_path_sources = vec![bad_path_src];
        let err = plan_create(
            &bad_path_sources,
            &AppearanceSpec::StandaloneApate,
            &caps_no_readback(),
            &low_memory_options(false),
            &budget,
            &active,
        )
        .err_or("invalid path must fail");
        record_error(
            err,
            ApateErrorCode::InvalidPath,
            &sentinels,
            &mut seen,
        );

        // 16 SESSION_LOCKED
        let lock_report = lock(&session).expect("lock session");
        assert!(!lock_report.already_locked);
        let err = list(&session, &ListQuery::default(), &active)
            .err_or("locked list must fail");
        record_error(
            err,
            ApateErrorCode::SessionLocked,
            &sentinels,
            &mut seen,
        );
        let _ = note_id;

        // 17 INVALID_ARGUMENT
        let bad_mime_src = file_source(SENTINEL_FILE, b"x", Some("Text/Plain"));
        let bad_mime_sources = vec![bad_mime_src];
        let err = plan_create(
            &bad_mime_sources,
            &AppearanceSpec::StandaloneApate,
            &caps_no_readback(),
            &low_memory_options(false),
            &budget,
            &active,
        )
        .err_or("invalid MIME must fail");
        record_error(
            err,
            ApateErrorCode::InvalidArgument,
            &sentinels,
            &mut seen,
        );

        for code in 1..=17u32 {
            assert!(
                seen.contains(&code),
                "missing representative error coverage for code {code}"
            );
        }
    });
}

// ---------------------------------------------------------------------------
// 2. Header / slot / manifest anti-OOM and structural boundaries
// ---------------------------------------------------------------------------

#[test]
fn header_and_slot_malformed_boundaries() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();

        // Sanity inspection of the valid fixture.
        let inspected = inspect(
            &MemorySource::new(fixture.bytes.clone()),
            InspectMode::Auto,
            &budget,
            &active,
        )
        .expect("valid fixture inspect");
        match inspected {
            InspectResult::SafeV2Standalone(info) => {
                assert!(info.has_recovery_slot);
                assert_eq!(info.slot_count, 2);
                assert_eq!(info.archive_total_len, fixture.bytes.len() as u64);
                assert_eq!(info.format_major, FORMAT_MAJOR);
                assert_eq!(info.format_minor, FORMAT_MINOR);
            }
            other => panic!("unexpected inspect result: {other:?}"),
        }

        // Extremely short inputs and invalid magic -> UNSUPPORTED(1).
        for len in [0usize, 1, 4, 7, 8, 64, 127] {
            let err = inspect(
                &MemorySource::new(vec![0u8; len]),
                InspectMode::Auto,
                &budget,
                &active,
            )
            .err_or("short/invalid input must fail");
            assert_eq!(err.code, ApateErrorCode::Unsupported, "len {len}");
        }
        let invalid_magic = {
            let mut v = vec![0u8; 256];
            v[..8].copy_from_slice(b"APATEV1\x00");
            v
        };
        let err = inspect(
            &MemorySource::new(invalid_magic),
            InspectMode::Auto,
            &budget,
            &active,
        )
        .err_or("invalid magic must fail");
        assert_eq!(err.code, ApateErrorCode::Unsupported);

        // Truncated fixed header that still starts with the valid magic -> CORRUPT(2).
        let magic_only = SAFE_V2_MAGIC.to_vec();
        let err = inspect(
            &MemorySource::new(magic_only.clone()),
            InspectMode::Auto,
            &budget,
            &active,
        )
        .err_or("8-byte magic-only input must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        let err = unlock(
            memory_source_arc(magic_only),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .err_or("8-byte magic-only unlock must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);

        // Nonzero reserved_flags -> UNSUPPORTED(1), even while the global KDF slot is held
        // (proves rejection happens before Argon2id).
        let mut reserved_bytes = fixture.bytes.clone();
        reserved_bytes[15] = 1;
        let err = inspect(
            &MemorySource::new(reserved_bytes.clone()),
            InspectMode::Auto,
            &budget,
            &active,
        )
        .err_or("reserved_flags must fail");
        assert_eq!(err.code, ApateErrorCode::Unsupported);
        let guard = GlobalKdfGuard::try_acquire().expect("acquire global KDF guard");
        let err = unlock(
            memory_source_arc(reserved_bytes),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .err_or("reserved_flags unlock must fail");
        drop(guard);
        assert_eq!(err.code, ApateErrorCode::Unsupported);

        // slot_count == 0 -> CORRUPT(2); slot_count > 2 -> UNSUPPORTED(1).
        let mut zero_slots = fixture.bytes.clone();
        zero_slots[14] = 0;
        let err = parse_header(&zero_slots, &budget).err_or("slot_count 0");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        let mut three_slots = fixture.bytes.clone();
        three_slots[14] = 3;
        let err = parse_header(&three_slots, &budget)
            .err_or("slot_count 3");
        assert_eq!(err.code, ApateErrorCode::Unsupported);

        // header_total_len mismatch -> CORRUPT(2).
        let mut bad_total = fixture.bytes.clone();
        bad_total[52..56].copy_from_slice(&0u32.to_le_bytes());
        let err = parse_header(&bad_total, &budget)
            .err_or("header_total_len mismatch");
        assert_eq!(err.code, ApateErrorCode::Corrupt);

        // Forged header_sha256 (body flip, digest flip, slot flip) -> CORRUPT(2).
        let mut body_flip = fixture.bytes.clone();
        body_flip[24] ^= 0x01;
        let err = parse_header(&body_flip, &budget)
            .err_or("body flip");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "header_sha256_mismatch");

        let mut digest_flip = fixture.bytes.clone();
        digest_flip[96] ^= 0x80;
        let err = parse_header(&digest_flip, &budget)
            .err_or("digest flip");
        assert_eq!(err.code, ApateErrorCode::Corrupt);

        let mut slot_flip = fixture.bytes.clone();
        slot_flip[140] ^= 0x01;
        let err = parse_header(&slot_flip, &budget)
            .err_or("slot flip");
        assert_eq!(err.code, ApateErrorCode::Corrupt);

        // Truncated / trailing-byte archive -> CORRUPT(2).
        let mut truncated = fixture.bytes.clone();
        truncated.pop();
        let err = inspect(
            &MemorySource::new(truncated),
            InspectMode::Auto,
            &budget,
            &active,
        )
        .err_or("truncated archive");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        let mut appended = fixture.bytes.clone();
        appended.push(0x00);
        let err = inspect(
            &MemorySource::new(appended),
            InspectMode::Auto,
            &budget,
            &active,
        )
        .err_or("appended archive");
        assert_eq!(err.code, ApateErrorCode::Corrupt);

        // max_header_bytes < 128 -> RESOURCE_LIMIT(6) BEFORE any underlying read.
        let tiny_budget = Budget {
            max_header_bytes: 127,
            ..Budget::standard()
        };
        assert!(tiny_budget.validate().is_ok());
        let counting = CountingSource::new(memory_source_arc(fixture.bytes.clone()));
        let dyn_source: Arc<dyn RandomReadAt> = counting.clone();
        let err = inspect(counting.as_ref(), InspectMode::Auto, &tiny_budget, &active)
            .err_or("inspect tiny header budget");
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        let err = unlock(
            dyn_source,
            pass_cred(&fixture.passphrase),
            &tiny_budget,
            &active,
        )
        .err_or("unlock tiny header budget");
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        let err = PublicHeader::parse_and_validate(
            counting.as_ref(),
            &tiny_budget,
            &active,
            false,
        )
        .err_or("parse header tiny budget");
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(counting.bytes_read(), 0);
    });
}

#[test]
fn manifest_anti_oom_short_manifest_makes_no_large_allocation() {
    with_kdf_lock(|| {
        let header = &empty_fixture().header;
        let budget = Budget::standard();
        let cancel = CancelToken::new();

        // Declares the absolute maximum entry_count in a 48-byte manifest with zero body bytes.
        let short = manifest_header_bytes(
            MAX_MANIFEST_ENTRIES,
            0,
            header.payload_region_offset(),
            header.payload_region_len(),
            header.archive_total_len(),
        );
        assert_eq!(short.len(), MANIFEST_HEADER_LEN);
        let (result, max_alloc) = measure_max_single_alloc(|| {
            Manifest::parse_and_validate(&short, header, &budget, &cancel)
        });
        let err = result.err_or("anti-OOM must reject");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "manifest_anti_oom_truncated");
        assert!(
            max_alloc < 65_536,
            "anti-OOM path allocated {max_alloc} bytes in a single allocation"
        );

        // One byte short of the minimal declared entry body is still rejected pre-allocation.
        let mut near_miss = short.clone();
        near_miss.resize(MANIFEST_HEADER_LEN + MANIFEST_ENTRY_FIXED_LEN - 1, 0);
        let (result, max_alloc) = measure_max_single_alloc(|| {
            Manifest::parse_and_validate(&near_miss, header, &budget, &cancel)
        });
        let err = result.err_or("anti-OOM near miss must reject");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "manifest_anti_oom_truncated");
        assert!(max_alloc < 65_536);

        // Above the absolute hard cap -> CORRUPT.
        let over_hard = manifest_header_bytes(
            MAX_MANIFEST_ENTRIES + 1,
            0,
            header.payload_region_offset(),
            header.payload_region_len(),
            header.archive_total_len(),
        );
        let (result, max_alloc) = measure_max_single_alloc(|| {
            Manifest::parse_and_validate(&over_hard, header, &budget, &cancel)
        });
        let err = result.err_or("over hard cap must reject");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert!(max_alloc < 65_536);

        // Budget below declared entry_count is checked before anti-OOM allocation.
        let narrow_budget = Budget {
            max_manifest_entries: MAX_MANIFEST_ENTRIES - 1,
            ..Budget::standard()
        };
        let (result, max_alloc) = measure_max_single_alloc(|| {
            Manifest::parse_and_validate(&short, header, &narrow_budget, &cancel)
        });
        let err = result.err_or("narrow entry budget must reject");
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        assert!(max_alloc < 65_536);
    });
}

#[test]
fn manifest_reserved_mime_and_name_validation() {
    with_kdf_lock(|| {
        let empty_header = &empty_fixture().header;
        let budget = Budget::standard();

        // Valid empty manifest baseline.
        let baseline = empty_manifest(empty_header, &[]);
        let parsed = parse_manifest(&baseline, empty_header, &budget).expect("empty manifest");
        assert!(parsed.entries().is_empty());
        assert_eq!(parsed.header().entry_count(), 0);

        // Nonzero ManifestHeader.reserved_0 -> CORRUPT(2) (distinct from UNSUPPORTED reserved_flags).
        let nonzero_reserved = manifest_plain(
            0,
            1,
            empty_header.payload_region_offset(),
            empty_header.payload_region_len(),
            empty_header.archive_total_len(),
            &[],
        );
        let err = parse_manifest(&nonzero_reserved, empty_header, &budget)
            .err_or("reserved_0 must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "manifest_nonzero_reserved0");

        // Manifest header region mismatch -> CORRUPT(2).
        let mismatch = manifest_plain(
            0,
            0,
            empty_header.payload_region_offset() + 1,
            empty_header.payload_region_len(),
            empty_header.archive_total_len(),
            &[],
        );
        let err = parse_manifest(&mismatch, empty_header, &budget)
            .err_or("region mismatch must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);

        // DIR entry with non-empty mime_utf8 -> CORRUPT(2).
        let mut dir_with_mime = TestEntry::dir(1, 0, b"dir1");
        dir_with_mime.mime = b"text/plain".to_vec();
        let plain = empty_manifest(empty_header, &[dir_with_mime]);
        let err = parse_manifest(&plain, empty_header, &budget)
            .err_or("DIR mime must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "invalid_dir_entry_fields");

        // Uppercase / missing slash / malformed MIME values are rejected in manifests.
        for bad_mime in [
            "Text/Plain",
            "textplain",
            "/plain",
            "text/",
            "text/plain/x",
            "text/plain;charset=utf-8",
            "text/pl ain",
            "TEXT/plain",
            "text/PLAIN",
        ] {
            let file = TestEntry::file(1, 0, b"f.txt", bad_mime.as_bytes(), 0, 0, 65_536);
            let plain = empty_manifest(empty_header, &[file]);
            let err = parse_manifest(&plain, empty_header, &budget)
                .err()
                .unwrap_or_else(|| panic!("MIME {bad_mime:?} must fail"));
            assert_eq!(err.code, ApateErrorCode::Corrupt, "MIME {bad_mime:?}");
            assert_eq!(err.reason, "entry_invalid_mime", "MIME {bad_mime:?}");
        }

        // Direct MIME validator boundaries.
        for good in [
            "text/plain",
            "application/octet-stream",
            "image/svg+xml",
            "a/b",
            "x/y+z-1.0",
        ] {
            assert!(is_valid_mime_bytes(good.as_bytes()), "MIME {good}");
        }
        assert!(!is_valid_mime_bytes(b""));
        assert!(!is_valid_mime_bytes(&[b'a'; 128]));
        for bad in ["Text/Plain", "textplain", "/plain", "text/", "text/plain/x"] {
            assert!(!is_valid_mime_bytes(bad.as_bytes()), "MIME {bad}");
        }

        // plan_create write-side MIME validation (file + thumbnail).
        let active = CancelToken::new();
        let bad_file_sources = vec![file_source("f.txt", b"x", Some("Text/Plain"))];
        let err = plan_create(
            &bad_file_sources,
            &AppearanceSpec::StandaloneApate,
            &caps_no_readback(),
            &low_memory_options(false),
            &budget,
            &active,
        )
        .err_or("plan_create invalid MIME");
        assert_eq!(err.code, ApateErrorCode::InvalidArgument);

        let bad_thumb_sources = vec![SourceInput {
            rel_path: "photo.jpg".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(b"photo".to_vec())),
                mime: Some("image/jpeg".to_owned()),
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: Some(ThumbnailInput {
                    mime: Some("IMAGE/JPEG".to_owned()),
                    data: Arc::new(MemoryDataSource::new(b"thumb".to_vec())),
                }),
            },
            entity_id: None,
        }];
        let err = plan_create(
            &bad_thumb_sources,
            &AppearanceSpec::StandaloneApate,
            &caps_no_readback(),
            &low_memory_options(false),
            &budget,
            &active,
        )
        .err_or("plan_create invalid thumbnail MIME");
        assert_eq!(err.code, ApateErrorCode::InvalidArgument);

        // Illegal entry names: "..", "/", "\\", control chars, invalid UTF-8.
        let invalid_names: [(&[u8], &str); 7] = [
            (b"..", "dot_entry_name"),
            (b"/", "illegal_entry_name_char"),
            (b"\\", "illegal_entry_name_char"),
            (b"a\x00b", "illegal_entry_name_char"),
            (b"a\x01b", "illegal_entry_name_char"),
            (b"a\x7fb", "illegal_entry_name_char"),
            (&[0xFF, 0xFE], "entry_name_invalid_utf8"),
        ];
        for (name, expected_reason) in invalid_names {
            let file = TestEntry::file(1, 0, name, b"", 0, 0, 65_536);
            let plain = empty_manifest(empty_header, &[file]);
            let err = parse_manifest(&plain, empty_header, &budget)
                .err_or("illegal name must fail");
            assert_eq!(err.code, ApateErrorCode::Corrupt);
            assert_eq!(err.reason, expected_reason);
        }
    });
}

#[test]
fn manifest_tree_cycles_depth_duplicates_and_payload_layout() {
    with_kdf_lock(|| {
        let empty_header = &empty_fixture().header;
        let basic = basic_fixture();
        let budget = Budget::standard();

        // parent_id self-loop.
        let self_loop = TestEntry::dir(1, 1, b"loop");
        let plain = empty_manifest(empty_header, &[self_loop]);
        let err = parse_manifest(&plain, empty_header, &budget)
            .err_or("self parent must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "entry_self_parent");

        // Two-node directory cycle.
        let cycle = [
            TestEntry::dir(1, 2, b"a"),
            TestEntry::dir(2, 1, b"b"),
        ];
        let plain = empty_manifest(empty_header, &cycle);
        let err = parse_manifest(&plain, empty_header, &budget)
            .err_or("two-node cycle must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "directory_cycle_detected");

        // Depth 64 is accepted; depth 65 is rejected.
        let depth_64: Vec<TestEntry> = (1..=64u64)
            .map(|id| TestEntry::dir(id, id.saturating_sub(1), b"d"))
            .collect();
        let plain = empty_manifest(empty_header, &depth_64);
        let parsed = parse_manifest(&plain, empty_header, &budget).expect("depth 64 allowed");
        assert_eq!(parsed.entries().len(), 64);
        assert_eq!(parsed.depth_by_index(63), 64);

        let depth_65: Vec<TestEntry> = (1..=65u64)
            .map(|id| TestEntry::dir(id, id.saturating_sub(1), b"d"))
            .collect();
        let plain = empty_manifest(empty_header, &depth_65);
        let err = parse_manifest(&plain, empty_header, &budget)
            .err_or("depth 65 must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "dir_depth_exceeds_hard_cap");

        // Duplicate raw sibling names rejected; same name under different parents allowed.
        let dup_siblings = [
            TestEntry::dir(1, 0, b"dup"),
            TestEntry::dir(2, 0, b"dup"),
        ];
        let plain = empty_manifest(empty_header, &dup_siblings);
        let err = parse_manifest(&plain, empty_header, &budget)
            .err_or("duplicate siblings must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "duplicate_sibling_name");

        let nested_same_name = [
            TestEntry::dir(1, 0, b"same"),
            TestEntry::dir(2, 1, b"same"),
        ];
        let plain = empty_manifest(empty_header, &nested_same_name);
        assert!(parse_manifest(&plain, empty_header, &budget).is_ok());

        // Valid synthetic manifest matching the basic fixture payload region.
        let baseline = basic_manifest_baseline(basic);
        let parsed = parse_manifest(&baseline, &basic.header, &budget)
            .expect("baseline manifest must validate");
        assert_eq!(parsed.entries().len(), 2);

        let payload_offset = basic.header.payload_region_offset();
        let payload_len = basic.header.payload_region_len();
        let chunk_size = basic.header.chunk_size();

        // Overlapping payload spans.
        let overlap = [
            TestEntry::file(1, 0, b"e1.bin", b"", 0, payload_offset, chunk_size),
            TestEntry::file(
                2,
                0,
                b"e2.bin",
                b"",
                0,
                payload_offset + 15,
                chunk_size,
            ),
        ];
        let plain = manifest_plain(
            2,
            0,
            payload_offset,
            payload_len,
            basic.header.archive_total_len(),
            &overlap,
        );
        let err = parse_manifest(&plain, &basic.header, &budget)
            .err_or("overlap must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "payload_region_overlap");

        // Unreferenced gap between payload spans.
        let gap = [
            TestEntry::file(1, 0, b"e1.bin", b"", 0, payload_offset, chunk_size),
            TestEntry::file(
                2,
                0,
                b"e2.bin",
                b"",
                0,
                payload_offset + 17,
                chunk_size,
            ),
        ];
        let plain = manifest_plain(
            2,
            0,
            payload_offset,
            payload_len,
            basic.header.archive_total_len(),
            &gap,
        );
        let err = parse_manifest(&plain, &basic.header, &budget)
            .err_or("gap must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "payload_region_gap");

        // Trailing unreferenced payload bytes.
        let short_cover = [TestEntry::file(
            1,
            0,
            b"e1.bin",
            b"",
            0,
            payload_offset,
            chunk_size,
        )];
        let plain = manifest_plain(
            1,
            0,
            payload_offset,
            payload_len,
            basic.header.archive_total_len(),
            &short_cover,
        );
        let err = parse_manifest(&plain, &basic.header, &budget)
            .err_or("unreferenced trailing payload must fail");
        assert_eq!(err.code, ApateErrorCode::Corrupt);
        assert_eq!(err.reason, "payload_region_trailing_unreferenced");
    });
}

// ---------------------------------------------------------------------------
// 3. Credential and recovery key boundaries
// ---------------------------------------------------------------------------

#[test]
fn empty_passphrase_rejected_and_empty_unlock_skips_kdf() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();

        // Hold the process-global KDF slot: empty unlock must still return AUTH_FAILED
        // (proving it rejects before attempting Argon2id).
        let guard = GlobalKdfGuard::try_acquire().expect("acquire global KDF guard");
        assert!(GlobalKdfGuard::is_busy());
        let err = unlock(
            memory_source_arc(fixture.bytes.clone()),
            UnlockCredential::Passphrase(Vec::<u8>::new().into()),
            &budget,
            &active,
        )
        .err_or("empty passphrase unlock must fail");
        assert_eq!(err.code, ApateErrorCode::AuthFailed);

        // A non-empty passphrase does attempt KDF and hits the busy-global slot immediately.
        let err = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .err_or("busy KDF slot must fail non-empty unlock");
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        drop(guard);
        assert!(!GlobalKdfGuard::is_busy());

        // Empty passphrase create returns INVALID_ARGUMENT(17) before any write or KDF.
        let sources = vec![file_source("file.bin", b"payload", None)];
        let plan = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &caps_no_readback(),
            &low_memory_options(false),
            &budget,
            &active,
        )
        .expect("plan for empty passphrase test");
        let guard = GlobalKdfGuard::try_acquire().expect("acquire global KDF guard");
        let mut sink = TrackingArchiveSink::new(false);
        let mut progress = NoopProgress;
        let err = create(
            &plan,
            &CreateCredentials {
                passphrase: Vec::<u8>::new().into(),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut progress,
            &active,
        )
        .err_or("empty passphrase create must fail");
        drop(guard);
        assert_eq!(err.code, ApateErrorCode::InvalidArgument);
        assert_eq!(sink.writes(), 0);
        assert_eq!(sink.bytes_written_total(), 0);
        assert!(sink.data().is_empty());
        assert!(!sink.committed());
    });
}

#[test]
fn passphrase_whitespace_and_nfc_nfd_are_strictly_raw_utf8() {
    with_kdf_lock(|| {
        let budget = Budget::standard();
        let active = CancelToken::new();
        let sources = vec![file_source("doc.txt", b"credential boundary", None)];

        // Exact NFC passphrase "caf\u{00e9}" created and unlocked; NFD must fail.
        let nfc = "caf\u{00e9}";
        let nfd = "cafe\u{0301}";
        assert_ne!(nfc.as_bytes(), nfd.as_bytes());
        let nfc_fixture = build_fixture(&sources, nfc.as_bytes(), false, false);
        unlock(
            memory_source_arc(nfc_fixture.bytes.clone()),
            pass_cred(nfc.as_bytes()),
            &budget,
            &active,
        )
        .expect("exact NFC passphrase must unlock");
        let err = unlock(
            memory_source_arc(nfc_fixture.bytes.clone()),
            pass_cred(nfd.as_bytes()),
            &budget,
            &active,
        )
        .err_or("NFD passphrase must fail");
        assert_eq!(err.code, ApateErrorCode::AuthFailed);
        assert_sanitized(&err, &["caf".to_owned(), nfc.to_owned(), nfd.to_owned()]);

        // Leading/trailing spaces are significant; no silent trimming.
        let spaced = "  spaced-pass  ";
        let trimmed = "spaced-pass";
        let spaced_fixture = build_fixture(&sources, spaced.as_bytes(), false, false);
        unlock(
            memory_source_arc(spaced_fixture.bytes.clone()),
            pass_cred(spaced.as_bytes()),
            &budget,
            &active,
        )
        .expect("exact spaced passphrase must unlock");
        for wrong in [trimmed, " spaced-pass  ", "  spaced-pass", "spaced-pass  "] {
            let err = unlock(
                memory_source_arc(spaced_fixture.bytes.clone()),
                pass_cred(wrong.as_bytes()),
                &budget,
                &active,
            )
            .err()
            .unwrap_or_else(|| panic!("variant {wrong:?} must fail"));
            assert_eq!(err.code, ApateErrorCode::AuthFailed);
            assert_sanitized(&err, &["spaced-pass".to_owned()]);
        }
    });
}

#[test]
fn recovery_key_format_parse_boundaries_and_checksum() {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13).wrapping_add(7);
    }
    let formatted = format_recovery_key(&key);
    let text = formatted.as_str();
    assert_eq!(text.len(), RECOVERY_KEY_FORMATTED_LEN);
    assert_eq!(text.len(), 74);
    let groups: Vec<&str> = text.split('-').collect();
    assert_eq!(groups.len(), 15);
    assert_eq!(groups[0], RECOVERY_KEY_PREFIX);
    for group in &groups[1..] {
        assert_eq!(group.len(), 4);
        for ch in group.chars() {
            assert!(
                RECOVERY_KEY_ALPHABET.contains(&(ch as u8)),
                "unexpected Crockford char {ch:?}"
            );
        }
    }
    let parsed = parse_recovery_key(text).expect("canonical recovery key");
    assert_eq!(*parsed, key);

    // 60-char dashless form with APV2 prefix.
    let compact = text.replace('-', "");
    assert_eq!(compact.len(), 60);
    assert!(compact.starts_with("APV2"));
    assert_eq!(*parse_recovery_key(&compact).expect("compact key"), key);

    // 56-char prefixless form.
    let payload = &compact[4..];
    assert_eq!(payload.len(), 56);
    assert_eq!(*parse_recovery_key(payload).expect("prefixless key"), key);

    // Case-insensitive + separators + Crockford aliases O/I/L -> 0/1/1.
    let mut messy = String::new();
    for (idx, ch) in payload.chars().enumerate() {
        if idx % 8 == 0 {
            messy.push('\n');
        }
        if idx % 5 == 0 {
            messy.push(' ');
        }
        match ch {
            '0' => messy.push(if idx % 2 == 0 { 'o' } else { 'O' }),
            '1' => messy.push(match idx % 3 {
                0 => 'i',
                1 => 'l',
                _ => 'L',
            }),
            _ => messy.push(ch.to_ascii_lowercase()),
        }
        if idx % 4 == 3 {
            messy.push('-');
        }
    }
    assert_eq!(*parse_recovery_key(&messy).expect("messy key"), key);

    // 56-char payload that itself starts with "APV2" must NOT be stripped again.
    let mut apv2_key = [0u8; 32];
    apv2_key[0] = 0x55;
    apv2_key[1] = 0xB6;
    apv2_key[2] = 0x20;
    for (i, b) in apv2_key.iter_mut().enumerate().skip(3) {
        *b = (i as u8).wrapping_mul(11).wrapping_add(3);
    }
    let apv2_formatted = format_recovery_key(&apv2_key);
    let apv2_text = apv2_formatted.as_str();
    let apv2_compact = apv2_text.replace('-', "");
    let apv2_payload = &apv2_compact[4..];
    assert_eq!(apv2_payload.len(), 56);
    assert!(
        apv2_payload.starts_with("APV2"),
        "crafted key payload must begin with APV2, got {:?}",
        &apv2_payload[..8]
    );
    assert_eq!(
        *parse_recovery_key(apv2_payload).expect("56-char APV2-leading key"),
        apv2_key
    );
    assert_eq!(
        *parse_recovery_key(&apv2_compact).expect("60-char prefixed key"),
        apv2_key
    );
    assert_eq!(
        *parse_recovery_key(apv2_text).expect("74-char formatted key"),
        apv2_key
    );

    // Single-character flip anywhere in the payload fails the checksum.
    for idx in [5usize, 20, text.len() - 1] {
        let flipped = flip_alphabet_char(text, idx);
        let err = parse_recovery_key(&flipped)
            .err()
            .unwrap_or_else(|| panic!("flip at {idx} must fail"));
        assert_eq!(err.code, ApateErrorCode::AuthFailed);
        assert!(!err.safe_message.contains("APV2"));
        assert!(!err.safe_message.contains(&payload[..8]));
    }

    // Invalid character 'U', truncation, and overlong input -> AUTH_FAILED(3).
    let mut with_u: Vec<char> = payload.chars().collect();
    with_u[10] = 'U';
    let invalid_char: String = with_u.into_iter().collect();
    assert_eq!(
        parse_recovery_key(&invalid_char)
            .err_or("U must fail")
            .code,
        ApateErrorCode::AuthFailed
    );
    assert_eq!(
        parse_recovery_key(&text[..text.len() - 1])
            .err_or("truncated key must fail")
            .code,
        ApateErrorCode::AuthFailed
    );
    let overlong = format!("{text}-EXTRA");
    assert_eq!(
        parse_recovery_key(&overlong)
            .err_or("overlong key must fail")
            .code,
        ApateErrorCode::AuthFailed
    );
}

#[test]
fn recovery_key_unlock_end_to_end() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let rk = fixture.recovery_key.as_ref().expect("recovery key");
        let compact = rk.replace('-', "");
        let payload = &compact[4..];

        let session = unlock(
            memory_source_arc(fixture.bytes.clone()),
            recovery_cred(rk),
            &budget,
            &active,
        )
        .expect("formatted recovery key unlock");
        assert_eq!(session.public_info().slot_count, 2);
        assert!(session.public_info().has_recovery_slot);
        assert_eq!(session.state(), SessionState::UnlockedNotVerified);

        unlock(
            memory_source_arc(fixture.bytes.clone()),
            recovery_cred(&compact),
            &budget,
            &active,
        )
        .expect("60-char recovery key unlock");
        unlock(
            memory_source_arc(fixture.bytes.clone()),
            recovery_cred(payload),
            &budget,
            &active,
        )
        .expect("56-char recovery key unlock");

        let flipped = flip_alphabet_char(rk, rk.len() - 1);
        let err = unlock(
            memory_source_arc(fixture.bytes.clone()),
            recovery_cred(&flipped),
            &budget,
            &active,
        )
        .err_or("flipped recovery key must fail");
        assert_eq!(err.code, ApateErrorCode::AuthFailed);
        assert_sanitized(&err, &[rk.clone(), rk[5..9].to_owned()]);

        let sentinel_key = format!("{SENTINEL_PASS}-not-a-recovery-key");
        let err = unlock(
            memory_source_arc(fixture.bytes.clone()),
            recovery_cred(&sentinel_key),
            &budget,
            &active,
        )
        .err_or("malformed recovery key must fail");
        assert_eq!(err.code, ApateErrorCode::AuthFailed);
        assert_sanitized(&err, &base_sentinels());

        // One-slot archive rejects any recovery key attempt -> AUTH_FAILED.
        let empty = empty_fixture();
        let err = unlock(
            memory_source_arc(empty.bytes.clone()),
            recovery_cred(rk),
            &budget,
            &active,
        )
        .err_or("1-slot archive has no recovery slot");
        assert_eq!(err.code, ApateErrorCode::AuthFailed);
    });
}

// ---------------------------------------------------------------------------
// 4. read_at, thumbnail budget, and P1-05-32BIT-01
// ---------------------------------------------------------------------------

#[test]
fn read_at_zero_length_overflow_and_validation_order() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let counting = CountingSource::new(memory_source_arc(fixture.bytes.clone()));
        let source: Arc<dyn RandomReadAt> = counting.clone();
        let session = unlock(
            source.clone(),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock basic fixture");
        let note_id = object_id_by_name(&session, "note.txt");
        let empty_id = object_id_by_name(&session, "empty.bin");
        let dir_id = object_id_by_name(&session, "folder");
        let entries = session
            .manifest_view()
            .expect("manifest view")
            .entries_cloned()
            .expect("entries");
        let note_len = entry_by_name(&entries, "note.txt").plain_len();
        assert_eq!(note_len, NOTE_CONTENT.len() as u64);

        // Valid zero-length reads perform 0 underlying reads.
        counting.reset();
        let mut none: [u8; 0] = [];
        assert_eq!(read_at(&session, note_id, 0, &mut none, &active), Ok(0));
        assert_eq!(
            read_at(&session, note_id, note_len, &mut none, &active),
            Ok(0)
        );
        assert_eq!(read_at(&session, empty_id, 0, &mut none, &active), Ok(0));
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(counting.bytes_read(), 0);

        // Out-of-bounds wins before len == 0.
        for (object_id, offset) in [
            (note_id, note_len + 1),
            (empty_id, 1),
            (999_999, 0),
        ] {
            let err = read_at(&session, object_id, offset, &mut none, &active)
                .err_or("out of bounds");
            assert_eq!(err.code, ApateErrorCode::OutOfBounds);
        }
        // DIR object is rejected as INVALID_PATH even for len == 0.
        let err = read_at(&session, dir_id, 0, &mut none, &active)
            .err_or("DIR read_at");
        assert_eq!(err.code, ApateErrorCode::InvalidPath);
        assert_eq!(counting.read_calls(), 0);

        // u64::MAX overflow of offset + len -> OUT_OF_BOUNDS(4), zero reads.
        let mut sixteen = [0u8; 16];
        for offset in [u64::MAX, u64::MAX - 8, u64::MAX - 15] {
            let err = read_at(&session, note_id, offset, &mut sixteen, &active)
                .err_or("u64 overflow");
            assert_eq!(err.code, ApateErrorCode::OutOfBounds, "offset {offset}");
        }
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(counting.bytes_read(), 0);

        // Actual read succeeds and matches plaintext; a single chunk read is 24 + 16 bytes.
        let mut dst = vec![0u8; NOTE_CONTENT.len()];
        counting.reset();
        assert_eq!(
            read_at(&session, note_id, 0, &mut dst, &active),
            Ok(NOTE_CONTENT.len())
        );
        assert_eq!(dst.as_slice(), NOTE_CONTENT);
        assert_eq!(counting.read_calls(), 1);
        assert_eq!(counting.bytes_read(), (NOTE_CONTENT.len() + AEAD_TAG_LEN) as u64);

        // Pre-cancelled token wins over session state / object checks and performs 0 reads.
        let cancelled = CancelToken::new();
        cancelled.cancel();
        counting.reset();
        let err = read_at(&session, note_id, 0, &mut sixteen, &cancelled)
            .err_or("cancelled read_at");
        assert_eq!(err.code, ApateErrorCode::Cancelled);
        let err = read_at(&session, dir_id, 0, &mut none, &cancelled)
            .err_or("cancelled DIR read_at");
        assert_eq!(err.code, ApateErrorCode::Cancelled);
        assert_eq!(counting.read_calls(), 0);

        // Locked session rejects even len == 0; cancellation still has priority.
        lock(&session).expect("lock session");
        counting.reset();
        let err = read_at(&session, note_id, 0, &mut none, &active)
            .err_or("locked empty read");
        assert_eq!(err.code, ApateErrorCode::SessionLocked);
        let err = read_at(&session, note_id, 0, &mut sixteen, &active)
            .err_or("locked read");
        assert_eq!(err.code, ApateErrorCode::SessionLocked);
        assert!(sixteen.iter().all(|&b| b == 0));
        let err = read_at(&session, note_id, 0, &mut none, &cancelled)
            .err_or("cancel dominates lock");
        assert_eq!(err.code, ApateErrorCode::Cancelled);
        assert_eq!(counting.read_calls(), 0);

        // Single-read budget check (before any read).
        let small_read_budget = Budget {
            max_single_read_at_bytes: 8,
            ..Budget::standard()
        };
        let counting2 = CountingSource::new(memory_source_arc(fixture.bytes.clone()));
        let source2: Arc<dyn RandomReadAt> = counting2.clone();
        let session2 = unlock(
            source2,
            pass_cred(&fixture.passphrase),
            &small_read_budget,
            &active,
        )
        .expect("unlock small read budget");
        let mut nine = [0u8; 9];
        counting2.reset();
        let err = read_at(&session2, note_id, 0, &mut nine, &active)
            .err_or("single read budget");
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        assert_eq!(counting2.read_calls(), 0);
        let mut eight = [0u8; 8];
        assert_eq!(
            read_at(&session2, note_id, 0, &mut eight, &active),
            Ok(8)
        );
        assert_eq!(eight.as_slice(), &NOTE_CONTENT[..8]);

        // OffsetSliceReader / MemorySource checked-u64 overflow behavior.
        let slice = apate_core::OffsetSliceReader::new(MemorySource::new(vec![0u8; 16]), 8, 8)
            .expect("slice");
        let mut one = [0u8; 1];
        let err = slice
            .read_exact_at(u64::MAX, &mut one)
            .err_or("slice overflow");
        assert_eq!(err.code, ApateErrorCode::OutOfBounds);
        let inner = MemorySource::new(vec![0u8; 16]);
        let err = inner
            .read_exact_at(u64::MAX, &mut one)
            .err_or("memory overflow");
        assert_eq!(err.code, ApateErrorCode::OutOfBounds);
    });
}

#[test]
fn thumbnail_budget_blocks_only_read_at_thumbnail() {
    with_kdf_lock(|| {
        let fixture = thumbnail_fixture();
        let active = CancelToken::new();
        let low_budget = Budget {
            max_thumbnail_bytes: 1024,
            ..Budget::standard()
        };
        assert!(low_budget.validate().is_ok());

        let counting = CountingSource::new(memory_source_arc(fixture.bytes.clone()));
        let source: Arc<dyn RandomReadAt> = counting.clone();
        let session = unlock(
            source.clone(),
            pass_cred(&fixture.passphrase),
            &low_budget,
            &active,
        )
        .expect("unlock must not be blocked by max_thumbnail_bytes");
        let file_id = object_id_by_name(&session, "photo.jpg");
        let view = session.manifest_view().expect("manifest view");
        let entries = view.entries_cloned().expect("entries");
        let thumbnail = entries
            .iter()
            .find(|e| e.kind() == EntryKind::Thumbnail)
            .expect("thumbnail entry");
        let thumb_id = thumbnail.object_id();
        let thumb_len = thumbnail.plain_len();
        assert_eq!(thumb_len, thumbnail_thumb_content().len() as u64);

        // read_at(THUMBNAIL) returns RESOURCE_LIMIT(6) with zero reads, even when the
        // offset is out of bounds (thumbnail budget has higher priority than offset check).
        counting.reset();
        let mut byte = [0u8; 1];
        let err = read_at(&session, thumb_id, 0, &mut byte, &active)
            .err_or("thumbnail budget");
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        assert_eq!(err.object_id, Some(thumb_id));
        let err = read_at(&session, thumb_id, thumb_len + 99, &mut byte, &active)
            .err_or("thumbnail budget priority");
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        assert_eq!(counting.read_calls(), 0);

        // Main file export still succeeds and produces exact bytes.
        let plan = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active,
        )
        .expect("plan_export");
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.selected_files_count, 1);
        assert_eq!(plan.items[0].object_id, file_id);
        let mut sink = SharedExportSink::new();
        let mut progress = NoopProgress;
        let report = export(&session, &plan, &mut sink, &mut progress, &active)
            .expect("export main file");
        assert_eq!(report.succeeded_items, vec![file_id]);
        assert_eq!(report.bytes_exported, thumbnail_file_content().len() as u64);
        assert_eq!(
            sink.file("photo.jpg").as_deref(),
            Some(thumbnail_file_content().as_slice())
        );
        assert!(sink.files().contains_key("photo.jpg"));
        assert_eq!(sink.files().len(), 1);

        // verify_all is also not blocked by the thumbnail read budget.
        let mut progress = NoopProgress;
        let verify_report = verify_all(
            source,
            pass_cred(&fixture.passphrase),
            &low_budget,
            &mut progress,
            &active,
        )
        .expect("verify_all");
        assert_eq!(verify_report.status, VerifyStatus::VerifiedAll);
        assert_eq!(verify_report.files_verified_count, 1);
        assert_eq!(verify_report.thumbnails_verified_count, 1);

        // Write side: plan_create rejects a thumbnail exceeding max_thumbnail_bytes.
        let write_budget = Budget {
            max_thumbnail_bytes: 1024,
            ..Budget::standard()
        };
        let err = plan_create(
            &thumbnail_sources(),
            &AppearanceSpec::StandaloneApate,
            &caps_no_readback(),
            &low_memory_options(false),
            &write_budget,
            &active,
        )
        .err_or("plan_create thumbnail budget");
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);

        // Exactly at the budget is accepted.
        let boundary_budget = Budget {
            max_thumbnail_bytes: thumbnail_thumb_content().len() as u32,
            ..Budget::standard()
        };
        let plan = plan_create(
            &thumbnail_sources(),
            &AppearanceSpec::StandaloneApate,
            &caps_no_readback(),
            &low_memory_options(false),
            &boundary_budget,
            &active,
        )
        .expect("thumbnail exactly at budget");
        assert_eq!(plan.thumbnail_count, 1);
    });
}

// ---------------------------------------------------------------------------
// Empty-file 16 B final block and tamper zero-leakage checks
// ---------------------------------------------------------------------------

#[test]
fn empty_file_final_block_tamper_and_intact_flow() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let counting = CountingSource::new(memory_source_arc(fixture.bytes.clone()));
        let source: Arc<dyn RandomReadAt> = counting.clone();
        let session = unlock(
            source.clone(),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock basic");
        let view = session.manifest_view().expect("manifest view");
        let entries = view.entries_cloned().expect("entries");
        let empty = entry_by_name(&entries, "empty.bin");
        let empty_id = empty.object_id();
        assert_eq!(empty.plain_len(), 0);
        let empty_offset = empty.payload_offset();
        let note_id = object_id_by_name(&session, "note.txt");

        // Intact archive: read_at(0,0) is 0 reads; export creates 0-byte file; verify passes.
        counting.reset();
        let mut none: [u8; 0] = [];
        assert_eq!(read_at(&session, empty_id, 0, &mut none, &active), Ok(0));
        assert_eq!(counting.read_calls(), 0);

        let plan_all = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active,
        )
        .expect("plan_export all");
        let mut sink = SharedExportSink::new();
        let mut progress = NoopProgress;
        let report = export(&session, &plan_all, &mut sink, &mut progress, &active)
            .expect("export intact");
        assert_eq!(report.bytes_exported, NOTE_CONTENT.len() as u64);
        assert_eq!(sink.file("empty.bin"), Some(Vec::new()));
        assert_eq!(
            sink.file("note.txt").as_deref(),
            Some(NOTE_CONTENT)
        );
        assert!(sink.dirs().contains(&"folder".to_owned()));

        let mut progress = NoopProgress;
        let verify = verify_all(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &mut progress,
            &active,
        )
        .expect("verify intact");
        assert_eq!(verify.status, VerifyStatus::VerifiedAll);
        assert_eq!(verify.files_verified_count, 2);
        assert_eq!(verify.files_total_count, 2);
        assert_eq!(verify.bytes_verified, NOTE_CONTENT.len() as u64);
        assert!(verify.first_failure.is_none());

        // Flip one bit inside the 16-byte final block of the empty file.
        let mut tampered = fixture.bytes.clone();
        let flip_index = empty_offset as usize + 7;
        tampered[flip_index] ^= 0x01;
        let tampered_session = unlock(
            memory_source_arc(tampered.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock does not authenticate payload");

        // len == 0 still returns Ok(0) with 0 reads (no additional auth coverage).
        let counting_tampered = CountingSource::new(memory_source_arc(tampered.clone()));
        let tampered_source: Arc<dyn RandomReadAt> = counting_tampered.clone();
        let _ = tampered_session.source();
        counting_tampered.reset();
        assert_eq!(
            read_at(&tampered_session, empty_id, 0, &mut none, &active),
            Ok(0)
        );
        assert_eq!(counting_tampered.read_calls(), 0);

        // export must authenticate the 16 B final block BEFORE creating the empty target.
        let plan_one = plan_export(
            &tampered_session,
            &ExportSelection::ObjectIds(vec![empty_id]),
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active,
        )
        .expect("plan one empty");
        let mut sink = SharedExportSink::new();
        let mut progress = NoopProgress;
        let err = export(&tampered_session, &plan_one, &mut sink, &mut progress, &active)
            .err_or("tampered empty export must fail");
        assert_eq!(err.code, ApateErrorCode::AuthFailed);
        let cleanup = err.cleanup.as_ref().expect("cleanup report");
        assert!(cleanup.target_deleted);
        assert!(!cleanup.residual_bytes_possible);
        assert_eq!(sink.begin_file_calls(), 0, "target must not be created");
        assert!(sink.files().is_empty());

        // verify_all reports a structured Failed report on the empty file.
        let mut progress = NoopProgress;
        let verify = verify_all(
            tampered_source,
            pass_cred(&fixture.passphrase),
            &budget,
            &mut progress,
            &active,
        )
        .expect("verify_all tampered returns report");
        assert_eq!(verify.status, VerifyStatus::Failed);
        let failure = verify.first_failure.expect("first failure");
        assert_eq!(failure.object_id, empty_id);
        assert_eq!(failure.kind, EntryKind::File);
        assert_eq!(failure.chunk_index, Some(0));
        assert_eq!(failure.error_code, ApateErrorCode::AuthFailed);
        assert_eq!(verify.files_verified_count, 0);
        assert_eq!(verify.files_total_count, 2);
        let _ = note_id;
    });
}

#[test]
fn non_empty_export_tamper_leaves_destination_untouched_and_zero_leakage() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let base_session = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock basic");
        let entries = base_session
            .manifest_view()
            .expect("manifest view")
            .entries_cloned()
            .expect("entries");
        let note = entry_by_name(&entries, "note.txt");
        let note_id = note.object_id();
        let note_offset = note.payload_offset() as usize;

        let mut tampered = fixture.bytes.clone();
        tampered[note_offset + 4] ^= 0x40;
        let tampered_session = unlock(
            memory_source_arc(tampered),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock tampered non-empty");

        // read_at must fail AUTH_FAILED and never write plaintext into the caller buffer.
        let mut dst = vec![0xA5u8; NOTE_CONTENT.len()];
        let err = read_at(&tampered_session, note_id, 0, &mut dst, &active)
            .err_or("tampered read_at");
        assert_eq!(err.code, ApateErrorCode::AuthFailed);
        assert!(dst.iter().all(|&b| b == 0xA5));

        // export streams into a temp writer, aborts it, and leaves no target behind.
        let plan = plan_export(
            &tampered_session,
            &ExportSelection::ObjectIds(vec![note_id]),
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active,
        )
        .expect("plan tampered note");
        let mut sink = SharedExportSink::new();
        let mut progress = NoopProgress;
        let err = export(&tampered_session, &plan, &mut sink, &mut progress, &active)
            .err_or("tampered export must fail");
        assert_eq!(err.code, ApateErrorCode::AuthFailed);
        let cleanup = err.cleanup.as_ref().expect("cleanup report");
        assert!(cleanup.target_deleted);
        assert!(!cleanup.residual_bytes_possible);
        assert_eq!(sink.begin_file_calls(), 1);
        assert_eq!(sink.aborted_writers(), 1);
        assert_eq!(sink.bytes_written(), 0);
        assert!(sink.files().is_empty());
        assert!(!sink.files().contains_key("note.txt"));
    });
}

// ---------------------------------------------------------------------------
// 5. Cancellation, lock hardening, source change, export sanitization
// ---------------------------------------------------------------------------

#[test]
fn pre_cancelled_token_blocks_all_entry_points_with_zero_io() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let cancelled = CancelToken::new();
        cancelled.cancel();
        assert!(cancelled.is_cancelled());
        assert!(cancel(&cancelled).is_ok());

        let counting = CountingSource::new(memory_source_arc(fixture.bytes.clone()));
        let dyn_source: Arc<dyn RandomReadAt> = counting.clone();

        // inspect
        let err = inspect(counting.as_ref(), InspectMode::Auto, &budget, &cancelled)
            .err_or("cancelled inspect");
        assert_eq!(err.code, ApateErrorCode::Cancelled);
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(counting.bytes_read(), 0);

        // unlock (including KDF skip)
        let err = unlock(
            dyn_source.clone(),
            pass_cred(&fixture.passphrase),
            &budget,
            &cancelled,
        )
        .err_or("cancelled unlock");
        assert_eq!(err.code, ApateErrorCode::Cancelled);
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(counting.bytes_read(), 0);

        // verify_all
        let mut progress = NoopProgress;
        let err = verify_all(
            dyn_source.clone(),
            pass_cred(&fixture.passphrase),
            &budget,
            &mut progress,
            &cancelled,
        )
        .err_or("cancelled verify_all");
        assert_eq!(err.code, ApateErrorCode::Cancelled);
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(counting.bytes_read(), 0);

        // Unlock a real session with the active token, then cancel all session operations.
        let session = unlock(
            dyn_source,
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("active unlock");
        let note_id = object_id_by_name(&session, "note.txt");
        let valid_plan = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active,
        )
        .expect("valid export plan");
        counting.reset();

        let mut dst = [0xCCu8; 8];
        let err = read_at(&session, note_id, 0, &mut dst, &cancelled)
            .err_or("cancelled read_at");
        assert_eq!(err.code, ApateErrorCode::Cancelled);
        assert!(dst.iter().all(|&b| b == 0xCC));

        let err = list(&session, &ListQuery::default(), &cancelled)
            .err_or("cancelled list");
        assert_eq!(err.code, ApateErrorCode::Cancelled);

        let err = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &cancelled,
        )
        .err_or("cancelled plan_export");
        assert_eq!(err.code, ApateErrorCode::Cancelled);

        let mut sink = SharedExportSink::new();
        let mut progress = NoopProgress;
        let err = export(&session, &valid_plan, &mut sink, &mut progress, &cancelled)
            .err_or("cancelled export");
        assert_eq!(err.code, ApateErrorCode::Cancelled);
        assert_eq!(sink.bytes_written(), 0);
        assert_eq!(sink.begin_file_calls(), 0);
        assert!(sink.files().is_empty());
        assert!(sink.dirs().is_empty());
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(counting.bytes_read(), 0);

        // plan_create with pre-cancelled token has zero source I/O.
        let pre_data = CountingDataSource::new(b"cancelled source bytes".to_vec());
        let pre_dyn: Arc<dyn ReopenableDataSource> = pre_data.clone();
        let pre_sources = vec![SourceInput {
            rel_path: "src.bin".to_owned(),
            kind: SourceInputKind::File {
                data: pre_dyn,
                mime: None,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        }];
        let err = plan_create(
            &pre_sources,
            &AppearanceSpec::StandaloneApate,
            &caps_no_readback(),
            &low_memory_options(false),
            &budget,
            &cancelled,
        )
        .err_or("cancelled plan_create");
        assert_eq!(err.code, ApateErrorCode::Cancelled);
        assert_eq!(pre_data.open_calls(), 0);
        assert_eq!(pre_data.bytes_read(), 0);

        // create with pre-cancelled token: zero source reads and zero sink writes.
        let create_data = CountingDataSource::new(b"create source bytes".to_vec());
        let create_dyn: Arc<dyn ReopenableDataSource> = create_data.clone();
        let create_sources = vec![SourceInput {
            rel_path: "src.bin".to_owned(),
            kind: SourceInputKind::File {
                data: create_dyn,
                mime: None,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        }];
        let create_plan = plan_create(
            &create_sources,
            &AppearanceSpec::StandaloneApate,
            &caps_no_readback(),
            &low_memory_options(false),
            &budget,
            &active,
        )
        .expect("create plan");
        create_data.reset();
        let mut target = TrackingArchiveSink::new(false);
        let mut progress = NoopProgress;
        let err = create(
            &create_plan,
            &create_creds(b"pre-cancel-passphrase", false),
            &AppearanceSpec::StandaloneApate,
            &mut target,
            &mut progress,
            &cancelled,
        )
        .err_or("cancelled create");
        assert_eq!(err.code, ApateErrorCode::Cancelled);
        assert_eq!(create_data.open_calls(), 0);
        assert_eq!(create_data.bytes_read(), 0);
        assert_eq!(target.writes(), 0);
        assert_eq!(target.bytes_written_total(), 0);
        assert!(target.data().is_empty());
        assert!(!target.committed());
        assert!(!target.aborted());
    });
}

#[test]
fn lock_revokes_session_handles_and_is_idempotent() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let counting = CountingSource::new(memory_source_arc(fixture.bytes.clone()));
        let source: Arc<dyn RandomReadAt> = counting.clone();
        let session = unlock(
            source,
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock");
        let clone = session.clone();
        let note_id = object_id_by_name(&session, "note.txt");
        let plan = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active,
        )
        .expect("plan before lock");

        let report = lock(&session).expect("first lock");
        assert!(!report.already_locked);
        assert!(report.secrets_cleared);
        assert_eq!(session.state(), SessionState::Locked);
        assert!(session.is_locked());
        assert!(clone.is_locked());
        assert!(session.secrets_zeroized());

        for _ in 0..3 {
            let again = lock(&session).expect("idempotent lock");
            assert!(again.already_locked);
            assert!(!again.secrets_cleared);
        }
        let again_clone = lock(&clone).expect("idempotent clone lock");
        assert!(again_clone.already_locked);

        counting.reset();
        let mut dst = [0xDDu8; 8];
        let err = list(&session, &ListQuery::default(), &active)
            .err_or("locked list");
        assert_eq!(err.code, ApateErrorCode::SessionLocked);
        let err = list(&clone, &ListQuery::default(), &active)
            .err_or("locked clone list");
        assert_eq!(err.code, ApateErrorCode::SessionLocked);
        let err = read_at(&session, note_id, 0, &mut dst, &active)
            .err_or("locked read_at");
        assert_eq!(err.code, ApateErrorCode::SessionLocked);
        assert!(dst.iter().all(|&b| b == 0xDD));
        let err = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active,
        )
        .err_or("locked plan_export");
        assert_eq!(err.code, ApateErrorCode::SessionLocked);
        let mut sink = SharedExportSink::new();
        let mut progress = NoopProgress;
        let err = export(&session, &plan, &mut sink, &mut progress, &active)
            .err_or("locked export");
        assert_eq!(err.code, ApateErrorCode::SessionLocked);
        assert_eq!(sink.begin_file_calls(), 0);
        assert_eq!(sink.bytes_written(), 0);
        assert_eq!(counting.read_calls(), 0);

        // `verify_all` is a top-level stateless verifier in this API (source + credential,
        // no SessionHandle parameter), so it cannot return SESSION_LOCKED; lock only revokes
        // the handle while the underlying read-only source remains independently verifiable.
        let mut progress = NoopProgress;
        let verify = verify_all(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &mut progress,
            &active,
        )
        .expect("independent verify_all");
        assert_eq!(verify.status, VerifyStatus::VerifiedAll);
    });
}

#[derive(Default)]
struct BlockGate {
    entered: bool,
    released: bool,
}

struct BlockingReadSource {
    inner: MemorySource,
    block_from: u64,
    gate: Arc<(Mutex<BlockGate>, Condvar)>,
}

impl BlockingReadSource {
    fn new(bytes: Vec<u8>, block_from: u64) -> (Arc<Self>, Arc<(Mutex<BlockGate>, Condvar)>) {
        let gate = Arc::new((Mutex::new(BlockGate::default()), Condvar::new()));
        let source = Arc::new(Self {
            inner: MemorySource::new(bytes),
            block_from,
            gate: gate.clone(),
        });
        (source, gate)
    }
}

impl RandomReadAt for BlockingReadSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        if offset >= self.block_from {
            let (lock, cvar) = &*self.gate;
            let mut gate = lock.lock().unwrap_or_else(|e| e.into_inner());
            gate.entered = true;
            cvar.notify_all();
            while !gate.released {
                gate = cvar.wait(gate).unwrap_or_else(|e| e.into_inner());
            }
        }
        self.inner.read_exact_at(offset, buf)
    }
}

#[test]
fn concurrent_lock_during_blocking_io_returns_fast_and_zeroizes_secrets() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let (blocking, gate) =
            BlockingReadSource::new(fixture.bytes.clone(), fixture.header.payload_region_offset());
        let source: Arc<dyn RandomReadAt> = blocking.clone();
        let session = unlock(
            source,
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock blocking fixture");
        let note_id = object_id_by_name(&session, "note.txt");

        let bg_session = session.clone();
        let bg_cancel = active.clone();
        let handle = thread::spawn(move || {
            let mut dst = vec![0xA5u8; NOTE_CONTENT.len()];
            let res = read_at(&bg_session, note_id, 0, &mut dst, &bg_cancel);
            (res, dst)
        });

        let entered = {
            let (lock, cvar) = &*gate;
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut gate_state = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !gate_state.entered {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let (next, timeout) = cvar
                    .wait_timeout(gate_state, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                gate_state = next;
                if timeout.timed_out() && !gate_state.entered {
                    break;
                }
            }
            gate_state.entered
        };

        if !entered {
            let (lock, cvar) = &*gate;
            lock.lock().unwrap_or_else(|e| e.into_inner()).released = true;
            cvar.notify_all();
            let _ = handle.join();
            panic!("background read_at never reached blocking I/O");
        }

        let t0 = Instant::now();
        let report = lock(&session).expect("concurrent lock");
        let elapsed = t0.elapsed();
        let zeroized_before_release = session.secrets_zeroized();
        let locked_before_release = session.is_locked();

        {
            let (lock, cvar) = &*gate;
            lock.lock().unwrap_or_else(|e| e.into_inner()).released = true;
            cvar.notify_all();
        }
        let (bg_result, bg_dst) = handle.join().expect("background thread");

        assert!(
            elapsed < Duration::from_millis(500),
            "lock() must not wait on blocked I/O; took {elapsed:?}"
        );
        assert!(!report.already_locked);
        assert!(report.secrets_cleared);
        assert!(zeroized_before_release);
        assert!(locked_before_release);
        let err = bg_result.err_or("blocked read must fail after lock");
        assert_eq!(err.code, ApateErrorCode::SessionLocked);
        assert!(bg_dst.iter().all(|&b| b == 0xA5));
        let repeat = lock(&session).expect("idempotent lock after unblock");
        assert!(repeat.already_locked);
        assert!(!repeat.secrets_cleared);
    });
}

#[test]
fn source_changed_during_two_pass_create_aborts_and_cleans_up_zero_residue() {
    with_kdf_lock(|| {
        let budget = Budget::standard();
        let active = CancelToken::new();
        let original = b"original-source-bytes-for-pass-one-0123456789abcdef".to_vec();

        for mutation in [
            SourceMutation::Shrink,
            SourceMutation::Grow,
            SourceMutation::SameLenChange,
        ] {
            let source = MutatingSource::new(&original, mutation);
            let data: Arc<dyn ReopenableDataSource> = source.clone();
            let sources = vec![SourceInput {
                rel_path: "source.bin".to_owned(),
                kind: SourceInputKind::File {
                    data,
                    mime: None,
                    mtime_unix_ms: None,
                    capture_unix_ms: None,
                    thumbnail: None,
                },
                entity_id: None,
            }];
            let plan = plan_create(
                &sources,
                &AppearanceSpec::StandaloneApate,
                &caps_no_readback(),
                &low_memory_options(false),
                &budget,
                &active,
            )
            .expect("plan_create source change");
            assert_eq!(source.open_calls(), 1);

            let mut sink = TrackingArchiveSink::new(false);
            let mut progress = NoopProgress;
            let err = create(
                &plan,
                &create_creds(b"source-change-passphrase", false),
                &AppearanceSpec::StandaloneApate,
                &mut sink,
                &mut progress,
                &active,
            )
            .err_or("source mutation must abort create");
            assert_eq!(err.code, ApateErrorCode::SourceChanged);
            assert_eq!(err.object_id, Some(1));
            let cleanup = err.cleanup.as_ref().expect("cleanup report");
            assert!(cleanup.target_deleted);
            assert!(!cleanup.residual_bytes_possible);
            assert_eq!(cleanup.cleanup_error, None);
            assert_eq!(source.open_calls(), 2);
            assert_eq!(source.original(), original.as_slice());
            assert!(sink.writes() > 0);
            assert!(sink.bytes_written_total() > 0);
            assert!(sink.aborted());
            assert_eq!(sink.abort_calls(), 1);
            assert!(sink.data().is_empty(), "aborted sink must hold zero bytes");
            assert!(!sink.committed());
        }
    });
}

#[test]
fn plan_export_cross_platform_sanitization_bidi_and_collisions() {
    with_kdf_lock(|| {
        let fixture = export_names_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let session = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock names fixture");
        let manifest_view = session.manifest_view().expect("manifest view");
        let manifest_entries = manifest_view.entries_cloned().expect("entries");
        let manifest = manifest_entries.as_slice();
        let con_multi = entry_by_name(manifest, "CON.a.b").object_id();
        let con_space = entry_by_name(manifest, "CON .txt").object_id();
        let note_dot = entry_by_name(manifest, "note. ").object_id();
        let photo_upper = entry_by_name(manifest, "Photo.JPG").object_id();
        let photo_lower = entry_by_name(manifest, "photo.jpg").object_id();
        let nfc_id = entry_by_name(manifest, "caf\u{00e9}.txt").object_id();
        let nfd_id = entry_by_name(manifest, "cafe\u{0301}.txt").object_id();
        let bidi_id = entry_by_name(manifest, "evil\u{202e}txt").object_id();
        let colon_id = entry_by_name(manifest, "a:b.txt").object_id();
        let question_id = entry_by_name(manifest, "a?b.txt").object_id();
        let long_id = entry_by_name(manifest, &long_export_name()).object_id();

        let windows_plan = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::windows(),
            &ExportPolicy::default(),
            &active,
        )
        .expect("windows plan_export");
        assert_eq!(windows_plan.total_files_in_archive, 11);
        assert_eq!(windows_plan.selected_files_count, 11);
        assert_eq!(windows_plan.items.len(), 11);

        // Windows multi-dot reserved names get prefixed.
        assert_eq!(plan_item(&windows_plan, con_multi).mapped_rel_path, "_CON.a.b");
        let map = plan_mapping(&windows_plan, con_multi).expect("CON.a.b mapping");
        assert!(map.reasons.contains(&RenameReason::WindowsReservedName));
        assert_eq!(plan_item(&windows_plan, con_space).mapped_rel_path, "_CON .txt");
        let map = plan_mapping(&windows_plan, con_space).expect("CON .txt mapping");
        assert!(map.reasons.contains(&RenameReason::WindowsReservedName));

        // Trailing dot/space loop strip.
        assert_eq!(plan_item(&windows_plan, note_dot).mapped_rel_path, "note");
        let map = plan_mapping(&windows_plan, note_dot).expect("note. mapping");
        assert_eq!(map.original_rel_path, "note. ");
        assert!(map.reasons.contains(&RenameReason::IllegalCharsOrTrailing));

        // Case-insensitive sibling collision.
        assert_eq!(plan_item(&windows_plan, photo_upper).mapped_rel_path, "Photo.JPG");
        assert_eq!(
            plan_item(&windows_plan, photo_lower).mapped_rel_path,
            format!("photo (id-{photo_lower}).jpg")
        );
        let map = plan_mapping(&windows_plan, photo_lower).expect("photo.jpg mapping");
        assert!(map.reasons.contains(&RenameReason::CaseOrUnicodeCollision));

        // NFC/NFD canonical sibling collision (one remains, the other gets id suffix).
        let nfc_mapped = plan_item(&windows_plan, nfc_id).mapped_rel_path.clone();
        let nfd_mapped = plan_item(&windows_plan, nfd_id).mapped_rel_path.clone();
        assert_ne!(nfc_mapped, nfd_mapped);
        let nfc_map = plan_mapping(&windows_plan, nfc_id);
        let nfd_map = plan_mapping(&windows_plan, nfd_id);
        assert!(nfc_map.is_some() ^ nfd_map.is_some());
        let collision_map = nfc_map.or(nfd_map).expect("unicode collision mapping");
        assert!(collision_map
            .reasons
            .contains(&RenameReason::CaseOrUnicodeCollision));
        assert!(collision_map.mapped_rel_path.contains("(id-"));
        assert!(collision_map.mapped_rel_path.ends_with(".txt"));

        // BiDi control characters are flagged (not silently hidden).
        assert!(contains_bidi_control("evil\u{202e}txt"));
        assert!(!contains_bidi_control("plain.txt"));
        assert!(windows_plan.bidi_warning_object_ids.contains(&bidi_id));
        assert!(plan_item(&windows_plan, bidi_id).has_bidi_control);

        // Sanitization-induced secondary collision ("a:b.txt" / "a?b.txt" -> "a_b.txt").
        let colon_mapped = plan_item(&windows_plan, colon_id).mapped_rel_path.clone();
        let question_mapped = plan_item(&windows_plan, question_id)
            .mapped_rel_path
            .clone();
        assert_ne!(colon_mapped, question_mapped);
        let colon_map = plan_mapping(&windows_plan, colon_id).expect("a:b mapping");
        let question_map = plan_mapping(&windows_plan, question_id).expect("a?b mapping");
        assert!(colon_map.reasons.contains(&RenameReason::IllegalCharsOrTrailing));
        assert!(question_map
            .reasons
            .contains(&RenameReason::IllegalCharsOrTrailing));
        let secondary = if colon_mapped == "a_b.txt" {
            question_map
        } else {
            colon_map
        };
        assert!(secondary
            .reasons
            .contains(&RenameReason::CaseOrUnicodeCollision));
        assert!(secondary.mapped_rel_path.contains("(id-"));

        // Overlong filename truncation preserves extension and id disambiguation.
        let long_item = plan_item(&windows_plan, long_id);
        assert!(long_item.original_rel_path.len() > 240);
        assert!(long_item.mapped_rel_path.len() <= TargetFsProfile::windows().max_path_bytes);
        assert!(long_item.mapped_rel_path.ends_with(".txt"));
        assert!(long_item
            .mapped_rel_path
            .contains(&format!("(id-{long_id})")));
        let long_map = plan_mapping(&windows_plan, long_id).expect("long mapping");
        assert!(long_map
            .reasons
            .contains(&RenameReason::PathOrSegmentTruncated));

        // All mapped paths are unique and avoid reserved/trailing hazards.
        let mut mapped_paths = HashSet::new();
        for item in &windows_plan.items {
            assert!(
                mapped_paths.insert(item.mapped_rel_path.clone()),
                "duplicate mapped path {}",
                item.mapped_rel_path
            );
            assert!(!item.mapped_rel_path.ends_with('.'));
            assert!(!item.mapped_rel_path.ends_with(' '));
            assert!(!is_windows_reserved_name(&item.mapped_rel_path));
            assert_eq!(item.kind, DirOrFile::File);
        }
        assert!(is_windows_reserved_name("CON.a.b"));
        assert!(is_windows_reserved_name("CON .txt"));
        assert!(is_windows_reserved_name("prn"));
        assert!(is_windows_reserved_name("lpt9.log"));
        assert!(!is_windows_reserved_name("CONX"));

        // Linux profile preserves these names without renaming.
        let linux_plan = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active,
        )
        .expect("linux plan_export");
        assert!(linux_plan.name_mappings.is_empty());
        for item in &linux_plan.items {
            assert_eq!(item.mapped_rel_path, item.original_rel_path);
        }
        assert!(linux_plan.bidi_warning_object_ids.contains(&bidi_id));

        // RenamePolicy::RejectRename fails with INVALID_PATH(15).
        let reject_policy = ExportPolicy {
            rename_policy: RenamePolicy::RejectRename,
            ..ExportPolicy::default()
        };
        let err = plan_export(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::windows(),
            &reject_policy,
            &active,
        )
        .err_or("reject rename must fail");
        assert_eq!(err.code, ApateErrorCode::InvalidPath);
    });
}

// ---------------------------------------------------------------------------
// 6. R2 targeted boundary regressions (SEC-05 / CANCEL-01 / IO-02 / S04-01 / S03-01)
// ---------------------------------------------------------------------------

fn wait_until_entered(gate: &Arc<(Mutex<BlockGate>, Condvar)>) -> bool {
    let (lock, cvar) = &**gate;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
    while !state.entered {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let (next, timeout) = cvar
            .wait_timeout(state, remaining)
            .unwrap_or_else(|e| e.into_inner());
        state = next;
        if timeout.timed_out() && !state.entered {
            break;
        }
    }
    state.entered
}

fn release_gate(gate: &Arc<(Mutex<BlockGate>, Condvar)>) {
    let (lock, cvar) = &**gate;
    lock.lock().unwrap_or_else(|e| e.into_inner()).released = true;
    cvar.notify_all();
}

#[test]
fn p106_sec05_retained_manifest_view_revoked_by_concurrent_lock_during_blocking_io() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let (blocking, gate) =
            BlockingReadSource::new(fixture.bytes.clone(), fixture.header.payload_region_offset());
        let source: Arc<dyn RandomReadAt> = blocking.clone();
        let session = unlock(source, pass_cred(&fixture.passphrase), &budget, &active)
            .expect("unlock blocking fixture");

        // Retain a revocable ManifestView BEFORE any lock or blocking I/O starts.
        let view = session.manifest_view().expect("manifest_view while unlocked");
        assert_eq!(view.entry_count().expect("pre-lock entry_count"), 3);
        let note_id = object_id_by_name(&session, "note.txt");
        let note = view
            .get_by_id(note_id)
            .expect("pre-lock get_by_id")
            .expect("note entry");
        assert_eq!(note.name(), "note.txt");
        assert_eq!(note.kind(), EntryKind::File);
        assert_eq!(
            view.rel_path(note_id).expect("pre-lock rel_path").as_deref(),
            Some("note.txt")
        );
        let header = view.header().expect("pre-lock header");
        assert_eq!(header.entry_count(), 3);
        assert_eq!(header.archive_total_len(), fixture.header.archive_total_len());
        assert_eq!(
            view.entries_cloned().expect("pre-lock entries_cloned").len(),
            3
        );
        assert_eq!(
            view.find_by_name("empty.bin")
                .expect("pre-lock find_by_name")
                .expect("empty entry")
                .kind(),
            EntryKind::File
        );

        // Block read_at inside I/O and lock the session concurrently.
        let bg_session = session.clone();
        let bg_cancel = active.clone();
        let handle = thread::spawn(move || {
            let mut dst = vec![0xA5u8; NOTE_CONTENT.len()];
            let res = read_at(&bg_session, note_id, 0, &mut dst, &bg_cancel);
            (res, dst)
        });
        if !wait_until_entered(&gate) {
            release_gate(&gate);
            let _ = handle.join();
            panic!("background read_at never reached blocking I/O");
        }

        let t0 = Instant::now();
        let report = lock(&session).expect("concurrent lock");
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "lock() must not wait on blocked I/O; took {elapsed:?}"
        );
        assert!(!report.already_locked);
        assert!(report.secrets_cleared);
        assert!(session.secrets_zeroized());
        assert_eq!(session.state(), SessionState::Locked);

        // Every query on the pre-retained view (and a clone) immediately returns SESSION_LOCKED(16).
        for view in [&view, &view.clone()] {
            assert_eq!(view.header().unwrap_err().code, ApateErrorCode::SessionLocked);
            assert_eq!(
                view.entry_count().unwrap_err().code,
                ApateErrorCode::SessionLocked
            );
            assert_eq!(
                view.get_by_id(note_id).unwrap_err().code,
                ApateErrorCode::SessionLocked
            );
            assert_eq!(
                view.rel_path(note_id).unwrap_err().code,
                ApateErrorCode::SessionLocked
            );
            assert_eq!(
                view.entries_cloned().unwrap_err().code,
                ApateErrorCode::SessionLocked
            );
            assert_eq!(
                view.find_by_name("note.txt").unwrap_err().code,
                ApateErrorCode::SessionLocked
            );
        }

        // Late calls after lock cannot reach the private directory either.
        assert_eq!(
            session.manifest_view().unwrap_err().code,
            ApateErrorCode::SessionLocked
        );
        assert_eq!(
            session.get_entry(note_id).unwrap_err().code,
            ApateErrorCode::SessionLocked
        );
        assert_eq!(
            session.entry_count().unwrap_err().code,
            ApateErrorCode::SessionLocked
        );
        assert_eq!(
            list(&session, &ListQuery::default(), &active)
                .unwrap_err()
                .code,
            ApateErrorCode::SessionLocked
        );

        // Release blocked I/O: late result must be SESSION_LOCKED(16) and leave 0xA5 untouched.
        release_gate(&gate);
        let (bg_res, bg_dst) = handle.join().expect("background thread");
        assert_eq!(
            bg_res.err_or("blocked read must fail after lock").code,
            ApateErrorCode::SessionLocked
        );
        assert!(bg_dst.iter().all(|&b| b == 0xA5));

        // Idempotent lock is preserved.
        let again = lock(&session).expect("idempotent lock");
        assert!(again.already_locked);
        assert!(!again.secrets_cleared);
    });
}

#[derive(Clone)]
enum LateTrigger {
    Cancel(CancelToken),
    Lock(SessionHandle),
}

impl LateTrigger {
    fn fire(&self) {
        match self {
            Self::Cancel(token) => token.cancel(),
            Self::Lock(session) => {
                lock(session).expect("late lock");
            }
        }
    }
}

fn late_trigger(
    spec: Option<(usize, bool)>,
    session: &SessionHandle,
    token: &CancelToken,
) -> Option<(usize, LateTrigger)> {
    spec.map(|(at, use_lock)| {
        let trigger = if use_lock {
            LateTrigger::Lock(session.clone())
        } else {
            LateTrigger::Cancel(token.clone())
        };
        (at, trigger)
    })
}

#[derive(Clone, Default)]
struct LateExportState {
    writes: usize,
    commit_calls: u32,
    committed: u32,
    aborted: u32,
}

struct LateExportWriter {
    buf: Vec<u8>,
    state: Arc<Mutex<LateExportState>>,
    trigger: Option<(usize, LateTrigger)>,
    writes: usize,
}

impl ExportFileWriter for LateExportWriter {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        self.buf.extend_from_slice(buf);
        self.writes += 1;
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .writes += 1;
        if let Some((at, trigger)) = &self.trigger {
            if self.writes == *at {
                trigger.fire();
            }
        }
        Ok(())
    }

    fn commit(self: Box<Self>) -> Result<(), ApateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.commit_calls += 1;
        state.committed += 1;
        Ok(())
    }

    fn abort_and_cleanup(mut self: Box<Self>) -> CleanupReport {
        self.buf.clear();
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .aborted += 1;
        CleanupReport::deleted()
    }
}

struct LateExportSink {
    state: Arc<Mutex<LateExportState>>,
    trigger_write: Option<(usize, LateTrigger)>,
}

impl LateExportSink {
    fn new(trigger_write: Option<(usize, LateTrigger)>) -> Self {
        Self {
            state: Arc::new(Mutex::new(LateExportState::default())),
            trigger_write,
        }
    }

    fn snapshot(&self) -> LateExportState {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl ExportTargetSink for LateExportSink {
    fn exists(&self, _target_rel_path: &str) -> Result<bool, ApateError> {
        Ok(false)
    }

    fn create_dir(&mut self, _target_rel_path: &str) -> Result<(), ApateError> {
        Ok(())
    }

    fn begin_file(
        &mut self,
        _target_rel_path: &str,
        _mtime_unix_ms: Option<i64>,
    ) -> Result<Box<dyn ExportFileWriter>, ApateError> {
        Ok(Box::new(LateExportWriter {
            buf: Vec::new(),
            state: self.state.clone(),
            trigger: self.trigger_write.clone(),
            writes: 0,
        }))
    }
}

struct LateProgress {
    seen: usize,
    trigger: Option<(usize, LateTrigger)>,
}

impl ProgressSink for LateProgress {
    fn on_progress(&mut self, _event: ProgressEvent) {
        self.seen += 1;
        if let Some((at, trigger)) = &self.trigger {
            if self.seen == *at {
                trigger.fire();
            }
        }
    }
}

#[derive(Clone, Default)]
struct LateArchiveState {
    writes: usize,
    flush_calls: u32,
    finish_calls: u32,
    commit_calls: u32,
    aborted: u32,
}

struct LateArchiveSink {
    inner: MemoryArchiveSink,
    state: Arc<Mutex<LateArchiveState>>,
    trigger_write: Option<(usize, CancelToken)>,
    cancel_in_flush: Option<CancelToken>,
    cancel_in_finish: Option<CancelToken>,
    cancel_before_commit: Option<CancelToken>,
}

impl LateArchiveSink {
    fn new(readback: bool) -> Self {
        Self {
            inner: MemoryArchiveSink::new(readback),
            state: Arc::new(Mutex::new(LateArchiveState::default())),
            trigger_write: None,
            cancel_in_flush: None,
            cancel_in_finish: None,
            cancel_before_commit: None,
        }
    }

    fn with_write_trigger(mut self, at: usize, token: &CancelToken) -> Self {
        self.trigger_write = Some((at, token.clone()));
        self
    }

    fn with_flush_cancel(mut self, token: &CancelToken) -> Self {
        self.cancel_in_flush = Some(token.clone());
        self
    }

    fn with_finish_cancel(mut self, token: &CancelToken) -> Self {
        self.cancel_in_finish = Some(token.clone());
        self
    }

    fn with_before_commit_cancel(mut self, token: &CancelToken) -> Self {
        self.cancel_before_commit = Some(token.clone());
        self
    }

    fn snapshot(&self) -> LateArchiveState {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl ArchiveTargetSink for LateArchiveSink {
    fn supports_readback(&self) -> bool {
        if let Some(token) = &self.cancel_before_commit {
            token.cancel();
        }
        self.inner.supports_readback()
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        let result = self.inner.write_all(buf);
        let writes = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.writes += 1;
            state.writes
        };
        if result.is_ok() {
            if let Some((at, token)) = &self.trigger_write {
                if writes == *at {
                    token.cancel();
                }
            }
        }
        result
    }

    fn flush(&mut self) -> Result<(), ApateError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .flush_calls += 1;
        if let Some(token) = &self.cancel_in_flush {
            token.cancel();
        }
        self.inner.flush()
    }

    fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .finish_calls += 1;
        if let Some(token) = &self.cancel_in_finish {
            token.cancel();
        }
        self.inner.finish()
    }

    fn commit(&mut self) -> Result<(), ApateError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .commit_calls += 1;
        self.inner.commit()
    }

    fn abort_and_cleanup(&mut self) -> CleanupReport {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .aborted += 1;
        self.inner.abort_and_cleanup()
    }
}

#[test]
fn p106_cancel_01_late_cancel_and_lock_windows_before_commit() {
    with_kdf_lock(|| {
        let budget = Budget::standard();
        let active = CancelToken::new();
        let multi_content = vec![0x5Au8; 70_000];
        let sources = vec![
            file_source("a_empty.bin", b"", None),
            file_source("b_single.bin", b"single chunk data", None),
            file_source("c_multi.bin", &multi_content, None),
        ];
        let fixture = build_fixture(&sources, b"late-window-passphrase", false, true);

        let probe_session = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock late fixture");
        let empty_id = object_id_by_name(&probe_session, "a_empty.bin");
        let single_id = object_id_by_name(&probe_session, "b_single.bin");
        let multi_id = object_id_by_name(&probe_session, "c_multi.bin");
        assert_eq!((empty_id, single_id, multi_id), (1, 2, 3));
        lock(&probe_session).expect("lock probe session");

        let run_export =
            |object_id: u64,
             write_spec: Option<(usize, bool)>,
             progress_spec: Option<(usize, bool)>,
             expect_locked: bool|
             -> usize {
                let session = unlock(
                    memory_source_arc(fixture.bytes.clone()),
                    pass_cred(&fixture.passphrase),
                    &budget,
                    &active,
                )
                .expect("unlock export session");
                let token = CancelToken::new();
                let trigger_write = late_trigger(write_spec, &session, &token);
                let trigger_progress = late_trigger(progress_spec, &session, &token);
                let plan = plan_export(
                    &session,
                    &ExportSelection::ObjectIds(vec![object_id]),
                    &TargetFsProfile::linux(),
                    &ExportPolicy::default(),
                    &token,
                )
                .expect("plan late export");
                let mut sink = LateExportSink::new(trigger_write);
                let mut progress = LateProgress {
                    seen: 0,
                    trigger: trigger_progress,
                };
                let err = export(&session, &plan, &mut sink, &mut progress, &token)
                    .err_or("late cancel/lock must abort export");
                let expected = if expect_locked {
                    ApateErrorCode::SessionLocked
                } else {
                    ApateErrorCode::Cancelled
                };
                assert_eq!(err.code, expected);
                assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
                let snap = sink.snapshot();
                assert_eq!(snap.aborted, 1, "abort_and_cleanup must be called once");
                assert_eq!(snap.commit_calls, 0, "commit() must never be called");
                assert_eq!(snap.committed, 0, "export must not report success");
                snap.writes
            };

        // Empty file: no write_all; cancel/lock inside the sole progress callback right before commit.
        assert_eq!(run_export(empty_id, None, Some((1, false)), false), 0);
        assert_eq!(run_export(empty_id, None, Some((1, true)), true), 0);

        // Single-chunk file: cancel/lock right after the last write_all, and inside progress.
        assert_eq!(run_export(single_id, Some((1, false)), None, false), 1);
        assert_eq!(run_export(single_id, Some((1, true)), None, true), 1);
        assert_eq!(run_export(single_id, None, Some((1, false)), false), 1);
        assert_eq!(run_export(single_id, None, Some((1, true)), true), 1);

        // Multi-chunk file (2 chunks): cancel/lock after the 2nd (last) write_all and final progress.
        assert_eq!(run_export(multi_id, Some((2, false)), None, false), 2);
        assert_eq!(run_export(multi_id, Some((2, true)), None, true), 2);
        assert_eq!(run_export(multi_id, None, Some((2, false)), false), 2);
        assert_eq!(run_export(multi_id, None, Some((2, true)), true), 2);

        // Create: reuse the same 3-file plan for readback and non-readback targets.
        let plan = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities::default(),
            &low_memory_options(false),
            &budget,
            &active,
        )
        .expect("plan_create late cancel");

        let run_create = |mut sink: LateArchiveSink,
                          progress: &mut dyn ProgressSink,
                          token: CancelToken|
         -> LateArchiveState {
            let err = create(
                &plan,
                &create_creds(b"late-create-passphrase", false),
                &AppearanceSpec::StandaloneApate,
                &mut sink,
                progress,
                &token,
            )
            .err_or("late cancel must abort create");
            assert_eq!(err.code, ApateErrorCode::Cancelled);
            assert_eq!(err.cleanup, Some(CleanupReport::deleted()));
            let snap = sink.snapshot();
            assert_eq!(snap.aborted, 1, "abort_and_cleanup must be called once");
            assert_eq!(snap.commit_calls, 0, "commit() must never be called");
            assert!(!sink.inner.is_committed());
            assert!(sink.inner.is_aborted());
            snap
        };

        // Create: cancel right after the last write_all of empty / single / multi file objects.
        // Writes: header(1), manifest(2), empty final(3), single chunk(4), multi chunks(5,6).
        for (readback, at, expected_writes) in [
            (false, 3usize, 3usize),
            (false, 4, 4),
            (false, 6, 6),
            (true, 6, 6),
        ] {
            let token = CancelToken::new();
            let sink = LateArchiveSink::new(readback).with_write_trigger(at, &token);
            let mut progress = NoopProgress;
            let snap = run_create(sink, &mut progress, token);
            assert_eq!(snap.writes, expected_writes, "readback={readback} at={at}");
        }

        // Create: cancel inside progress callback (empty 1, single 2, multi final 4).
        for (readback, at, expected_writes) in [
            (false, 1usize, 3usize),
            (false, 2, 4),
            (false, 4, 6),
            (true, 4, 6),
        ] {
            let token = CancelToken::new();
            let sink = LateArchiveSink::new(readback);
            let mut progress = LateProgress {
                seen: 0,
                trigger: Some((at, LateTrigger::Cancel(token.clone()))),
            };
            let snap = run_create(sink, &mut progress, token);
            assert_eq!(snap.writes, expected_writes, "readback={readback} at={at}");
        }

        // Create: cancel before finish (inside flush) and during finish, readback true & false.
        for readback in [false, true] {
            let token = CancelToken::new();
            let sink = LateArchiveSink::new(readback).with_flush_cancel(&token);
            let mut progress = NoopProgress;
            let snap = run_create(sink, &mut progress, token);
            assert_eq!(snap.writes, 6);
            assert_eq!(snap.flush_calls, 1);
            assert_eq!(snap.finish_calls, 0, "cancel before finish must skip finish()");

            let token = CancelToken::new();
            let sink = LateArchiveSink::new(readback).with_finish_cancel(&token);
            let mut progress = NoopProgress;
            let snap = run_create(sink, &mut progress, token);
            assert_eq!(snap.flush_calls, 1);
            assert_eq!(snap.finish_calls, 1);
        }

        // Create: cancel right before commit (during supports_readback check / verify), both targets.
        for readback in [false, true] {
            let token = CancelToken::new();
            let sink = LateArchiveSink::new(readback).with_before_commit_cancel(&token);
            let mut progress = NoopProgress;
            let snap = run_create(sink, &mut progress, token);
            assert_eq!(snap.finish_calls, 1);
            assert_eq!(snap.commit_calls, 0);
        }
    });
}

#[test]
fn p106_io_02_validate_read_at_priority_and_plan_create_header_budget_preflight() {
    with_kdf_lock(|| {
        let budget = Budget::standard();
        let active = CancelToken::new();
        let hello = b"hello, world!";
        assert_eq!(hello.len(), 13);
        let fixture = build_fixture(
            &[file_source("hello.txt", hello, None)],
            b"io02-passphrase",
            false,
            false,
        );
        let counting = CountingSource::new(memory_source_arc(fixture.bytes.clone()));
        let source: Arc<dyn RandomReadAt> = counting.clone();
        let session = unlock(
            source,
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock 13 B fixture");
        let hello_id = object_id_by_name(&session, "hello.txt");
        assert_eq!(hello_id, 1);

        // P1-06-IO-02 four-case priority matrix on the 13-byte file.
        counting.reset();
        assert_eq!(
            session
                .validate_read_at(hello_id, 13, 1, &active)
                .expect("(13, 1) is EOF OK(0)"),
            0
        );
        assert_eq!(
            session
                .validate_read_at(hello_id, 14, 0, &active)
                .unwrap_err()
                .code,
            ApateErrorCode::OutOfBounds
        );
        assert_eq!(
            session
                .validate_read_at(hello_id, 14, 4_194_305, &active)
                .unwrap_err()
                .code,
            ApateErrorCode::OutOfBounds
        );
        assert_eq!(
            session
                .validate_read_at(hello_id, 0, 4_194_305, &active)
                .unwrap_err()
                .code,
            ApateErrorCode::ResourceLimit
        );
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(counting.bytes_read(), 0);

        // read_at agrees on the representable cases with zero reads and zero buffer writes.
        counting.reset();
        let mut one = [0xCCu8; 1];
        assert_eq!(
            read_at(&session, hello_id, 13, &mut one, &active).expect("read_at (13, 1)"),
            0
        );
        assert_eq!(one, [0xCC]);
        let mut none: [u8; 0] = [];
        assert_eq!(
            read_at(&session, hello_id, 14, &mut none, &active)
                .err_or("read_at (14, 0)")
                .code,
            ApateErrorCode::OutOfBounds
        );
        assert_eq!(counting.read_calls(), 0);
        assert_eq!(counting.bytes_read(), 0);

        // plan_create rejects known header budget overrun BEFORE opening/reading any source.
        let data_source = CountingDataSource::new(b"must never be opened or read".to_vec());
        let dyn_data: Arc<dyn ReopenableDataSource> = data_source.clone();
        let create_sources = vec![SourceInput {
            rel_path: "a.txt".to_owned(),
            kind: SourceInputKind::File {
                data: dyn_data,
                mime: None,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        }];
        let header_budget = Budget {
            max_header_bytes: 128,
            ..Budget::standard()
        };
        assert!(header_budget.validate().is_ok());
        let err = plan_create(
            &create_sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities::default(),
            &low_memory_options(false),
            &header_budget,
            &active,
        )
        .err_or("max_header_bytes=128 must reject 236 B header before reading");
        assert_eq!(err.code, ApateErrorCode::ResourceLimit);
        assert_eq!(data_source.open_calls(), 0);
        assert_eq!(data_source.bytes_read(), 0);
    });
}

#[derive(Clone, Default)]
struct CleanupFailState {
    begin_file_calls: u32,
    write_calls: u32,
    commit_calls: u32,
    aborted: u32,
}

struct CleanupFailWriter {
    buf: Vec<u8>,
    state: Arc<Mutex<CleanupFailState>>,
    fail_write: bool,
}

impl ExportFileWriter for CleanupFailWriter {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_calls += 1;
        if self.fail_write {
            return Err(ApateError::io(
                "mock_write_failure",
                "simulated write failure",
            ));
        }
        self.buf.extend_from_slice(buf);
        Ok(())
    }

    fn commit(self: Box<Self>) -> Result<(), ApateError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .commit_calls += 1;
        Err(
            ApateError::io("mock_commit_failure", "simulated commit failure")
                .with_cleanup(CleanupReport::failed(ApateErrorCode::Io)),
        )
    }

    fn abort_and_cleanup(mut self: Box<Self>) -> CleanupReport {
        self.buf.clear();
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .aborted += 1;
        CleanupReport::failed(ApateErrorCode::Io)
    }
}

struct CleanupFailSink {
    state: Arc<Mutex<CleanupFailState>>,
    fail_write: bool,
}

impl CleanupFailSink {
    fn new(fail_write: bool) -> Self {
        Self {
            state: Arc::new(Mutex::new(CleanupFailState::default())),
            fail_write,
        }
    }

    fn snapshot(&self) -> CleanupFailState {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl ExportTargetSink for CleanupFailSink {
    fn exists(&self, _target_rel_path: &str) -> Result<bool, ApateError> {
        Ok(false)
    }

    fn create_dir(&mut self, _target_rel_path: &str) -> Result<(), ApateError> {
        Ok(())
    }

    fn begin_file(
        &mut self,
        _target_rel_path: &str,
        _mtime_unix_ms: Option<i64>,
    ) -> Result<Box<dyn ExportFileWriter>, ApateError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .begin_file_calls += 1;
        Ok(Box::new(CleanupFailWriter {
            buf: Vec::new(),
            state: self.state.clone(),
            fail_write: self.fail_write,
        }))
    }
}

#[test]
fn p106_s04_01_honest_cleanup_report_preserved_on_commit_and_delete_failure() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let session = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock basic fixture");
        let empty_id = object_id_by_name(&session, "empty.bin");
        let note_id = object_id_by_name(&session, "note.txt");

        let assert_failed_cleanup = |err: ApateError| {
            assert_eq!(err.code, ApateErrorCode::Io);
            let cleanup = err.cleanup.expect("cleanup report must be attached");
            assert_eq!(cleanup, CleanupReport::failed(ApateErrorCode::Io));
            assert!(!cleanup.target_deleted, "must never fabricate target_deleted=true");
            assert!(cleanup.residual_bytes_possible);
            assert_eq!(cleanup.cleanup_error, Some(ApateErrorCode::Io));
            assert_ne!(cleanup, CleanupReport::deleted());
        };

        // Empty file: commit() fails and reports deletion failure.
        let plan_empty = plan_export(
            &session,
            &ExportSelection::ObjectIds(vec![empty_id]),
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active,
        )
        .expect("plan empty");
        let mut sink = CleanupFailSink::new(false);
        let mut progress = NoopProgress;
        let err = export(&session, &plan_empty, &mut sink, &mut progress, &active)
            .err_or("empty commit failure must return Err");
        assert_failed_cleanup(err);
        let snap = sink.snapshot();
        assert_eq!(snap.begin_file_calls, 1);
        assert_eq!(snap.commit_calls, 1);
        assert_eq!(snap.aborted, 0);

        // Non-empty file: commit() fails and reports deletion failure.
        let plan_note = plan_export(
            &session,
            &ExportSelection::ObjectIds(vec![note_id]),
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &active,
        )
        .expect("plan note");
        let mut sink = CleanupFailSink::new(false);
        let mut progress = NoopProgress;
        let err = export(&session, &plan_note, &mut sink, &mut progress, &active)
            .err_or("non-empty commit failure must return Err");
        assert_failed_cleanup(err);
        let snap = sink.snapshot();
        assert_eq!(snap.begin_file_calls, 1);
        assert_eq!(snap.write_calls, 1);
        assert_eq!(snap.commit_calls, 1);
        assert_eq!(snap.aborted, 0);

        // Non-empty file: write failure triggers abort_and_cleanup() whose deletion failure is preserved.
        let mut sink = CleanupFailSink::new(true);
        let mut progress = NoopProgress;
        let err = export(&session, &plan_note, &mut sink, &mut progress, &active)
            .err_or("write failure must return Err");
        assert_failed_cleanup(err);
        let snap = sink.snapshot();
        assert_eq!(snap.write_calls, 1);
        assert_eq!(snap.commit_calls, 0);
        assert_eq!(snap.aborted, 1);
    });
}

#[test]
fn p106_s03_01_plan_export_with_probe_reports_existing_conflicts_for_all_policies() {
    with_kdf_lock(|| {
        struct SimulatedExistingProbe {
            existing: HashSet<String>,
        }

        impl ExistingTargetProbe for SimulatedExistingProbe {
            fn exists_readonly(&self, target_rel_path: &str) -> Result<bool, ApateError> {
                Ok(self.existing.contains(target_rel_path))
            }
        }

        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();
        let session = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock basic fixture");
        let empty_id = object_id_by_name(&session, "empty.bin");
        let note_id = object_id_by_name(&session, "note.txt");
        let probe = SimulatedExistingProbe {
            existing: HashSet::from(["empty.bin".to_owned()]),
        };

        // ExistingFilePolicy::Fail -> blocking conflict.
        let fail_policy = ExportPolicy {
            existing_file_policy: ExistingFilePolicy::Fail,
            ..ExportPolicy::default()
        };
        let fail_plan = plan_export_with_probe(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &fail_policy,
            &probe,
            &active,
        )
        .expect("fail probe plan");
        assert!(fail_plan.has_blocking_conflicts);
        assert_eq!(fail_plan.existing_conflicts.len(), 1);
        let conflict = &fail_plan.existing_conflicts[0];
        assert_eq!(conflict.object_id, empty_id);
        assert_eq!(conflict.original_rel_path, "empty.bin");
        assert_eq!(conflict.conflicted_rel_path, "empty.bin");
        assert_eq!(conflict.resolved_rel_path, None);
        assert_eq!(conflict.action, PlannedItemAction::FailExistingConflict);
        assert_eq!(
            plan_item(&fail_plan, empty_id).action,
            PlannedItemAction::FailExistingConflict
        );
        assert_eq!(plan_item(&fail_plan, empty_id).mapped_rel_path, "empty.bin");
        assert_eq!(plan_item(&fail_plan, note_id).action, PlannedItemAction::Create);
        assert!(fail_plan.name_mappings.is_empty());

        // ExistingFilePolicy::Skip -> non-blocking skip.
        let skip_policy = ExportPolicy {
            existing_file_policy: ExistingFilePolicy::Skip,
            ..ExportPolicy::default()
        };
        let skip_plan = plan_export_with_probe(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &skip_policy,
            &probe,
            &active,
        )
        .expect("skip probe plan");
        assert!(!skip_plan.has_blocking_conflicts);
        assert_eq!(skip_plan.existing_conflicts.len(), 1);
        let conflict = &skip_plan.existing_conflicts[0];
        assert_eq!(conflict.object_id, empty_id);
        assert_eq!(conflict.conflicted_rel_path, "empty.bin");
        assert_eq!(conflict.resolved_rel_path, None);
        assert_eq!(conflict.action, PlannedItemAction::SkipExisting);
        assert_eq!(
            plan_item(&skip_plan, empty_id).action,
            PlannedItemAction::SkipExisting
        );
        assert_eq!(plan_item(&skip_plan, empty_id).mapped_rel_path, "empty.bin");
        assert_eq!(plan_item(&skip_plan, note_id).action, PlannedItemAction::Create);
        assert!(skip_plan.name_mappings.is_empty());

        // ExistingFilePolicy::RenameWithSuffix -> deterministic resolved name + mapping.
        let rename_policy = ExportPolicy {
            existing_file_policy: ExistingFilePolicy::RenameWithSuffix,
            ..ExportPolicy::default()
        };
        let rename_plan = plan_export_with_probe(
            &session,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &rename_policy,
            &probe,
            &active,
        )
        .expect("rename probe plan");
        assert!(!rename_plan.has_blocking_conflicts);
        assert_eq!(rename_plan.existing_conflicts.len(), 1);
        let conflict = &rename_plan.existing_conflicts[0];
        assert_eq!(conflict.object_id, empty_id);
        assert_eq!(conflict.original_rel_path, "empty.bin");
        assert_eq!(conflict.conflicted_rel_path, "empty.bin");
        assert_eq!(
            conflict.resolved_rel_path.as_deref(),
            Some("empty (copy-1).bin")
        );
        assert_eq!(conflict.action, PlannedItemAction::RenameExisting);
        assert_eq!(
            plan_item(&rename_plan, empty_id).action,
            PlannedItemAction::RenameExisting
        );
        assert_eq!(
            plan_item(&rename_plan, empty_id).mapped_rel_path,
            "empty (copy-1).bin"
        );
        assert_eq!(plan_item(&rename_plan, note_id).action, PlannedItemAction::Create);
        let mapping = plan_mapping(&rename_plan, empty_id).expect("rename mapping");
        assert_eq!(mapping.original_rel_path, "empty.bin");
        assert_eq!(mapping.mapped_rel_path, "empty (copy-1).bin");
        assert!(mapping.reasons.contains(&RenameReason::ExistingTargetConflict));
    });
}

// ---------------------------------------------------------------------------
// 7. R3 core boundary regressions (SEC-05 / R2-IO-03 / R2-S03-02 / S04-01)
// ---------------------------------------------------------------------------

struct R3LockInDirProbe {
    session: SessionHandle,
    locked_once: AtomicUsize,
    file_probe_calls: Arc<AtomicUsize>,
}

impl ExistingTargetProbe for R3LockInDirProbe {
    fn check_dir_readonly(&self, _target_rel_path: &str) -> Result<(), ApateError> {
        if self.locked_once.fetch_add(1, Ordering::SeqCst) == 0 {
            lock(&self.session).expect("probe-initiated lock");
        }
        Ok(())
    }

    fn exists_readonly(&self, _target_rel_path: &str) -> Result<bool, ApateError> {
        self.file_probe_calls.fetch_add(1, Ordering::SeqCst);
        Ok(false)
    }
}

struct R3BlockingDirProbe {
    gate: Arc<(Mutex<BlockGate>, Condvar)>,
    file_probe_calls: Arc<AtomicUsize>,
}

impl ExistingTargetProbe for R3BlockingDirProbe {
    fn check_dir_readonly(&self, _target_rel_path: &str) -> Result<(), ApateError> {
        let (lock, cvar) = &*self.gate;
        let mut gate = lock.lock().unwrap_or_else(|e| e.into_inner());
        gate.entered = true;
        cvar.notify_all();
        while !gate.released {
            gate = cvar.wait(gate).unwrap_or_else(|e| e.into_inner());
        }
        Ok(())
    }

    fn exists_readonly(&self, _target_rel_path: &str) -> Result<bool, ApateError> {
        self.file_probe_calls.fetch_add(1, Ordering::SeqCst);
        Ok(false)
    }
}

#[test]
fn p106_r3_sec05_plan_export_probe_lock_and_blocking_probe_nonblocking() {
    with_kdf_lock(|| {
        let fixture = basic_fixture();
        let budget = Budget::standard();
        let active = CancelToken::new();

        // A: lock() inside the first check_dir_readonly callback -> SESSION_LOCKED(16), 0 file probes.
        let session_a = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock R3 SEC-05 fixture A");
        let file_calls_a = Arc::new(AtomicUsize::new(0));
        let probe_a = R3LockInDirProbe {
            session: session_a.clone(),
            locked_once: AtomicUsize::new(0),
            file_probe_calls: file_calls_a.clone(),
        };
        let err_a = plan_export_with_probe(
            &session_a,
            &ExportSelection::All,
            &TargetFsProfile::linux(),
            &ExportPolicy::default(),
            &probe_a,
            &active,
        )
        .err_or("probe-initiated lock must reject planning");
        assert_eq!(err_a.code, ApateErrorCode::SessionLocked);
        assert_eq!(err_a.code.as_u32(), 16);
        assert_eq!(
            file_calls_a.load(Ordering::SeqCst),
            0,
            "no subsequent private filename (e.g. empty.bin) may reach the file probe"
        );
        assert!(!active.is_cancelled());
        assert!(session_a.secrets_zeroized());
        assert_eq!(session_a.state(), SessionState::Locked);

        // B: blocking check_dir_readonly + concurrent lock() returns fast, list() locked, no late plan.
        let session_b = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock R3 SEC-05 fixture B");
        let gate = Arc::new((Mutex::new(BlockGate::default()), Condvar::new()));
        let file_calls_b = Arc::new(AtomicUsize::new(0));
        let probe_b = R3BlockingDirProbe {
            gate: gate.clone(),
            file_probe_calls: file_calls_b.clone(),
        };
        let session_bg = session_b.clone();
        let cancel_bg = active.clone();
        let handle = thread::spawn(move || {
            plan_export_with_probe(
                &session_bg,
                &ExportSelection::All,
                &TargetFsProfile::linux(),
                &ExportPolicy::default(),
                &probe_b,
                &cancel_bg,
            )
        });
        if !wait_until_entered(&gate) {
            release_gate(&gate);
            let _ = handle.join();
            panic!("planning probe never entered check_dir_readonly");
        }
        let t0 = Instant::now();
        let lock_report = lock(&session_b).expect("concurrent lock during planning probe");
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "lock() must not wait on blocked planning probe; took {elapsed:?}"
        );
        assert!(!lock_report.already_locked);
        assert!(lock_report.secrets_cleared);
        assert!(session_b.secrets_zeroized());
        assert_eq!(session_b.state(), SessionState::Locked);

        let list_err = list(&session_b, &ListQuery::default(), &active).unwrap_err();
        assert_eq!(list_err.code, ApateErrorCode::SessionLocked);
        assert_eq!(list_err.code.as_u32(), 16);

        release_gate(&gate);
        let res_b = handle.join().expect("planning thread");
        let err_b = res_b.err_or("locked blocking probe must not deliver a late plan");
        assert_eq!(err_b.code, ApateErrorCode::SessionLocked);
        assert_eq!(err_b.code.as_u32(), 16);
        assert_eq!(file_calls_b.load(Ordering::SeqCst), 0);
        assert!(!active.is_cancelled());
    });
}

fn r3_counting_file_source(
    rel_path: &str,
    mime: Option<&str>,
    data: Arc<CountingDataSource>,
    thumbnail: Option<(&str, Arc<CountingDataSource>)>,
    counters: &mut Vec<Arc<CountingDataSource>>,
) -> SourceInput {
    counters.push(data.clone());
    let data_dyn: Arc<dyn ReopenableDataSource> = data;
    let thumbnail = thumbnail.map(|(thumb_mime, thumb_data)| {
        counters.push(thumb_data.clone());
        let thumb_dyn: Arc<dyn ReopenableDataSource> = thumb_data;
        ThumbnailInput {
            mime: Some(thumb_mime.to_owned()),
            data: thumb_dyn,
        }
    });
    SourceInput {
        rel_path: rel_path.to_owned(),
        kind: SourceInputKind::File {
            data: data_dyn,
            mime: mime.map(str::to_owned),
            mtime_unix_ms: None,
            capture_unix_ms: None,
            thumbnail,
        },
        entity_id: None,
    }
}

fn r3_io03_case(case: usize) -> (Vec<SourceInput>, Vec<Arc<CountingDataSource>>, u64) {
    let mut sources: Vec<SourceInput> = Vec::new();
    let mut counters: Vec<Arc<CountingDataSource>> = Vec::new();
    let expected = match case {
        0 => {
            sources.push(r3_counting_file_source(
                "single.txt",
                None,
                CountingDataSource::new(b"single".to_vec()),
                None,
                &mut counters,
            ));
            MANIFEST_MIN_CIPHERTEXT_LEN
                + (MANIFEST_ENTRY_FIXED_LEN + "single.txt".len()) as u64
        }
        1 => {
            sources.push(r3_counting_file_source(
                "a.bin",
                None,
                CountingDataSource::new(b"alpha".to_vec()),
                None,
                &mut counters,
            ));
            sources.push(r3_counting_file_source(
                "b.txt",
                Some("text/plain"),
                CountingDataSource::new(b"beta-data".to_vec()),
                None,
                &mut counters,
            ));
            MANIFEST_MIN_CIPHERTEXT_LEN
                + (MANIFEST_ENTRY_FIXED_LEN + "a.bin".len()) as u64
                + (MANIFEST_ENTRY_FIXED_LEN + "b.txt".len() + "text/plain".len()) as u64
        }
        2 => {
            sources.push(SourceInput {
                rel_path: "empty_dir".to_owned(),
                kind: SourceInputKind::Dir,
                entity_id: None,
            });
            sources.push(r3_counting_file_source(
                "photo.jpg",
                Some("image/jpeg"),
                CountingDataSource::new(b"photo".to_vec()),
                Some(("image/jpeg", CountingDataSource::new(b"thumb".to_vec()))),
                &mut counters,
            ));
            MANIFEST_MIN_CIPHERTEXT_LEN
                + (MANIFEST_ENTRY_FIXED_LEN + "empty_dir".len()) as u64
                + (MANIFEST_ENTRY_FIXED_LEN + "photo.jpg".len() + "image/jpeg".len()) as u64
                + (MANIFEST_ENTRY_FIXED_LEN + "image/jpeg".len()) as u64
        }
        _ => panic!("unknown R3 IO-03 case"),
    };
    (sources, counters, expected)
}

#[test]
fn p106_r3_io_03_plan_create_manifest_budget_zero_source_opens_and_reads() {
    let active = CancelToken::new();
    let options = low_memory_options(false);
    let appearance = AppearanceSpec::StandaloneApate;
    let caps = TargetCapabilities::default();

    for case in 0..3 {
        let (sources, counters, expected) = r3_io03_case(case);
        assert!(expected > MANIFEST_MIN_CIPHERTEXT_LEN);

        for budget_limit in [
            MANIFEST_MIN_CIPHERTEXT_LEN - 1,
            MANIFEST_MIN_CIPHERTEXT_LEN,
            expected - 1,
        ] {
            let err = plan_create(
                &sources,
                &appearance,
                &caps,
                &options,
                &Budget {
                    max_manifest_bytes: budget_limit,
                    ..Budget::standard()
                },
                &active,
            )
            .err_or("manifest budget underrun must fail before source I/O");
            assert_eq!(err.code, ApateErrorCode::ResourceLimit);
            assert_eq!(err.code.as_u32(), 6);
            if budget_limit == MANIFEST_MIN_CIPHERTEXT_LEN - 1 {
                assert_eq!(err.detail_u64, Some(MANIFEST_MIN_CIPHERTEXT_LEN));
            } else {
                assert_eq!(err.detail_u64, Some(expected));
            }
            for counter in &counters {
                assert_eq!(
                    counter.open_calls(),
                    0,
                    "case {case} budget {budget_limit} must not open sources"
                );
                assert_eq!(
                    counter.bytes_read(),
                    0,
                    "case {case} budget {budget_limit} must not read source bytes"
                );
            }
        }

        let plan = plan_create(
            &sources,
            &appearance,
            &caps,
            &options,
            &Budget {
                max_manifest_bytes: expected,
                ..Budget::standard()
            },
            &active,
        )
        .expect("exact manifest budget must plan");
        assert_eq!(plan.estimated_manifest_ciphertext_bytes, expected);
        for counter in &counters {
            assert!(
                counter.open_calls() > 0,
                "case {case} exact budget must scan source streams"
            );
        }
    }
}

struct R3ExistingSetProbe {
    existing: HashSet<String>,
}

impl ExistingTargetProbe for R3ExistingSetProbe {
    fn exists_readonly(&self, target_rel_path: &str) -> Result<bool, ApateError> {
        Ok(self.existing.contains(target_rel_path))
    }
}

#[test]
fn p106_r3_s03_02_conflict_copy_budget_and_policy_matrix() {
    with_kdf_lock(|| {
        let budget = Budget::standard();
        let active = CancelToken::new();

        let long_linux_255 = format!("{}.txt", "a".repeat(251));
        assert_eq!(long_linux_255.len(), 255);
        let linux_unicode_253 = format!("{}.txt", "汉".repeat(83));
        assert_eq!(linux_unicode_253.len(), 253);

        let win_dir_200 = "d".repeat(200);
        let win_file_39 = format!("{}.bin", "x".repeat(35));
        let win_ascii_240 = format!("{win_dir_200}/{win_file_39}");
        assert_eq!(win_ascii_240.len(), 240);

        let win_dir_148 = "e".repeat(148);
        let win_cjk = "汉".repeat(21);
        let win_emoji = "😀".repeat(6);
        let win_unicode_file = format!("{win_cjk}{win_emoji}.txt");
        assert_eq!(win_unicode_file.len(), 91);
        let win_unicode_240 = format!("{win_dir_148}/{win_unicode_file}");
        assert_eq!(win_unicode_240.len(), 240);

        let win_dir_225 = "f".repeat(225);
        let win_reserved_rel = format!("{win_dir_225}/CON.txt");
        let win_reserved_mapped = format!("{win_dir_225}/_CON.txt");
        assert_eq!(win_reserved_mapped.len(), 234);

        let win_dir_236 = "g".repeat(236);
        let win_tight_240 = format!("{win_dir_236}/a.x");
        assert_eq!(win_tight_240.len(), 240);

        let sources = vec![
            file_source(&long_linux_255, b"linux255", None),
            file_source(&linux_unicode_253, b"linux-unicode", None),
            file_source(&win_ascii_240, b"win240", None),
            file_source(&win_unicode_240, b"win-unicode", None),
            file_source(&win_reserved_rel, b"win-reserved", None),
            file_source(&win_tight_240, b"tight", None),
        ];
        let fixture = build_fixture(&sources, b"r3-s03-passphrase", false, false);
        let session = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock R3 S03 fixture");

        let linux_255_id = object_id_by_name(&session, &long_linux_255);
        let linux_unicode_id = object_id_by_name(&session, &linux_unicode_253);
        let win_ascii_id = object_id_by_name(&session, &win_file_39);
        let win_unicode_id = object_id_by_name(&session, &win_unicode_file);
        let win_reserved_id = object_id_by_name(&session, "CON.txt");
        let win_tight_id = object_id_by_name(&session, "a.x");

        let copy_policy = ExportPolicy {
            rename_policy: RenamePolicy::SanitizeAndDisambiguate,
            existing_file_policy: ExistingFilePolicy::RenameWithSuffix,
            continue_on_error: false,
        };
        let plan_with_existing = |object_id: u64,
                                  profile: &TargetFsProfile,
                                  existing: &[String]| {
            let probe = R3ExistingSetProbe {
                existing: existing.iter().cloned().collect(),
            };
            plan_export_with_probe(
                &session,
                &ExportSelection::ObjectIds(vec![object_id]),
                profile,
                &copy_policy,
                &probe,
                &active,
            )
        };

        // Linux 255 B segment: copy-1 then copy-2 stay <= 255 B, preserve extension and UTF-8.
        let plan_linux_copy1 = plan_with_existing(
            linux_255_id,
            &TargetFsProfile::linux(),
            std::slice::from_ref(&long_linux_255),
        )
        .expect("linux 255 B copy-1 plan");
        let mapped_linux_copy1 = &plan_item(&plan_linux_copy1, linux_255_id).mapped_rel_path;
        assert!(mapped_linux_copy1.len() <= 255);
        assert!(mapped_linux_copy1.ends_with(" (copy-1).txt"));
        assert_eq!(mapped_linux_copy1.chars().filter(|&c| c == 'a').count(), 242);
        let map_linux_copy1 =
            plan_mapping(&plan_linux_copy1, linux_255_id).expect("linux copy-1 mapping");
        assert_eq!(map_linux_copy1.original_rel_path, long_linux_255);
        assert!(map_linux_copy1
            .reasons
            .contains(&RenameReason::ExistingTargetConflict));
        assert!(map_linux_copy1
            .reasons
            .contains(&RenameReason::PathOrSegmentTruncated));

        let linux_copy1 = format!("{} (copy-1).txt", "a".repeat(242));
        assert_eq!(linux_copy1.len(), 255);
        let expected_linux_copy2 = format!("{} (copy-2).txt", "a".repeat(242));
        assert_eq!(expected_linux_copy2.len(), 255);
        let plan_linux_copy2 = plan_with_existing(
            linux_255_id,
            &TargetFsProfile::linux(),
            &[long_linux_255.clone(), linux_copy1],
        )
        .expect("linux 255 B copy-2 plan");
        let mapped_linux_copy2 = &plan_item(&plan_linux_copy2, linux_255_id).mapped_rel_path;
        assert!(mapped_linux_copy2.len() <= 255);
        assert_eq!(mapped_linux_copy2, &expected_linux_copy2);

        let plan_linux_unicode = plan_with_existing(
            linux_unicode_id,
            &TargetFsProfile::linux(),
            std::slice::from_ref(&linux_unicode_253),
        )
        .expect("linux unicode copy plan");
        let mapped_linux_unicode =
            &plan_item(&plan_linux_unicode, linux_unicode_id).mapped_rel_path;
        assert!(mapped_linux_unicode.len() <= 255);
        assert!(mapped_linux_unicode.ends_with(" (copy-1).txt"));
        assert_eq!(
            mapped_linux_unicode
                .chars()
                .filter(|&c| c == '汉')
                .count(),
            80
        );

        // Windows 240 B relative paths: ASCII, CJK/Emoji boundary, and reserved device name.
        let plan_win_ascii = plan_with_existing(
            win_ascii_id,
            &TargetFsProfile::windows(),
            std::slice::from_ref(&win_ascii_240),
        )
        .expect("windows 240 B ascii copy plan");
        let mapped_win_ascii = &plan_item(&plan_win_ascii, win_ascii_id).mapped_rel_path;
        assert!(mapped_win_ascii.len() <= 240);
        assert!(mapped_win_ascii.ends_with(" (copy-1).bin"));
        let win_ascii_prefix = format!("{win_dir_200}/");
        assert!(mapped_win_ascii.starts_with(&win_ascii_prefix));

        let plan_win_unicode = plan_with_existing(
            win_unicode_id,
            &TargetFsProfile::windows(),
            std::slice::from_ref(&win_unicode_240),
        )
        .expect("windows 240 B unicode copy plan");
        let mapped_win_unicode = &plan_item(&plan_win_unicode, win_unicode_id).mapped_rel_path;
        assert!(mapped_win_unicode.len() <= 240);
        assert!(mapped_win_unicode.ends_with(" (copy-1).txt"));
        let win_unicode_prefix = format!("{win_dir_148}/");
        assert!(mapped_win_unicode.starts_with(&win_unicode_prefix));
        assert_eq!(
            mapped_win_unicode
                .chars()
                .filter(|&c| c == '😀')
                .count(),
            3
        );
        assert_eq!(
            mapped_win_unicode
                .chars()
                .filter(|&c| c == '汉')
                .count(),
            21
        );

        let plan_win_reserved = plan_with_existing(
            win_reserved_id,
            &TargetFsProfile::windows(),
            std::slice::from_ref(&win_reserved_mapped),
        )
        .expect("windows reserved device copy plan");
        let mapped_win_reserved = &plan_item(&plan_win_reserved, win_reserved_id).mapped_rel_path;
        assert!(mapped_win_reserved.len() <= 240);
        assert!(mapped_win_reserved.ends_with(" (copy-1).txt"));
        let reserved_seg = mapped_win_reserved.rsplit('/').next().expect("segment");
        assert!(!is_windows_reserved_name(reserved_seg));
        let map_win_reserved =
            plan_mapping(&plan_win_reserved, win_reserved_id).expect("reserved mapping");
        assert!(map_win_reserved
            .reasons
            .contains(&RenameReason::WindowsReservedName));
        assert!(map_win_reserved
            .reasons
            .contains(&RenameReason::ExistingTargetConflict));

        // Tight budget cannot represent a copy suffix -> INVALID_PATH(15) before writing.
        let probe_tight = R3ExistingSetProbe {
            existing: HashSet::from([win_tight_240.clone()]),
        };
        let err_tight = plan_export_with_probe(
            &session,
            &ExportSelection::ObjectIds(vec![win_tight_id]),
            &TargetFsProfile::windows(),
            &copy_policy,
            &probe_tight,
            &active,
        )
        .err_or("tight windows budget must fail before writes");
        assert_eq!(err_tight.code, ApateErrorCode::InvalidPath);
        assert_eq!(err_tight.code.as_u32(), 15);

        let plan_tight = plan_export(
            &session,
            &ExportSelection::ObjectIds(vec![win_tight_id]),
            &TargetFsProfile::windows(),
            &copy_policy,
            &active,
        )
        .expect("tight preview without conflict");
        let mut sink_tight = SharedExportSink::new();
        {
            let mut state = sink_tight
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state
                .files
                .insert(win_tight_240.clone(), b"PREEXISTING".to_vec());
        }
        let err_tight_rt = export(
            &session,
            &plan_tight,
            &mut sink_tight,
            &mut NoopProgress,
            &active,
        )
        .err_or("runtime tight budget must fail before writing target file");
        assert_eq!(err_tight_rt.code, ApateErrorCode::InvalidPath);
        assert_eq!(err_tight_rt.code.as_u32(), 15);
        assert_eq!(sink_tight.begin_file_calls(), 0);
        assert_eq!(sink_tight.files().len(), 1);

        // Preview succeeds with no conflict; a same-name target appears before export.
        let reject_policy = ExportPolicy {
            rename_policy: RenamePolicy::RejectRename,
            existing_file_policy: ExistingFilePolicy::RenameWithSuffix,
            continue_on_error: false,
        };
        let plan_reject = plan_export(
            &session,
            &ExportSelection::ObjectIds(vec![linux_255_id]),
            &TargetFsProfile::linux(),
            &reject_policy,
            &active,
        )
        .expect("reject preview without conflict");
        assert!(plan_reject.name_mappings.is_empty());
        let mut sink_reject = SharedExportSink::new();
        {
            let mut state = sink_reject
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state
                .files
                .insert(long_linux_255.clone(), b"PREEXISTING".to_vec());
        }
        let err_reject = export(
            &session,
            &plan_reject,
            &mut sink_reject,
            &mut NoopProgress,
            &active,
        )
        .err_or("runtime conflict under RejectRename must fail");
        assert_eq!(err_reject.code, ApateErrorCode::InvalidPath);
        assert_eq!(err_reject.code.as_u32(), 15);
        assert_eq!(sink_reject.begin_file_calls(), 0);
        assert_eq!(sink_reject.files().len(), 1);
        assert_eq!(
            sink_reject.file(&long_linux_255).as_deref(),
            Some(b"PREEXISTING".as_slice())
        );

        let plan_allow = plan_export(
            &session,
            &ExportSelection::ObjectIds(vec![linux_255_id]),
            &TargetFsProfile::linux(),
            &copy_policy,
            &active,
        )
        .expect("deterministic rename preview without conflict");
        assert!(plan_allow.name_mappings.is_empty());
        let mut sink_allow = SharedExportSink::new();
        {
            let mut state = sink_allow
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state
                .files
                .insert(long_linux_255.clone(), b"PREEXISTING".to_vec());
        }
        let report_allow = export(
            &session,
            &plan_allow,
            &mut sink_allow,
            &mut NoopProgress,
            &active,
        )
        .expect("runtime conflict under deterministic rename must succeed");
        assert_eq!(report_allow.name_mappings.len(), 1);
        let runtime_mapping = &report_allow.name_mappings[0];
        assert_eq!(runtime_mapping.object_id, linux_255_id);
        assert_eq!(runtime_mapping.original_rel_path, long_linux_255);
        assert!(runtime_mapping.mapped_rel_path.len() <= 255);
        assert!(runtime_mapping
            .mapped_rel_path
            .ends_with(" (copy-1).txt"));
        assert!(runtime_mapping
            .reasons
            .contains(&RenameReason::ExistingTargetConflict));
        assert!(runtime_mapping
            .reasons
            .contains(&RenameReason::PathOrSegmentTruncated));
        assert_eq!(
            sink_allow.file(&long_linux_255).as_deref(),
            Some(b"PREEXISTING".as_slice())
        );
        assert_eq!(
            sink_allow
                .file(&runtime_mapping.mapped_rel_path)
                .as_deref(),
            Some(b"linux255".as_slice())
        );
        assert_eq!(report_allow.bytes_exported, 8);
    });
}

fn r3_conservative_cleanup_report() -> CleanupReport {
    CleanupReport {
        target_deleted: false,
        residual_bytes_possible: true,
        cleanup_error: Some(ApateErrorCode::Io),
    }
}

struct R3ConservativeArchiveSink {
    writes: usize,
    fail_at_write: usize,
    aborted: u32,
}

impl ArchiveTargetSink for R3ConservativeArchiveSink {
    fn write_all(&mut self, _buf: &[u8]) -> Result<(), ApateError> {
        self.writes += 1;
        if self.writes == self.fail_at_write {
            return Err(ApateError::io(
                "simulated_create_write_failure",
                "simulated temporary archive write failure",
            ));
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ApateError> {
        Ok(())
    }

    fn finish(&mut self) -> Result<Option<Arc<dyn RandomReadAt>>, ApateError> {
        Ok(None)
    }

    fn abort_and_cleanup(&mut self) -> CleanupReport {
        self.aborted += 1;
        r3_conservative_cleanup_report()
    }
}

#[derive(Clone, Default)]
struct R3ConservativeExportState {
    begin_file_calls: u32,
    write_calls: u32,
    bytes_written: u64,
    abort_calls: u32,
    commit_calls: u32,
}

struct R3ConservativeExportSink {
    state: Arc<Mutex<R3ConservativeExportState>>,
}

impl R3ConservativeExportSink {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(R3ConservativeExportState::default())),
        }
    }

    fn snapshot(&self) -> R3ConservativeExportState {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

struct R3ConservativeExportWriter {
    state: Arc<Mutex<R3ConservativeExportState>>,
}

impl ExportFileWriter for R3ConservativeExportWriter {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.write_calls += 1;
        state.bytes_written += buf.len() as u64;
        Ok(())
    }

    fn commit(self: Box<Self>) -> Result<(), ApateError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .commit_calls += 1;
        Ok(())
    }

    fn abort_and_cleanup(self: Box<Self>) -> CleanupReport {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .abort_calls += 1;
        r3_conservative_cleanup_report()
    }
}

impl ExportTargetSink for R3ConservativeExportSink {
    fn exists(&self, _target_rel_path: &str) -> Result<bool, ApateError> {
        Ok(false)
    }

    fn create_dir(&mut self, _target_rel_path: &str) -> Result<(), ApateError> {
        Ok(())
    }

    fn begin_file(
        &mut self,
        _target_rel_path: &str,
        _mtime_unix_ms: Option<i64>,
    ) -> Result<Box<dyn ExportFileWriter>, ApateError> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .begin_file_calls += 1;
        Ok(Box::new(R3ConservativeExportWriter {
            state: self.state.clone(),
        }))
    }
}

struct R3CancelOnProgress {
    token: CancelToken,
}

impl ProgressSink for R3CancelOnProgress {
    fn on_progress(&mut self, _event: ProgressEvent) {
        self.token.cancel();
    }
}

#[test]
fn p106_r3_s04_01_conservative_cleanup_report_preserved_and_display_sanitized() {
    with_kdf_lock(|| {
        let budget = Budget::standard();
        let active = CancelToken::new();
        let expected_cleanup = r3_conservative_cleanup_report();
        let sentinels = {
            let mut s = base_sentinels();
            s.push("empty.bin".to_owned());
            s.push("note.txt".to_owned());
            s.push("secret-parent-moved".to_owned());
            s
        };

        // Create: fail after header + manifest writes; abort_and_cleanup reports conservative residue.
        let sources = simple_sources();
        let create_plan = plan_create(
            &sources,
            &AppearanceSpec::StandaloneApate,
            &TargetCapabilities::default(),
            &low_memory_options(false),
            &budget,
            &active,
        )
        .expect("plan R3 S04 create");
        let mut archive_sink = R3ConservativeArchiveSink {
            writes: 0,
            fail_at_write: 3,
            aborted: 0,
        };
        let create_err = create(
            &create_plan,
            &create_creds(b"r3-s04-passphrase", false),
            &AppearanceSpec::StandaloneApate,
            &mut archive_sink,
            &mut NoopProgress,
            &active,
        )
        .err_or("create write failure must abort with cleanup report");
        assert_eq!(create_err.code, ApateErrorCode::Io);
        let create_cleanup = create_err.cleanup.clone().expect("create cleanup attached");
        assert_eq!(create_cleanup, expected_cleanup);
        assert!(!create_cleanup.target_deleted);
        assert!(create_cleanup.residual_bytes_possible);
        assert_eq!(create_cleanup.cleanup_error, Some(ApateErrorCode::Io));
        assert_eq!(archive_sink.writes, 3);
        assert_eq!(archive_sink.aborted, 1);
        assert_sanitized(&create_err, &sentinels);
        let create_display = create_err.to_string();
        assert!(create_display.contains("target_deleted=false"));
        assert!(create_display.contains("residual_bytes_possible=true"));

        // Export empty and non-empty files: cancel after temp target creation; cleanup stays conservative.
        let fixture = basic_fixture();
        let session = unlock(
            memory_source_arc(fixture.bytes.clone()),
            pass_cred(&fixture.passphrase),
            &budget,
            &active,
        )
        .expect("unlock basic fixture for R3 S04");
        let empty_id = object_id_by_name(&session, "empty.bin");
        let note_id = object_id_by_name(&session, "note.txt");

        let run_export = |object_id: u64,
                          expect_writes: u32,
                          expect_bytes: u64|
         -> R3ConservativeExportState {
            let plan = plan_export(
                &session,
                &ExportSelection::ObjectIds(vec![object_id]),
                &TargetFsProfile::linux(),
                &ExportPolicy::default(),
                &active,
            )
            .expect("plan R3 S04 export");
            let mut sink = R3ConservativeExportSink::new();
            let token = CancelToken::new();
            let mut progress = R3CancelOnProgress {
                token: token.clone(),
            };
            let err = export(&session, &plan, &mut sink, &mut progress, &token)
                .err_or("cancel after temp target creation must return Err");
            assert_eq!(err.code, ApateErrorCode::Cancelled);
            let cleanup = err.cleanup.clone().expect("export cleanup attached");
            assert_eq!(cleanup, expected_cleanup);
            assert!(!cleanup.target_deleted);
            assert!(cleanup.residual_bytes_possible);
            assert_eq!(cleanup.cleanup_error, Some(ApateErrorCode::Io));
            assert_sanitized(&err, &sentinels);
            let display = err.to_string();
            assert!(display.contains("target_deleted=false"));
            assert!(display.contains("residual_bytes_possible=true"));
            let snapshot = sink.snapshot();
            assert_eq!(snapshot.begin_file_calls, 1);
            assert_eq!(snapshot.write_calls, expect_writes);
            assert_eq!(snapshot.bytes_written, expect_bytes);
            assert_eq!(snapshot.abort_calls, 1);
            assert_eq!(snapshot.commit_calls, 0);
            snapshot
        };

        let empty_state = run_export(empty_id, 0, 0);
        assert_eq!(empty_state.abort_calls, 1);
        let note_state = run_export(note_id, 1, NOTE_CONTENT.len() as u64);
        assert_eq!(note_state.abort_calls, 1);
        lock(&session).expect("lock R3 S04 session");
    });
}
