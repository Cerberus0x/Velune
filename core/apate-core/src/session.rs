//! Unlocked session management (`SessionHandle`), non-blocking `lock()`, `list()`, `read_at()`,
//! and independent full verification (`verify_all`).
//!
//! Security hardening (`P1-06-R1-card.md` §3 item 2):
//! - `lock()` immediately revokes the session, triggers internal cancellation, and wipes
//!   `DEK`, `manifest_key`, and the entire object key LRU cache inside an independent short
//!   critical section (`secrets`) WITHOUT EVER waiting on `io_scratch`!
//! - All per-call temporary keys are wrapped in `Zeroizing`.
//! - `read_at` enforces exact validation order (`P1-06-R1-card.md` §2 item 5), checked `u64`
//!   arithmetic (`P1-05-32BIT-01`), zero-read `len == 0` (`P1-05-AEAD-01`), and zero-leakage
//!   authentication (failed reads leave caller `dst` completely untouched).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::budget::{Budget, CancelToken};
use crate::chunk::{
    chunk_cipher_offset, chunk_plain_len_and_final, object_chunk_count, open_chunk_in_place,
};
use crate::constants::*;
use crate::error::{ApateError, ApateErrorCode};
use crate::header::{PublicHeader, SafeV2PublicInfo};
use crate::io::{ProgressEvent, ProgressSink, RandomReadAt};
use crate::kdf::{derive_manifest_key, derive_object_stream_context, ObjectStreamContext};
use crate::manifest::{EntryKind, Manifest};

/// Credential supplied to `unlock` or `verify_all` (`INTERFACES.md §4.4`).
pub enum UnlockCredential {
    /// Argon2 output transferred from a terminated, single-use Web Worker.
    /// The credential slot and manifest still have to authenticate.
    #[cfg(target_arch = "wasm32")]
    WorkerDerived(Zeroizing<[u8; 32]>),
    /// Raw UTF-8 passphrase bytes (NO trimming, NO Unicode normalization).
    Passphrase(Zeroizing<Vec<u8>>),
    /// Formatted or cleaned Crockford Base32 recovery key string.
    RecoveryKey(Zeroizing<String>),
}

/// Session verification state (`SPEC.md §8`, `INTERFACES.md §4.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    UnlockedNotVerified,
    Locked,
}

/// Report returned by idempotent `lock()` (`INTERFACES.md §4.9`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockReport {
    pub already_locked: bool,
    pub secrets_cleared: bool,
}

/// Directory or file filter/kind for `list` (`INTERFACES.md §4.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirOrFile {
    Dir,
    File,
}

/// Sort order for `list` (`INTERFACES.md §4.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ListSort {
    #[default]
    ObjectIdAsc,
    NameAsc,
    CaptureTimeDesc,
    MtimeDesc,
}

/// Query parameters for `list` (`INTERFACES.md §4.5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListQuery {
    pub parent_id: Option<u64>,
    pub recursive: bool,
    pub kind_filter: Option<DirOrFile>,
    pub name_contains_utf8: Option<String>,
    pub sort_by: ListSort,
    pub offset: u32,
    pub limit: u32,
}

impl Default for ListQuery {
    fn default() -> Self {
        Self {
            parent_id: None,
            recursive: false,
            kind_filter: None,
            name_contains_utf8: None,
            sort_by: ListSort::ObjectIdAsc,
            offset: 0,
            limit: MAX_LIST_PAGE_LIMIT,
        }
    }
}

/// Thumbnail metadata mounted on a `FILE` entry in `list` (`INTERFACES.md §4.5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThumbnailRef {
    pub object_id: u64,
    pub plain_len: u64,
    pub mime: Option<String>,
}

/// Single `DIR` or `FILE` item returned by `list` (`THUMBNAIL` is never listed standalone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedEntry {
    pub object_id: u64,
    pub parent_id: u64,
    pub kind: DirOrFile,
    pub name: String,
    pub rel_path: String,
    pub mime: Option<String>,
    pub plain_len: u64,
    pub mtime_unix_ms: Option<i64>,
    pub capture_unix_ms: Option<i64>,
    pub content_sha256: Option<[u8; 32]>,
    pub thumbnail: Option<ThumbnailRef>,
}

/// Paginated response of `list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListPage {
    pub items: Vec<ListedEntry>,
    pub total_matching: u32,
    pub has_more: bool,
}

/// Verification status of `verify_all` (`INTERFACES.md §4.8`, review refinement #1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyStatus {
    VerifiedAll,
    Failed,
}

/// Object-level verification failure recorded in `VerifyAllReport` (no filenames/paths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemVerificationFailure {
    pub object_id: u64,
    pub kind: EntryKind,
    pub chunk_index: Option<u64>,
    pub error_code: ApateErrorCode,
}

/// Optional MP4 appearance note for `VerifyAllReport` (`INTERFACES.md §4.8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppearanceVerifyNote {
    pub public_media_not_cryptographically_authenticated: bool,
}

/// Full verification report returned by `verify_all` (`INTERFACES.md §4.8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyAllReport {
    pub status: VerifyStatus,
    pub files_verified_count: u32,
    pub files_total_count: u32,
    pub thumbnails_verified_count: u32,
    pub thumbnails_total_count: u32,
    pub bytes_verified: u64,
    pub first_failure: Option<ItemVerificationFailure>,
    pub appearance_note: Option<AppearanceVerifyNote>,
}

/// Bounded LRU cache of per-object stream contexts `(object_key, object_nonce_prefix)`.
struct ObjectKeyLruCache {
    capacity: usize,
    entries: VecDeque<(u64, ObjectStreamContext)>,
}

impl ObjectKeyLruCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: VecDeque::with_capacity(capacity.min(MAX_OBJECT_KEY_CACHE_ENTRIES)),
        }
    }

    fn get_or_derive(
        &mut self,
        object_id: u64,
        dek: &[u8; KEY_LEN],
        snapshot_id: &[u8; SNAPSHOT_ID_LEN],
        hkdf_counter: &AtomicU64,
    ) -> Result<ObjectStreamContext, ApateError> {
        if self.capacity == 0 {
            hkdf_counter.fetch_add(1, Ordering::Relaxed);
            return derive_object_stream_context(dek, snapshot_id, object_id);
        }

        if let Some(pos) = self.entries.iter().position(|(id, _)| *id == object_id) {
            let entry = self.entries.remove(pos).unwrap();
            let cloned = entry.1.clone();
            self.entries.push_back(entry);
            return Ok(cloned);
        }

        hkdf_counter.fetch_add(1, Ordering::Relaxed);
        let ctx = derive_object_stream_context(dek, snapshot_id, object_id)?;
        let cloned = ctx.clone();

        if self.entries.len() >= self.capacity {
            // Evict least-recently-used entry; Drop zeroizes both object_key and nonce_prefix.
            if let Some((_, mut evicted)) = self.entries.pop_front() {
                evicted.object_key.zeroize();
                evicted.nonce_prefix.zeroize();
            }
        }
        self.entries.push_back((object_id, ctx));
        Ok(cloned)
    }

    fn clear_and_zeroize(&mut self) {
        while let Some((_, mut ctx)) = self.entries.pop_front() {
            ctx.object_key.zeroize();
            ctx.nonce_prefix.zeroize();
        }
    }
}

impl Drop for ObjectKeyLruCache {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

/// Secrets and decrypted private manifest protected by an independent SHORT critical section
/// (NEVER held across I/O so `lock()` clears keys and private filenames immediately without waiting!).
struct SessionSecrets {
    dek: Zeroizing<[u8; KEY_LEN]>,
    manifest_key: Zeroizing<[u8; KEY_LEN]>,
    object_key_cache: ObjectKeyLruCache,
    manifest: Arc<Manifest>,
}

impl Drop for SessionSecrets {
    fn drop(&mut self) {
        self.dek.zeroize();
        self.manifest_key.zeroize();
        self.object_key_cache.clear_and_zeroize();
    }
}

/// Reusable bounded I/O scratch buffer (separated from `secrets` lock so `lock()` NEVER waits on I/O).
struct IoScratch {
    /// Preallocated to `header.chunk_size() + AEAD_TAG_LEN` (`P1-05-JNI-02`).
    chunk_buf: Zeroizing<Vec<u8>>,
}

impl IoScratch {
    fn new(chunk_size: u32) -> Result<Self, ApateError> {
        let cap = (chunk_size as usize)
            .checked_add(AEAD_TAG_LEN)
            .ok_or_else(|| ApateError::resource_limit("scratch_cap_overflow", "scratch capacity overflow", None))?;
        let mut v = Vec::new();
        v.try_reserve_exact(cap).map_err(|_| {
            ApateError::resource_limit(
                "scratch_alloc_failed",
                "failed to preallocate bounded chunk scratch buffer",
                Some(cap as u64),
            )
        })?;
        v.resize(cap, 0u8);
        Ok(Self {
            chunk_buf: Zeroizing::new(v),
        })
    }
}

struct SessionInner {
    locked: AtomicBool,
    session_cancel: CancelToken,
    secrets: Mutex<Option<SessionSecrets>>,
    source: Arc<dyn RandomReadAt>,
    header: PublicHeader,
    budget: Budget,
    io_scratch: Mutex<IoScratch>,
    object_hkdf_derivations: AtomicU64,
}

/// Revocable, session-bound view over the decrypted private manifest (`P1-06-SEC-05`).
///
/// Holds ONLY an internal handle to `SessionInner` (never a strong `Arc<Manifest>`).
/// Every query verifies that the session is still active and briefly locks `secrets`;
/// once `lock()` runs, every existing `ManifestView` immediately returns `SESSION_LOCKED(16)`.
///
/// Note: callers that copy strings or entries out via `get_by_id`, `rel_path`, `entries_cloned`,
/// or `list` own those copies and are responsible for clearing them when locking UI state.
#[derive(Clone)]
pub struct ManifestView {
    inner: Arc<SessionInner>,
}

impl std::fmt::Debug for ManifestView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManifestView")
            .field("locked", &self.inner.locked.load(Ordering::SeqCst))
            .finish()
    }
}

impl ManifestView {
    fn with_manifest<T>(&self, f: impl FnOnce(&Manifest) -> T) -> Result<T, ApateError> {
        if self.inner.locked.load(Ordering::SeqCst) {
            return Err(ApateError::session_locked("session_locked"));
        }
        let guard = self
            .inner
            .secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(secrets) => {
                let res = f(&secrets.manifest);
                if self.inner.locked.load(Ordering::SeqCst) {
                    return Err(ApateError::session_locked("session_locked"));
                }
                Ok(res)
            }
            None => Err(ApateError::session_locked("session_manifest_cleared")),
        }
    }

    pub fn header(&self) -> Result<crate::manifest::ManifestHeader, ApateError> {
        self.with_manifest(|m| m.header().clone())
    }

    pub fn entry_count(&self) -> Result<usize, ApateError> {
        self.with_manifest(|m| m.entries().len())
    }

    pub fn get_by_id(&self, object_id: u64) -> Result<Option<crate::manifest::ManifestEntry>, ApateError> {
        self.with_manifest(|m| m.get_by_id(object_id).cloned())
    }

    pub fn rel_path(&self, object_id: u64) -> Result<Option<String>, ApateError> {
        self.with_manifest(|m| m.rel_path(object_id).map(str::to_owned))
    }

    pub fn find_by_name(&self, name: &str) -> Result<Option<crate::manifest::ManifestEntry>, ApateError> {
        self.with_manifest(|m| {
            m.entries()
                .iter()
                .find(|e| e.kind() != EntryKind::Thumbnail && e.name() == name)
                .cloned()
        })
    }

    pub fn entries_cloned(&self) -> Result<Vec<crate::manifest::ManifestEntry>, ApateError> {
        self.with_manifest(|m| m.entries().to_vec())
    }
}

/// Revocable handle to an unlocked Safe V2 snapshot (`INTERFACES.md §4.4, §4.9`).
///
/// Cloning `SessionHandle` shares the same underlying revocable session state; calling `lock()`
/// on any clone immediately revokes all clones and zeroes session secrets.
#[derive(Clone)]
pub struct SessionHandle {
    inner: Arc<SessionInner>,
}

impl std::fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionHandle")
            .field("state", &self.state())
            .field("snapshot_id", self.inner.header.snapshot_id())
            .finish()
    }
}

impl SessionHandle {
    pub fn state(&self) -> SessionState {
        if self.is_locked() {
            SessionState::Locked
        } else {
            SessionState::UnlockedNotVerified
        }
    }

    #[inline]
    pub fn is_locked(&self) -> bool {
        self.inner.locked.load(Ordering::SeqCst)
    }

    /// Returns true if all session secrets (`DEK`, `manifest_key`, object key LRU cache)
    /// have been evicted and zeroized. Non-sensitive state query for security verification.
    pub fn secrets_zeroized(&self) -> bool {
        let guard = self
            .inner
            .secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.is_none()
    }

    /// Returns the number of per-object HKDF derivations performed in this session (for `TV-D01-05`).
    pub fn object_hkdf_derivation_count(&self) -> u64 {
        self.inner.object_hkdf_derivations.load(Ordering::Relaxed)
    }

    pub fn public_info(&self) -> SafeV2PublicInfo {
        self.inner.header.to_public_info(&self.inner.budget)
    }

    pub fn header(&self) -> &PublicHeader {
        &self.inner.header
    }

    /// Returns a session-bound revocable [`ManifestView`] (`P1-06-SEC-05`).
    ///
    /// Does NOT leak a strong `Arc<Manifest>` reference; once `lock()` runs, all existing
    /// `ManifestView` handles immediately fail with `SESSION_LOCKED(16)`.
    pub fn manifest_view(&self) -> Result<ManifestView, ApateError> {
        self.check_active()?;
        let guard = self
            .inner
            .secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            return Err(ApateError::session_locked("session_manifest_cleared"));
        }
        Ok(ManifestView {
            inner: Arc::clone(&self.inner),
        })
    }

    /// Looks up a single cloned manifest entry by `object_id`, checking session liveness first.
    pub fn get_entry(
        &self,
        object_id: u64,
    ) -> Result<Option<crate::manifest::ManifestEntry>, ApateError> {
        self.manifest_view()?.get_by_id(object_id)
    }

    /// Returns the total entry count in the manifest, checking session liveness first.
    pub fn entry_count(&self) -> Result<usize, ApateError> {
        self.manifest_view()?.entry_count()
    }

    /// Crate-private short-critical-section access to `Arc<Manifest>`.
    /// Never exposed publicly so external callers cannot keep `Manifest` alive past `lock()`.
    pub(crate) fn manifest_arc(&self) -> Result<Arc<Manifest>, ApateError> {
        self.check_active()?;
        let guard = self
            .inner
            .secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(secrets) => Ok(Arc::clone(&secrets.manifest)),
            None => Err(ApateError::session_locked("session_manifest_cleared")),
        }
    }

    #[cfg(test)]
    pub(crate) fn manifest_strong_count(&self) -> Option<usize> {
        let guard = self
            .inner
            .secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|s| Arc::strong_count(&s.manifest))
    }

    /// Validates `read_at` parameters using the exact normative check priority (`P1-06-IO-02`):
    /// cancel -> session active -> object exists & non-DIR -> THUMBNAIL budget ->
    /// offset/overflow `OUT_OF_BOUNDS(4)` -> single-read budget `RESOURCE_LIMIT(6)` ->
    /// zero-length/EOF `Ok(0)` -> bounded `to_read: usize`.
    ///
    /// Callers (such as `apate-cli`) should invoke this BEFORE allocating a read buffer so
    /// out-of-bounds checks take priority over budget checks with zero over-budget allocation.
    pub fn validate_read_at(
        &self,
        object_id: u64,
        offset: u64,
        len: u64,
        cancel: &CancelToken,
    ) -> Result<usize, ApateError> {
        let (_, _, to_read) = self.validate_read_at_meta(object_id, offset, len, cancel)?;
        Ok(to_read)
    }

    /// Extracts Copy-only object bounds `(payload_offset, plain_len, to_read)` inside a short
    /// lock so `Arc<Manifest>` is NEVER held across blocking I/O (`P1-06-SEC-05`).
    pub(crate) fn validate_read_at_meta(
        &self,
        object_id: u64,
        offset: u64,
        req_len_u64: u64,
        cancel: &CancelToken,
    ) -> Result<(u64, u64, usize), ApateError> {
        // 1. Cancel check FIRST (0 reads).
        cancel.check()?;
        // 2. Session active check.
        self.check_active()?;

        // 3. Object lookup & kind check (briefly locks secrets, copies only scalar fields!).
        let (kind, payload_offset, plain_len) = {
            let guard = self
                .inner
                .secrets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(secrets) = guard.as_ref() else {
                return Err(ApateError::session_locked("session_manifest_cleared"));
            };
            let entry = secrets.manifest.get_by_id(object_id).ok_or_else(|| {
                ApateError::out_of_bounds("unknown_object_id", "object_id does not exist in manifest")
                    .with_object_id(object_id)
            })?;
            (entry.kind(), entry.payload_offset(), entry.plain_len())
        };

        if kind == EntryKind::Dir {
            return Err(ApateError::invalid_path(
                "read_at_on_directory",
                "read_at cannot be invoked on a DIR entry",
            )
            .with_object_id(object_id));
        }

        // 4. THUMBNAIL budget check.
        if kind == EntryKind::Thumbnail && plain_len > self.budget().max_thumbnail_bytes as u64 {
            return Err(ApateError::resource_limit(
                "thumbnail_exceeds_budget",
                "thumbnail size exceeds caller max_thumbnail_bytes budget",
                Some(plain_len),
            )
            .with_object_id(object_id));
        }

        // 5. Offset / overflow out-of-bounds checks (pure u64, `P1-05-32BIT-01`) BEFORE step 6!
        if offset > plain_len || offset.checked_add(req_len_u64).is_none() {
            return Err(ApateError::out_of_bounds(
                "read_at_out_of_bounds",
                "read_at offset is beyond object length or offset + len overflows u64",
            )
            .with_object_id(object_id)
            .with_detail_u64(offset));
        }

        // 6. Single read budget check.
        if req_len_u64 > self.budget().max_single_read_at_bytes {
            return Err(ApateError::resource_limit(
                "single_read_at_exceeds_budget",
                "requested read_at buffer exceeds max_single_read_at_bytes",
                Some(req_len_u64),
            )
            .with_object_id(object_id));
        }

        // 7 & 8. Zero-length (`P1-05-AEAD-01`) or standard EOF (`offset == plain_len`).
        if req_len_u64 == 0 || offset == plain_len {
            return Ok((payload_offset, plain_len, 0));
        }

        // 9. `u64` truncation before `usize` (`P1-05-32BIT-01`).
        let remaining_u64 = plain_len - offset;
        let to_read_u64 = remaining_u64.min(req_len_u64);
        let to_read = usize::try_from(to_read_u64).map_err(|_| {
            ApateError::resource_limit(
                "read_len_exceeds_usize",
                "read length exceeds platform usize",
                Some(to_read_u64),
            )
        })?;

        Ok((payload_offset, plain_len, to_read))
    }

    pub fn budget(&self) -> &Budget {
        &self.inner.budget
    }

    pub fn source(&self) -> &Arc<dyn RandomReadAt> {
        &self.inner.source
    }

    #[inline]
    pub(crate) fn check_active(&self) -> Result<(), ApateError> {
        if self.is_locked() {
            Err(ApateError::session_locked("session_locked"))
        } else {
            Ok(())
        }
    }

    /// Short critical section: looks up or derives `(object_key, nonce_prefix)` and IMMEDIATELY
    /// releases `secrets` lock before any I/O occurs.
    pub(crate) fn get_object_stream_context(
        &self,
        object_id: u64,
    ) -> Result<ObjectStreamContext, ApateError> {
        let mut guard = self
            .inner
            .secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(secrets) = guard.as_mut() else {
            return Err(ApateError::session_locked("session_secrets_cleared"));
        };
        if self.is_locked() {
            return Err(ApateError::session_locked("session_locked"));
        }
        secrets.object_key_cache.get_or_derive(
            object_id,
            &secrets.dek,
            self.inner.header.snapshot_id(),
            &self.inner.object_hkdf_derivations,
        )
    }

    /// Reads and authenticates a single chunk into a caller-provided slice of exact length
    /// `chunk_plain_len + AEAD_TAG_LEN`, checking cancellation and session lock before AND after I/O.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_and_open_chunk(
        &self,
        ctx: &ObjectStreamContext,
        object_id: u64,
        payload_offset: u64,
        total_plain_len: u64,
        chunk_index: u64,
        chunk_plain_len: u32,
        is_final: bool,
        scratch: &mut [u8],
        cancel: &CancelToken,
    ) -> Result<usize, ApateError> {
        cancel.check()?;
        self.check_active()?;

        let cipher_offset =
            chunk_cipher_offset(payload_offset, self.inner.header.chunk_size(), chunk_index)?;
        let cipher_len = (chunk_plain_len as usize) + AEAD_TAG_LEN;
        let slice = &mut scratch[..cipher_len];

        self.inner.source.read_exact_at(cipher_offset, slice)?;

        // Re-check cancellation and session lock immediately after blocking I/O completes!
        if self.is_locked() {
            slice.zeroize();
            return Err(ApateError::session_locked("session_locked_during_io"));
        }
        if cancel.is_cancelled() {
            slice.zeroize();
            return Err(ApateError::cancelled("cancelled_during_io"));
        }

        open_chunk_in_place(
            ctx,
            &self.inner.header,
            object_id,
            chunk_index,
            is_final,
            total_plain_len,
            slice,
        )
    }

    /// Immediately revokes this session, triggers internal cancellation, and zeroes all
    /// secrets (`DEK`, `manifest_key`, object key LRU cache) WITHOUT waiting on `io_scratch`!
    pub fn lock(&self) -> Result<LockReport, ApateError> {
        let already_locked = self.inner.locked.swap(true, Ordering::SeqCst);
        self.inner.session_cancel.cancel();

        // Acquire ONLY the short secrets mutex; NEVER acquire io_scratch!
        let secrets_opt = {
            let mut guard = self
                .inner
                .secrets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        let secrets_cleared = secrets_opt.is_some();
        drop(secrets_opt); // Explicit zeroization of DEK, manifest_key, and LRU cache.

        Ok(LockReport {
            already_locked,
            secrets_cleared,
        })
    }

    /// Acquires reusable scratch buffer without blocking parallel readers (falls back to a
    /// temporary bounded `Zeroizing` chunk buffer only when `io_scratch` is contended).
    pub(crate) fn with_chunk_scratch<T, F>(&self, f: F) -> Result<T, ApateError>
    where
        F: FnOnce(&mut [u8]) -> Result<T, ApateError>,
    {
        if let Ok(mut guard) = self.inner.io_scratch.try_lock() {
            let res = f(&mut guard.chunk_buf);
            // Zeroize scratch bytes in-place WITHOUT clearing Vec length!
            guard.chunk_buf.as_mut_slice().zeroize();
            res
        } else {
            let cap = (self.inner.header.chunk_size() as usize) + AEAD_TAG_LEN;
            let mut tmp = Zeroizing::new(vec![0u8; cap]);
            f(&mut tmp)
        }
    }
}

/// Top-level idempotent `lock` function matching `INTERFACES.md §4.9`.
pub fn lock(session: &SessionHandle) -> Result<LockReport, ApateError> {
    session.lock()
}

/// Unlocks a Safe V2 standalone container (or `OffsetSliceReader` over an MP4 `uuid` payload)
/// and returns a revocable `SessionHandle` in `UnlockedNotVerified` state (`INTERFACES.md §4.4`).
pub fn unlock(
    source: Arc<dyn RandomReadAt>,
    credential: UnlockCredential,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<SessionHandle, ApateError> {
    unlock_internal(source, credential, budget, cancel, false)
}

/// Internal unlock entry supporting `missing_magic_is_corrupt` for MP4-wrapped payloads.
pub(crate) fn unlock_internal(
    source: Arc<dyn RandomReadAt>,
    credential: UnlockCredential,
    budget: &Budget,
    cancel: &CancelToken,
    missing_magic_is_corrupt: bool,
) -> Result<SessionHandle, ApateError> {
    // 1. Cancel check BEFORE any I/O (`P1-05-CANCEL-01`).
    cancel.check()?;
    if !source.can_seek() {
        return Err(ApateError::local_copy_required(
            "source_not_seekable",
            "source does not support random positioning",
        ));
    }
    budget.validate()?;

    let header = PublicHeader::parse_and_validate(
        source.as_ref(),
        budget,
        cancel,
        missing_magic_is_corrupt,
    )?;

    // 2. Pre-KDF manifest budget early check (`INTERFACES.md §4.4` step 2).
    if header.manifest_ciphertext_len() > budget.max_manifest_bytes {
        return Err(ApateError::resource_limit(
            "manifest_exceeds_budget",
            "encrypted manifest size exceeds caller budget",
            Some(header.manifest_ciphertext_len()),
        ));
    }

    cancel.check()?;

    // 3. Unwrap DEK using passphrase slot or recovery slot.
    let dek = match credential {
        #[cfg(target_arch = "wasm32")]
        UnlockCredential::WorkerDerived(raw) => header.passphrase_slot().unwrap_derived(
            header.fixed_header_body(), header.snapshot_id(), raw,
        )?,
        UnlockCredential::Passphrase(passphrase) => header.passphrase_slot().unwrap_dek(
            header.fixed_header_body(),
            header.snapshot_id(),
            &passphrase,
            budget.max_kdf_mem_kib,
        )?,
        UnlockCredential::RecoveryKey(recovery_key_str) => {
            let slot = header.recovery_slot().ok_or_else(|| {
                ApateError::auth_failed(
                    "no_recovery_slot",
                    "archive does not have a recovery key slot",
                )
            })?;
            slot.unwrap_dek(
                header.fixed_header_body(),
                header.snapshot_id(),
                &recovery_key_str,
            )?
        }
    };

    // 4. Decrypt and fully validate the manifest.
    cancel.check()?;
    let manifest_key = derive_manifest_key(&dek, header.snapshot_id())?;
    let manifest =
        Manifest::read_and_decrypt(source.as_ref(), &header, &manifest_key, budget, cancel)?;

    let io_scratch = IoScratch::new(header.chunk_size())?;
    let object_key_cache = ObjectKeyLruCache::new(budget.max_object_key_cache);

    let inner = SessionInner {
        locked: AtomicBool::new(false),
        session_cancel: CancelToken::new(),
        secrets: Mutex::new(Some(SessionSecrets {
            dek,
            manifest_key,
            object_key_cache,
            manifest: Arc::new(manifest),
        })),
        source,
        header,
        budget: budget.clone(),
        io_scratch: Mutex::new(io_scratch),
        object_hkdf_derivations: AtomicU64::new(0),
    };

    Ok(SessionHandle {
        inner: Arc::new(inner),
    })
}

/// Lists authenticated `DIR` and `FILE` entries in memory with 0 data-region I/O (`INTERFACES.md §4.5`).
pub fn list(
    session: &SessionHandle,
    query: &ListQuery,
    cancel: &CancelToken,
) -> Result<ListPage, ApateError> {
    // Entry checks: cancel first, then session active.
    cancel.check()?;
    session.check_active()?;

    if query.limit > MAX_LIST_PAGE_LIMIT {
        return Err(ApateError::invalid_argument(
            "list_limit_exceeds_max",
            "list query limit exceeds 1,000 items per page",
        )
        .with_detail_u64(query.limit as u64));
    }

    let manifest = session.manifest_arc()?;

    // Validate explicit non-zero parent_id exists and is a DIR.
    if let Some(pid) = query.parent_id {
        if pid != 0 {
            let parent = manifest.get_by_id(pid).ok_or_else(|| {
                ApateError::out_of_bounds("unknown_parent_id", "specified parent_id does not exist")
                    .with_object_id(pid)
            })?;
            if parent.kind() != EntryKind::Dir {
                return Err(ApateError::invalid_path(
                    "parent_id_not_dir",
                    "specified parent_id is not a directory",
                )
                .with_object_id(pid));
            }
        }
    }

    let mut matched: Vec<ListedEntry> = Vec::new();
    for (idx, entry) in manifest.entries().iter().enumerate() {
        if idx % 4096 == 0 {
            cancel.check()?;
            session.check_active()?;
        }

        // THUMBNAIL is never listed standalone (`INTERFACES.md §4.5`).
        let kind = match entry.kind() {
            EntryKind::Dir => DirOrFile::Dir,
            EntryKind::File => DirOrFile::File,
            EntryKind::Thumbnail => continue,
        };

        if let Some(filter_kind) = query.kind_filter {
            if kind != filter_kind {
                continue;
            }
        }

        // Scope check: parent_id + recursive.
        let in_scope = match (query.parent_id, query.recursive) {
            (None, true) => true,
            (None, false) => entry.parent_id() == 0,
            (Some(0), true) => true,
            (Some(0), false) => entry.parent_id() == 0,
            (Some(pid), false) => entry.parent_id() == pid,
            (Some(pid), true) => is_descendant_of(&manifest, entry.parent_id(), pid),
        };
        if !in_scope {
            continue;
        }

        if let Some(ref needle) = query.name_contains_utf8 {
            if !entry.name().contains(needle.as_str()) {
                continue;
            }
        }

        let thumbnail = if kind == DirOrFile::File && entry.thumbnail_object_id() != 0 {
            manifest.get_by_id(entry.thumbnail_object_id()).map(|t| ThumbnailRef {
                object_id: t.object_id(),
                plain_len: t.plain_len(),
                mime: t.mime().map(str::to_owned),
            })
        } else {
            None
        };

        matched.push(ListedEntry {
            object_id: entry.object_id(),
            parent_id: entry.parent_id(),
            kind,
            name: entry.name().to_owned(),
            rel_path: manifest.rel_path_by_index(idx).to_owned(),
            mime: entry.mime().map(str::to_owned),
            plain_len: entry.plain_len(),
            mtime_unix_ms: entry.mtime_unix_ms(),
            capture_unix_ms: entry.capture_unix_ms(),
            content_sha256: if kind == DirOrFile::File {
                Some(*entry.content_sha256())
            } else {
                None
            },
            thumbnail,
        });
    }
    // Release `Arc<Manifest>` before sorting/pagination (`P1-06-SEC-05`).
    drop(manifest);

    // Zeroize any staged private names if session was locked or cancelled before publishing!
    let zeroize_listed = |entries: &mut Vec<ListedEntry>| {
        for e in entries.iter_mut() {
            e.name.zeroize();
            e.rel_path.zeroize();
            if let Some(ref mut m) = e.mime {
                m.zeroize();
            }
            if let Some(ref mut t) = e.thumbnail {
                if let Some(ref mut tm) = t.mime {
                    tm.zeroize();
                }
            }
        }
        entries.clear();
    };
    if let Err(err) = session.check_active().and_then(|_| cancel.check()) {
        zeroize_listed(&mut matched);
        return Err(err);
    }

    match query.sort_by {
        ListSort::ObjectIdAsc => {
            matched.sort_by_key(|e| e.object_id);
        }
        ListSort::NameAsc => {
            matched.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.object_id.cmp(&b.object_id)));
        }
        ListSort::CaptureTimeDesc => {
            matched.sort_by(|a, b| {
                cmp_opt_time_desc(a.capture_unix_ms, b.capture_unix_ms)
                    .then_with(|| a.object_id.cmp(&b.object_id))
            });
        }
        ListSort::MtimeDesc => {
            matched.sort_by(|a, b| {
                cmp_opt_time_desc(a.mtime_unix_ms, b.mtime_unix_ms)
                    .then_with(|| a.object_id.cmp(&b.object_id))
            });
        }
    }

    // Final release boundary check before delivering private directory entries (`P1-06-SEC-05`).
    if let Err(err) = session.check_active().and_then(|_| cancel.check()) {
        zeroize_listed(&mut matched);
        return Err(err);
    }

    let total_matching = matched.len() as u32;
    let start = (query.offset as usize).min(matched.len());
    let end = start.saturating_add(query.limit as usize).min(matched.len());
    let has_more = end < matched.len();
    let items: Vec<ListedEntry> = matched.drain(start..end).collect();
    // Wipe unreturned entries outside the requested page.
    zeroize_listed(&mut matched);

    Ok(ListPage {
        items,
        total_matching,
        has_more,
    })
}

fn cmp_opt_time_desc(a: Option<i64>, b: Option<i64>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(ta), Some(tb)) => tb.cmp(&ta),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

fn is_descendant_of(manifest: &Manifest, mut parent_id: u64, ancestor_id: u64) -> bool {
    while parent_id != 0 {
        if parent_id == ancestor_id {
            return true;
        }
        match manifest.get_by_id(parent_id) {
            Some(p) => parent_id = p.parent_id(),
            None => return false,
        }
    }
    false
}

/// Authenticated range read over a `FILE` or `THUMBNAIL` object (`INTERFACES.md §4.6`).
///
/// Strict validation order (`P1-06-R1-card.md` §2 item 5):
/// 1. `CancelToken` -> `CANCELLED(5)` (0 reads)
/// 2. Session active -> `SESSION_LOCKED(16)` (0 reads)
/// 3. Object exists (`OUT_OF_BOUNDS(4)`) and is not `DIR` (`INVALID_PATH(15)`)
/// 4. `THUMBNAIL` budget (`RESOURCE_LIMIT(6)`)
/// 5. Offset / `offset + len` overflow (`OUT_OF_BOUNDS(4)`)
/// 6. Single read budget (`RESOURCE_LIMIT(6)`)
/// 7. `dst.is_empty()` -> `Ok(0)` with 0 underlying reads (`P1-05-AEAD-01`)
/// 8. `offset == plain_len` -> `Ok(0)` with 0 underlying reads (EOF)
/// 9. Checked `u64` truncation before `usize` conversion (`P1-05-32BIT-01`)
/// 10. Per-chunk AEAD authentication; zero-leakage (on ANY error, `dst` is untouched).
pub fn read_at(
    session: &SessionHandle,
    object_id: u64,
    offset: u64,
    dst: &mut [u8],
    cancel: &CancelToken,
) -> Result<usize, ApateError> {
    // Steps 1–9 unified with `validate_read_at` (`P1-06-IO-02`, `P1-06-SEC-05`).
    // Notice `Arc<Manifest>` is NOT held across I/O!
    let (payload_offset, plain_len, to_read) =
        session.validate_read_at_meta(object_id, offset, dst.len() as u64, cancel)?;
    if to_read == 0 {
        return Ok(0);
    }

    let to_read_u64 = to_read as u64;
    let chunk_size = session.header().chunk_size();
    let chunk_size_u64 = chunk_size as u64;
    let total_chunks = object_chunk_count(plain_len, chunk_size)?;
    let first_chunk = offset / chunk_size_u64;
    let end_offset_inclusive = offset + to_read_u64 - 1;
    let last_chunk = end_offset_inclusive / chunk_size_u64;

    // Fetch or derive per-object stream context in short critical section (releases secrets lock before I/O!).
    let ctx = session.get_object_stream_context(object_id)?;

    if first_chunk == last_chunk {
        // Fast single-chunk path: 0 extra heap allocations, copy into `dst` ONLY after AEAD passes.
        let (chunk_plain_len, is_final) =
            chunk_plain_len_and_final(plain_len, chunk_size, first_chunk, total_chunks)?;
        let in_chunk_start = usize::try_from(offset % chunk_size_u64).map_err(|_| {
            ApateError::out_of_bounds("in_chunk_offset_overflow", "in-chunk offset overflow")
        })?;

        session.with_chunk_scratch(|scratch| {
            let dec_len = session.read_and_open_chunk(
                &ctx,
                object_id,
                payload_offset,
                plain_len,
                first_chunk,
                chunk_plain_len,
                is_final,
                scratch,
                cancel,
            )?;
            let slice_end = in_chunk_start + to_read;
            if slice_end > dec_len {
                return Err(ApateError::corrupt(
                    "chunk_slice_mismatch",
                    "decrypted chunk shorter than expected",
                ));
            }
            session.check_active()?;
            cancel.check()?;
            dst[..to_read].copy_from_slice(&scratch[in_chunk_start..slice_end]);
            Ok(to_read)
        })
    } else {
        // Multi-chunk path: stage into Zeroizing buffer so `dst` stays 100% untouched on ANY chunk failure.
        let mut staged = Zeroizing::new(Vec::new());
        staged.try_reserve_exact(to_read).map_err(|_| {
            ApateError::resource_limit(
                "read_at_stage_alloc_failed",
                "failed to allocate staging buffer for multi-chunk read",
                Some(to_read_u64),
            )
        })?;
        staged.resize(to_read, 0u8);

        let mut written = 0usize;
        session.with_chunk_scratch(|scratch| {
            for ci in first_chunk..=last_chunk {
                let (chunk_plain_len, is_final) =
                    chunk_plain_len_and_final(plain_len, chunk_size, ci, total_chunks)?;
                let dec_len = session.read_and_open_chunk(
                    &ctx,
                    object_id,
                    payload_offset,
                    plain_len,
                    ci,
                    chunk_plain_len,
                    is_final,
                    scratch,
                    cancel,
                )?;

                let start_in_chunk = if ci == first_chunk {
                    usize::try_from(offset % chunk_size_u64).unwrap_or(0)
                } else {
                    0
                };
                let copy_len = (dec_len - start_in_chunk).min(to_read - written);
                staged[written..written + copy_len]
                    .copy_from_slice(&scratch[start_in_chunk..start_in_chunk + copy_len]);
                written += copy_len;
            }
            Ok(())
        })?;

        debug_assert_eq!(written, to_read);
        session.check_active()?;
        cancel.check()?;
        dst[..to_read].copy_from_slice(&staged);
        Ok(to_read)
    }
}

/// Performs an independent, full, uncached verification of an archive (`SPEC.md §8`,
/// `INTERFACES.md §4.8`, review refinement #1).
///
/// - Container-level/operational failures (cancel, unseekable, bad budget, header/slot/manifest
///   errors, wrong credentials, I/O errors) return `Err(ApateError)`.
/// - Object-level AEAD authentication or `content_sha256` failures stop immediately on the
///   first failing `FILE` or `THUMBNAIL` and return `Ok(VerifyAllReport { status: Failed, first_failure: Some(...), ... })`.
/// - Reports `VerifyStatus::VerifiedAll` ONLY when EVERY `FILE` and EVERY `THUMBNAIL`
///   (including empty files' 16-byte `is_final = 1` final blocks) passes AEAD and `content_sha256`.
pub fn verify_all(
    source: Arc<dyn RandomReadAt>,
    credential: UnlockCredential,
    budget: &Budget,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<VerifyAllReport, ApateError> {
    verify_all_with_note(source, credential, budget, None, progress, cancel, false)
}

/// Full verification with optional MP4 appearance note (`INTERFACES.md §4.8`).
pub fn verify_all_with_note(
    source: Arc<dyn RandomReadAt>,
    credential: UnlockCredential,
    budget: &Budget,
    appearance_note: Option<AppearanceVerifyNote>,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
    missing_magic_is_corrupt: bool,
) -> Result<VerifyAllReport, ApateError> {
    cancel.check()?;
    let session = unlock_internal(source, credential, budget, cancel, missing_magic_is_corrupt)?;
    let report = verify_unlocked_fresh(&session, appearance_note, progress, cancel);
    let _ = session.lock();
    report
}

/// Authenticate all entries of an existing session, including empty files and thumbnails.
/// Intended for read-only adapters. Do not reuse this for post-write verification.
pub fn verify_session(session: &SessionHandle, cancel: &CancelToken) -> Result<(), ApateError> {
    verify_session_with_progress(session, &mut crate::io::NoopProgress, cancel)
}

/// Same independent readback with byte counts for an interactive client.
pub fn verify_session_with_progress(
    session: &SessionHandle,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<(), ApateError> {
    cancel.check()?;
    session.check_active()?;
    // A selected file can change after it is opened. Authenticate the current
    // prefix again without retaining a passphrase or holding secrets across I/O.
    let source = session.source().as_ref();
    let header = PublicHeader::parse_and_validate(source, session.budget(), cancel, false)?;
    if header.header_sha256() != session.header().header_sha256() {
        return Err(ApateError::source_changed("header_changed", "source changed", None));
    }
    let key = {
        let secrets = session.inner.secrets.lock().unwrap_or_else(|e| e.into_inner());
        secrets.as_ref().ok_or_else(|| ApateError::session_locked("closed"))?.manifest_key.clone()
    };
    let fresh = Manifest::read_and_decrypt(source, &header, &key, session.budget(), cancel)?;
    drop(key);
    {
        let previous = session.manifest_arc()?;
        if fresh.header() != previous.header() || fresh.entries() != previous.entries() {
            return Err(ApateError::source_changed("directory_changed", "source changed", None));
        }
    }
    drop(fresh);
    let result = verify_unlocked_fresh(session, None, progress, cancel)?;
    if result.status == VerifyStatus::VerifiedAll {
        return Ok(());
    }
    Err(ApateError::corrupt("item_verification", "an archive item did not verify"))
}

/// Internal full traversal over all `FILE` and `THUMBNAIL` objects without reusing any read cache.
pub(crate) fn verify_unlocked_fresh(
    session: &SessionHandle,
    appearance_note: Option<AppearanceVerifyNote>,
    progress: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<VerifyAllReport, ApateError> {
    cancel.check()?;
    session.check_active()?;

    // Snapshot Copy-only verification targets so `Arc<Manifest>` is not held across I/O.
    let verify_targets: Vec<(u64, EntryKind, u64, u64, [u8; 32])> = {
        let manifest = session.manifest_arc()?;
        manifest
            .entries()
            .iter()
            .filter(|e| e.kind() != EntryKind::Dir)
            .map(|e| {
                (
                    e.object_id(),
                    e.kind(),
                    e.payload_offset(),
                    e.plain_len(),
                    *e.content_sha256(),
                )
            })
            .collect()
    };
    let chunk_size = session.header().chunk_size();

    let mut files_total_count: u32 = 0;
    let mut thumbnails_total_count: u32 = 0;
    let mut bytes_total: u64 = 0;
    for &(_, kind, _, plain_len, _) in &verify_targets {
        match kind {
            EntryKind::File => {
                files_total_count = files_total_count.saturating_add(1);
                bytes_total = bytes_total.saturating_add(plain_len);
            }
            EntryKind::Thumbnail => {
                thumbnails_total_count = thumbnails_total_count.saturating_add(1);
                bytes_total = bytes_total.saturating_add(plain_len);
            }
            EntryKind::Dir => {}
        }
    }

    let items_total = files_total_count.saturating_add(thumbnails_total_count);
    let mut files_verified_count: u32 = 0;
    let mut thumbnails_verified_count: u32 = 0;
    let mut bytes_verified: u64 = 0;

    let scratch_len = (chunk_size as usize) + AEAD_TAG_LEN;
    let mut scratch = Zeroizing::new(vec![0u8; scratch_len]);

    for (object_id, kind, payload_offset, plain_len, expected_sha256) in verify_targets {
        cancel.check()?;
        session.check_active()?;

        let total_chunks = object_chunk_count(plain_len, chunk_size)?;
        let ctx = session.get_object_stream_context(object_id)?;
        let mut hasher = Sha256::new();

        for ci in 0..total_chunks {
            cancel.check()?;
            session.check_active()?;

            let (chunk_plain_len, is_final) =
                chunk_plain_len_and_final(plain_len, chunk_size, ci, total_chunks)?;
            let read_res = session.read_and_open_chunk(
                &ctx,
                object_id,
                payload_offset,
                plain_len,
                ci,
                chunk_plain_len,
                is_final,
                &mut scratch,
                cancel,
            );

            match read_res {
                Ok(n) => {
                    hasher.update(&scratch[..n]);
                    scratch[..n + AEAD_TAG_LEN].zeroize();
                    bytes_verified = bytes_verified.saturating_add(n as u64);
                    progress.on_progress(ProgressEvent {
                        bytes_done: bytes_verified,
                        bytes_total,
                        items_done: files_verified_count.saturating_add(thumbnails_verified_count),
                        items_total,
                        current_object_id: Some(object_id),
                    });
                    cancel.check()?;
                    session.check_active()?;
                }
                Err(err) => {
                    // Operational errors propagate as Err; object-level AEAD / Corrupt failures
                    // stop immediately and return Ok(VerifyAllReport { status: Failed, ... }).
                    match err.code {
                        ApateErrorCode::AuthFailed | ApateErrorCode::Corrupt => {
                            return Ok(VerifyAllReport {
                                status: VerifyStatus::Failed,
                                files_verified_count,
                                files_total_count,
                                thumbnails_verified_count,
                                thumbnails_total_count,
                                bytes_verified,
                                first_failure: Some(ItemVerificationFailure {
                                    object_id,
                                    kind,
                                    chunk_index: Some(ci),
                                    error_code: err.code,
                                }),
                                appearance_note,
                            });
                        }
                        _ => return Err(err),
                    }
                }
            }
        }

        // Verify content_sha256 AFTER authenticating all chunks (including empty-file 16 B final block!).
        let digest: [u8; 32] = hasher.finalize().into();
        if !bool::from(digest.ct_eq(&expected_sha256)) {
            return Ok(VerifyAllReport {
                status: VerifyStatus::Failed,
                files_verified_count,
                files_total_count,
                thumbnails_verified_count,
                thumbnails_total_count,
                bytes_verified,
                first_failure: Some(ItemVerificationFailure {
                    object_id,
                    kind,
                    chunk_index: None,
                    error_code: ApateErrorCode::Corrupt,
                }),
                appearance_note,
            });
        }

        match kind {
            EntryKind::File => files_verified_count = files_verified_count.saturating_add(1),
            EntryKind::Thumbnail => {
                thumbnails_verified_count = thumbnails_verified_count.saturating_add(1)
            }
            EntryKind::Dir => {}
        }
    }

    progress.on_progress(ProgressEvent {
        bytes_done: bytes_verified,
        bytes_total,
        items_done: items_total,
        items_total,
        current_object_id: None,
    });
    cancel.check()?;
    session.check_active()?;

    Ok(VerifyAllReport {
        status: VerifyStatus::VerifiedAll,
        files_verified_count,
        files_total_count,
        thumbnails_verified_count,
        thumbnails_total_count,
        bytes_verified,
        first_failure: None,
        appearance_note,
    })
}
