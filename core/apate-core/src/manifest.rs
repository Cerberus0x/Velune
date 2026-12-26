//! Encrypted Manifest Region and deterministic LE binary manifest codec (`SPEC.md §6`).
//!
//! Enforces:
//! - Anti-OOM check `(manifest_plain.len() - 48) >= entry_count * 104` BEFORE allocating entry Vec.
//! - Capability/version checks (`UNSUPPORTED`) prioritized over structural checks (`CORRUPT`).
//! - Strict MIME validation (`type/subtype` single `/`, both non-empty, `[a-z0-9/\-.+]`, `DIR` = 0).
//! - Tree acyclicity, depth `<= 64` (and `<= budget.max_dir_depth`), relpath `<= 4_096 B`,
//!   illegal path segment rejection, sibling duplicate rejection, 1:1 thumbnail bidirectional binding,
//!   and exact gapless/non-overlapping payload region partitioning.

use std::collections::{HashMap, HashSet};

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::budget::{Budget, CancelToken};
use crate::chunk::object_encoded_len;
use crate::constants::*;
use crate::error::ApateError;
use crate::header::PublicHeader;
use crate::io::RandomReadAt;

/// Entry type in manifest (`SPEC.md §6.2.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EntryKind {
    Dir = ENTRY_KIND_DIR,
    File = ENTRY_KIND_FILE,
    Thumbnail = ENTRY_KIND_THUMBNAIL,
}

impl EntryKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Dir => "DIR",
            Self::File => "FILE",
            Self::Thumbnail => "THUMBNAIL",
        }
    }
}

/// Validates a single path segment `name_utf8` (`SPEC.md §6.3` rule 3).
pub fn validate_entry_name(name: &str) -> Result<(), ApateError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENTRY_NAME_BYTES {
        return Err(ApateError::corrupt(
            "invalid_entry_name_len",
            "entry name length must be 1..=255 UTF-8 bytes",
        ));
    }
    if name == "." || name == ".." {
        return Err(ApateError::corrupt(
            "dot_entry_name",
            "entry name must not be '.' or '..'",
        ));
    }
    for &b in bytes {
        if b == 0x00 || b == b'/' || b == b'\\' || b <= 0x1F || b == 0x7F {
            return Err(ApateError::corrupt(
                "illegal_entry_name_char",
                "entry name contains forbidden separator or control character",
            ));
        }
    }
    Ok(())
}

/// Validates `mime_utf8` per `SPEC.md §6.2.2` and review refinement #3:
/// - Single `'/'` separating non-empty `type` and non-empty `subtype`.
/// - Allowed byte set: `a..=z`, `0..=9`, `'/'`, `'-'`, `'.'`, `'+'`.
pub fn is_valid_mime_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_MIME_BYTES {
        return false;
    }
    let mut slash_pos: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        let ok = matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'.' | b'+');
        if !ok {
            return false;
        }
        if b == b'/' {
            if slash_pos.is_some() {
                return false; // More than one '/'
            }
            slash_pos = Some(idx);
        }
    }
    match slash_pos {
        Some(pos) => pos > 0 && pos + 1 < bytes.len(),
        None => false,
    }
}

/// Validated `ManifestHeader` (`P1-05-IO-01`: private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestHeader {
    created_unix_ms: i64,
    entry_count: u32,
    payload_region_offset: u64,
    payload_region_len: u64,
    archive_total_len: u64,
}

impl ManifestHeader {
    pub fn created_unix_ms(&self) -> i64 {
        self.created_unix_ms
    }

    pub fn entry_count(&self) -> u32 {
        self.entry_count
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
}

/// Validated `ManifestEntry` (`P1-05-IO-01`: private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    object_id: u64,
    parent_id: u64,
    kind: EntryKind,
    entry_flags: u8,
    plain_len: u64,
    payload_offset: u64,
    payload_encoded_len: u64,
    thumbnail_object_id: u64,
    mtime_unix_ms: i64,
    capture_unix_ms: i64,
    content_sha256: [u8; 32],
    name_utf8: String,
    mime_utf8: String,
}

impl ManifestEntry {
    pub fn object_id(&self) -> u64 {
        self.object_id
    }
    pub fn parent_id(&self) -> u64 {
        self.parent_id
    }
    pub fn kind(&self) -> EntryKind {
        self.kind
    }
    pub fn entry_flags(&self) -> u8 {
        self.entry_flags
    }
    pub fn plain_len(&self) -> u64 {
        self.plain_len
    }
    pub fn payload_offset(&self) -> u64 {
        self.payload_offset
    }
    pub fn payload_encoded_len(&self) -> u64 {
        self.payload_encoded_len
    }
    pub fn thumbnail_object_id(&self) -> u64 {
        self.thumbnail_object_id
    }
    pub fn mtime_unix_ms(&self) -> Option<i64> {
        if (self.entry_flags & ENTRY_FLAG_HAS_MTIME) != 0 {
            Some(self.mtime_unix_ms)
        } else {
            None
        }
    }
    pub fn capture_unix_ms(&self) -> Option<i64> {
        if (self.entry_flags & ENTRY_FLAG_HAS_CAPTURE_TIME) != 0 {
            Some(self.capture_unix_ms)
        } else {
            None
        }
    }
    pub fn content_sha256(&self) -> &[u8; 32] {
        &self.content_sha256
    }
    pub fn name(&self) -> &str {
        &self.name_utf8
    }
    pub fn mime(&self) -> Option<&str> {
        if self.mime_utf8.is_empty() {
            None
        } else {
            Some(&self.mime_utf8)
        }
    }

    pub(crate) fn encoded_byte_len(&self) -> usize {
        MANIFEST_ENTRY_FIXED_LEN + self.name_utf8.len() + self.mime_utf8.len()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_checked(
        object_id: u64,
        parent_id: u64,
        kind: EntryKind,
        plain_len: u64,
        payload_offset: u64,
        payload_encoded_len: u64,
        thumbnail_object_id: u64,
        mtime_unix_ms: Option<i64>,
        capture_unix_ms: Option<i64>,
        content_sha256: [u8; 32],
        name_utf8: String,
        mime_utf8: String,
    ) -> Self {
        let mut entry_flags = 0u8;
        let raw_mtime = match mtime_unix_ms {
            Some(v) => {
                entry_flags |= ENTRY_FLAG_HAS_MTIME;
                v
            }
            None => 0,
        };
        let raw_capture = match capture_unix_ms {
            Some(v) => {
                entry_flags |= ENTRY_FLAG_HAS_CAPTURE_TIME;
                v
            }
            None => 0,
        };
        Self {
            object_id,
            parent_id,
            kind,
            entry_flags,
            plain_len,
            payload_offset,
            payload_encoded_len,
            thumbnail_object_id,
            mtime_unix_ms: raw_mtime,
            capture_unix_ms: raw_capture,
            content_sha256,
            name_utf8,
            mime_utf8,
        }
    }

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.object_id.to_le_bytes());
        out.extend_from_slice(&self.parent_id.to_le_bytes());
        out.push(self.kind.as_u8());
        out.push(self.entry_flags);
        out.extend_from_slice(&(self.name_utf8.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.mime_utf8.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // entry_reserved
        out.extend_from_slice(&self.plain_len.to_le_bytes());
        out.extend_from_slice(&self.payload_offset.to_le_bytes());
        out.extend_from_slice(&self.payload_encoded_len.to_le_bytes());
        out.extend_from_slice(&self.thumbnail_object_id.to_le_bytes());
        out.extend_from_slice(&self.mtime_unix_ms.to_le_bytes());
        out.extend_from_slice(&self.capture_unix_ms.to_le_bytes());
        out.extend_from_slice(&self.content_sha256);
        out.extend_from_slice(self.name_utf8.as_bytes());
        out.extend_from_slice(self.mime_utf8.as_bytes());
    }
}

/// Complete validated in-memory manifest with fast lookup indexes.
#[derive(Debug, Clone)]
pub struct Manifest {
    header: ManifestHeader,
    entries: Vec<ManifestEntry>,
    id_to_index: HashMap<u64, usize>,
    rel_paths: Vec<String>,
    depths: Vec<u16>,
}

impl Drop for Manifest {
    fn drop(&mut self) {
        // Zeroize private filenames, MIME strings, and canonical relative paths before freeing.
        for entry in &mut self.entries {
            entry.name_utf8.zeroize();
            entry.mime_utf8.zeroize();
            entry.content_sha256.zeroize();
        }
        for path in &mut self.rel_paths {
            path.zeroize();
        }
    }
}

impl Manifest {
    pub fn header(&self) -> &ManifestHeader {
        &self.header
    }

    pub fn entries(&self) -> &[ManifestEntry] {
        &self.entries
    }

    pub fn get_by_id(&self, object_id: u64) -> Option<&ManifestEntry> {
        self.id_to_index.get(&object_id).map(|&idx| &self.entries[idx])
    }

    pub fn index_of(&self, object_id: u64) -> Option<usize> {
        self.id_to_index.get(&object_id).copied()
    }

    pub fn rel_path_by_index(&self, idx: usize) -> &str {
        &self.rel_paths[idx]
    }

    pub fn depth_by_index(&self, idx: usize) -> u16 {
        self.depths[idx]
    }

    pub fn rel_path(&self, object_id: u64) -> Option<&str> {
        self.id_to_index
            .get(&object_id)
            .map(|&idx| self.rel_paths[idx].as_str())
    }

    /// Reads, decrypts, parses, and validates the encrypted manifest from `source`.
    pub(crate) fn read_and_decrypt(
        source: &dyn RandomReadAt,
        public_header: &PublicHeader,
        manifest_key: &[u8; KEY_LEN],
        budget: &Budget,
        cancel: &CancelToken,
    ) -> Result<Self, ApateError> {
        cancel.check()?;

        let ct_len = public_header.manifest_ciphertext_len();
        if ct_len > budget.max_manifest_bytes {
            return Err(ApateError::resource_limit(
                "manifest_exceeds_budget",
                "encrypted manifest size exceeds caller budget",
                Some(ct_len),
            ));
        }
        if !(MANIFEST_MIN_CIPHERTEXT_LEN..=MAX_MANIFEST_CIPHERTEXT_BYTES).contains(&ct_len) {
            return Err(ApateError::corrupt(
                "invalid_manifest_ciphertext_len",
                "manifest ciphertext length outside normative bounds",
            ));
        }

        let ct_len_usize = usize::try_from(ct_len).map_err(|_| {
            ApateError::resource_limit(
                "manifest_exceeds_usize",
                "manifest size exceeds platform address space",
                Some(ct_len),
            )
        })?;

        let mut buf: Vec<u8> = Vec::new();
        buf.try_reserve_exact(ct_len_usize).map_err(|_| {
            ApateError::resource_limit(
                "manifest_alloc_failed",
                "failed to allocate buffer for manifest",
                Some(ct_len),
            )
        })?;
        buf.resize(ct_len_usize, 0u8);
        let mut buf = Zeroizing::new(buf);

        source.read_exact_at(public_header.manifest_offset(), &mut buf)?;
        cancel.check()?;

        let nonce = &buf[0..AEAD_NONCE_LEN];
        if nonce.iter().all(|&b| b == 0) {
            return Err(ApateError::corrupt(
                "zero_manifest_nonce",
                "manifest nonce must not be all-zero",
            ));
        }

        let aad = build_manifest_aad(public_header.header_sha256(), ct_len);
        let cipher = XChaCha20Poly1305::new(manifest_key.into());

        let plain_end = ct_len_usize - AEAD_TAG_LEN;
        let mut tag_bytes = [0u8; AEAD_TAG_LEN];
        tag_bytes.copy_from_slice(&buf[plain_end..ct_len_usize]);
        let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
        nonce_bytes.copy_from_slice(&buf[0..AEAD_NONCE_LEN]);

        if cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(&nonce_bytes),
                &aad,
                &mut buf[AEAD_NONCE_LEN..plain_end],
                Tag::from_slice(&tag_bytes),
            )
            .is_err()
        {
            return Err(ApateError::auth_failed(
                "manifest_auth_failed",
                "encrypted manifest AEAD authentication failed",
            ));
        }

        Self::parse_and_validate(
            &buf[AEAD_NONCE_LEN..plain_end],
            public_header,
            budget,
            cancel,
        )
    }

    /// Parses and validates manifest plaintext bytes strictly following `SPEC.md §6.2–§6.3`.
    pub fn parse_and_validate(
        plain: &[u8],
        public_header: &PublicHeader,
        budget: &Budget,
        cancel: &CancelToken,
    ) -> Result<Self, ApateError> {
        cancel.check()?;

        if plain.len() < MANIFEST_HEADER_LEN {
            return Err(ApateError::corrupt(
                "manifest_header_truncated",
                "decrypted manifest is shorter than 48-byte ManifestHeader",
            ));
        }

        if plain[0..4] != MANIFEST_MAGIC {
            return Err(ApateError::corrupt(
                "invalid_manifest_magic",
                "manifest magic bytes do not match APMF",
            ));
        }

        // Priority check: version & flags (`UNSUPPORTED`) before structure (`CORRUPT`).
        let manifest_version = u16::from_le_bytes([plain[4], plain[5]]);
        if manifest_version != MANIFEST_VERSION {
            return Err(ApateError::unsupported(
                "unsupported_manifest_version",
                "manifest version is not supported",
            ));
        }
        let manifest_flags = u16::from_le_bytes([plain[6], plain[7]]);
        if manifest_flags != 0 {
            return Err(ApateError::unsupported(
                "unsupported_manifest_flags",
                "manifest flags are nonzero",
            ));
        }

        let created_unix_ms = i64::from_le_bytes(plain[8..16].try_into().unwrap());
        let entry_count = u32::from_le_bytes(plain[16..20].try_into().unwrap());
        let reserved_0 = u32::from_le_bytes(plain[20..24].try_into().unwrap());
        let payload_region_offset = u64::from_le_bytes(plain[24..32].try_into().unwrap());
        let payload_region_len = u64::from_le_bytes(plain[32..40].try_into().unwrap());
        let archive_total_len = u64::from_le_bytes(plain[40..48].try_into().unwrap());

        if entry_count > MAX_MANIFEST_ENTRIES {
            return Err(ApateError::corrupt(
                "entry_count_exceeds_hard_cap",
                "manifest entry_count exceeds 1,000,000 normative ceiling",
            ));
        }
        if entry_count > budget.max_manifest_entries {
            return Err(ApateError::resource_limit(
                "entry_count_exceeds_budget",
                "manifest entry_count exceeds caller budget",
                Some(entry_count as u64),
            ));
        }

        // Anti-OOM check BEFORE any entry Vec allocation (`SPEC.md §6.3` step 0, review #2 & #6).
        let body_len_u64 = (plain.len() - MANIFEST_HEADER_LEN) as u64;
        let min_required_bytes = (entry_count as u64)
            .checked_mul(MANIFEST_ENTRY_FIXED_LEN as u64)
            .ok_or_else(|| {
                ApateError::corrupt(
                    "manifest_entry_bytes_overflow",
                    "manifest minimum body byte calculation overflowed",
                )
            })?;
        if body_len_u64 < min_required_bytes {
            return Err(ApateError::corrupt(
                "manifest_anti_oom_truncated",
                "manifest plaintext too short to hold declared entry_count",
            ));
        }

        if reserved_0 != 0 {
            return Err(ApateError::corrupt(
                "manifest_nonzero_reserved0",
                "manifest header reserved_0 must be 0",
            ));
        }
        if payload_region_offset != public_header.payload_region_offset()
            || payload_region_len != public_header.payload_region_len()
            || archive_total_len != public_header.archive_total_len()
        {
            return Err(ApateError::corrupt(
                "manifest_region_header_mismatch",
                "manifest header region bounds do not match public header",
            ));
        }

        let entry_count_usize = usize::try_from(entry_count).map_err(|_| {
            ApateError::resource_limit(
                "entry_count_exceeds_usize",
                "entry_count exceeds platform usize",
                Some(entry_count as u64),
            )
        })?;
        let mut entries: Vec<ManifestEntry> = Vec::new();
        entries.try_reserve_exact(entry_count_usize).map_err(|_| {
            ApateError::resource_limit(
                "manifest_entries_alloc_failed",
                "failed to allocate manifest entries vector",
                Some(entry_count as u64),
            )
        })?;

        let mut cursor = MANIFEST_HEADER_LEN;
        let mut prev_object_id: u64 = 0;

        for idx in 0..entry_count_usize {
            if idx % 4096 == 0 {
                cancel.check()?;
            }
            if plain.len() - cursor < MANIFEST_ENTRY_FIXED_LEN {
                return Err(ApateError::corrupt(
                    "manifest_entry_truncated",
                    "manifest entry fixed fields truncated",
                ));
            }
            let e = &plain[cursor..cursor + MANIFEST_ENTRY_FIXED_LEN];
            cursor += MANIFEST_ENTRY_FIXED_LEN;

            let object_id = u64::from_le_bytes(e[0..8].try_into().unwrap());
            let parent_id = u64::from_le_bytes(e[8..16].try_into().unwrap());
            let kind_raw = e[16];
            let entry_flags = e[17];
            let name_len = u16::from_le_bytes([e[18], e[19]]) as usize;
            let mime_len = u16::from_le_bytes([e[20], e[21]]) as usize;
            let entry_reserved = u16::from_le_bytes([e[22], e[23]]);
            let plain_len = u64::from_le_bytes(e[24..32].try_into().unwrap());
            let payload_offset = u64::from_le_bytes(e[32..40].try_into().unwrap());
            let payload_encoded_len = u64::from_le_bytes(e[40..48].try_into().unwrap());
            let thumbnail_object_id = u64::from_le_bytes(e[48..56].try_into().unwrap());
            let mtime_unix_ms = i64::from_le_bytes(e[56..64].try_into().unwrap());
            let capture_unix_ms = i64::from_le_bytes(e[64..72].try_into().unwrap());
            let mut content_sha256 = [0u8; 32];
            content_sha256.copy_from_slice(&e[72..104]);

            // Capability checks BEFORE structure checks (`SPEC.md §6.3`).
            let kind = match kind_raw {
                ENTRY_KIND_DIR => EntryKind::Dir,
                ENTRY_KIND_FILE => EntryKind::File,
                ENTRY_KIND_THUMBNAIL => EntryKind::Thumbnail,
                0 => {
                    return Err(ApateError::corrupt(
                        "entry_kind_zero",
                        "manifest entry kind cannot be 0",
                    ))
                }
                _ => {
                    return Err(ApateError::unsupported(
                        "unsupported_entry_kind",
                        "unsupported manifest entry kind",
                    ))
                }
            };
            if (entry_flags & !ENTRY_FLAGS_SUPPORTED_MASK) != 0 {
                return Err(ApateError::unsupported(
                    "unsupported_entry_flags",
                    "manifest entry has unsupported flag bits set",
                ));
            }

            if object_id == 0 || object_id <= prev_object_id {
                return Err(ApateError::corrupt(
                    "entry_object_id_not_strictly_increasing",
                    "manifest object_id must be >= 1 and strictly increasing",
                ));
            }
            prev_object_id = object_id;

            if entry_reserved != 0 {
                return Err(ApateError::corrupt(
                    "entry_nonzero_reserved",
                    "manifest entry_reserved must be 0",
                ));
            }
            if (entry_flags & ENTRY_FLAG_HAS_MTIME) == 0 && mtime_unix_ms != 0 {
                return Err(ApateError::corrupt(
                    "entry_nonzero_unset_mtime",
                    "mtime_unix_ms must be 0 when HAS_MTIME flag is clear",
                ));
            }
            if (entry_flags & ENTRY_FLAG_HAS_CAPTURE_TIME) == 0 && capture_unix_ms != 0 {
                return Err(ApateError::corrupt(
                    "entry_nonzero_unset_capture_time",
                    "capture_unix_ms must be 0 when HAS_CAPTURE_TIME flag is clear",
                ));
            }

            // Variable-length name & mime slicing.
            let var_len = name_len
                .checked_add(mime_len)
                .ok_or_else(|| ApateError::corrupt("entry_var_len_overflow", "entry length overflow"))?;
            if plain.len() - cursor < var_len {
                return Err(ApateError::corrupt(
                    "manifest_entry_var_truncated",
                    "manifest entry variable fields truncated",
                ));
            }
            let name_bytes = &plain[cursor..cursor + name_len];
            cursor += name_len;
            let mime_bytes = &plain[cursor..cursor + mime_len];
            cursor += mime_len;

            // Per-kind field invariants (`SPEC.md §6.2.2`).
            match kind {
                EntryKind::Dir => {
                    if name_len == 0
                        || name_len > MAX_ENTRY_NAME_BYTES
                        || mime_len != 0
                        || plain_len != 0
                        || payload_offset != 0
                        || payload_encoded_len != 0
                        || thumbnail_object_id != 0
                        || content_sha256 != [0u8; 32]
                    {
                        return Err(ApateError::corrupt(
                            "invalid_dir_entry_fields",
                            "DIR manifest entry violates field invariants",
                        )
                        .with_object_id(object_id));
                    }
                }
                EntryKind::File => {
                    if name_len == 0 || name_len > MAX_ENTRY_NAME_BYTES || mime_len > MAX_MIME_BYTES
                    {
                        return Err(ApateError::corrupt(
                            "invalid_file_name_or_mime_len",
                            "FILE manifest entry name or mime length out of bounds",
                        )
                        .with_object_id(object_id));
                    }
                    let expected_enc = object_encoded_len(plain_len, public_header.chunk_size())?;
                    if payload_encoded_len != expected_enc {
                        return Err(ApateError::corrupt(
                            "file_encoded_len_mismatch",
                            "FILE payload_encoded_len does not match plain_len and chunk_size",
                        )
                        .with_object_id(object_id));
                    }
                    // Note per review refinement #2: empty file content_sha256 is verified AFTER
                    // authenticating the 16-byte final block during export / verify_all.
                }
                EntryKind::Thumbnail => {
                    if name_len != 0
                        || mime_len > MAX_MIME_BYTES
                        || plain_len == 0
                        || plain_len > MAX_THUMBNAIL_BYTES as u64
                        || thumbnail_object_id != 0
                    {
                        return Err(ApateError::corrupt(
                            "invalid_thumbnail_entry_fields",
                            "THUMBNAIL manifest entry violates field invariants",
                        )
                        .with_object_id(object_id));
                    }
                    let expected_enc = object_encoded_len(plain_len, public_header.chunk_size())?;
                    if payload_encoded_len != expected_enc {
                        return Err(ApateError::corrupt(
                            "thumbnail_encoded_len_mismatch",
                            "THUMBNAIL payload_encoded_len does not match plain_len and chunk_size",
                        )
                        .with_object_id(object_id));
                    }
                }
            }

            let name_utf8 = if kind == EntryKind::Thumbnail {
                String::new()
            } else {
                let s = std::str::from_utf8(name_bytes).map_err(|_| {
                    ApateError::corrupt("entry_name_invalid_utf8", "entry name is not valid UTF-8")
                        .with_object_id(object_id)
                })?;
                validate_entry_name(s).map_err(|e| e.with_object_id(object_id))?;
                s.to_owned()
            };

            let mime_utf8 = if mime_bytes.is_empty() {
                String::new()
            } else {
                if !is_valid_mime_bytes(mime_bytes) {
                    return Err(ApateError::corrupt(
                        "entry_invalid_mime",
                        "entry mime_utf8 violates strict lowercase type/subtype rules",
                    )
                    .with_object_id(object_id));
                }
                // Safe because is_valid_mime_bytes guarantees pure ASCII.
                std::str::from_utf8(mime_bytes).unwrap().to_owned()
            };

            entries.push(ManifestEntry {
                object_id,
                parent_id,
                kind,
                entry_flags,
                plain_len,
                payload_offset,
                payload_encoded_len,
                thumbnail_object_id,
                mtime_unix_ms,
                capture_unix_ms,
                content_sha256,
                name_utf8,
                mime_utf8,
            });
        }

        // Rule 1: Zero trailing bytes.
        if cursor != plain.len() {
            return Err(ApateError::corrupt(
                "manifest_trailing_bytes",
                "manifest contains unexpected trailing bytes after last entry",
            ));
        }

        let header = ManifestHeader {
            created_unix_ms,
            entry_count,
            payload_region_offset,
            payload_region_len,
            archive_total_len,
        };

        Self::validate_graph_and_layout(header, entries, public_header, budget, cancel)
    }

    fn validate_graph_and_layout(
        header: ManifestHeader,
        entries: Vec<ManifestEntry>,
        public_header: &PublicHeader,
        budget: &Budget,
        cancel: &CancelToken,
    ) -> Result<Self, ApateError> {
        let mut id_to_index = HashMap::with_capacity(entries.len());
        for (idx, entry) in entries.iter().enumerate() {
            id_to_index.insert(entry.object_id, idx);
        }

        // Rule 2: Parent references & strict 1:1 thumbnail bidirectional binding.
        for entry in &entries {
            match entry.kind {
                EntryKind::Dir | EntryKind::File => {
                    if entry.parent_id != 0 {
                        if entry.parent_id == entry.object_id {
                            return Err(ApateError::corrupt(
                                "entry_self_parent",
                                "entry parent_id references itself",
                            )
                            .with_object_id(entry.object_id));
                        }
                        let parent_idx = id_to_index.get(&entry.parent_id).copied().ok_or_else(|| {
                            ApateError::corrupt(
                                "missing_parent_dir",
                                "entry parent_id references non-existent entry",
                            )
                            .with_object_id(entry.object_id)
                        })?;
                        if entries[parent_idx].kind != EntryKind::Dir {
                            return Err(ApateError::corrupt(
                                "parent_not_dir",
                                "DIR/FILE parent_id must reference a DIR entry",
                            )
                            .with_object_id(entry.object_id));
                        }
                    }
                    if entry.kind == EntryKind::File && entry.thumbnail_object_id != 0 {
                        let thumb_idx = id_to_index
                            .get(&entry.thumbnail_object_id)
                            .copied()
                            .ok_or_else(|| {
                                ApateError::corrupt(
                                    "dangling_thumbnail_ref",
                                    "FILE thumbnail_object_id references non-existent entry",
                                )
                                .with_object_id(entry.object_id)
                            })?;
                        let thumb = &entries[thumb_idx];
                        if thumb.kind != EntryKind::Thumbnail || thumb.parent_id != entry.object_id
                        {
                            return Err(ApateError::corrupt(
                                "thumbnail_binding_mismatch",
                                "FILE and THUMBNAIL bidirectional references do not match",
                            )
                            .with_object_id(entry.object_id));
                        }
                    }
                }
                EntryKind::Thumbnail => {
                    if entry.parent_id == 0 {
                        return Err(ApateError::corrupt(
                            "orphan_thumbnail",
                            "THUMBNAIL must have non-zero FILE parent_id",
                        )
                        .with_object_id(entry.object_id));
                    }
                    let file_idx = id_to_index.get(&entry.parent_id).copied().ok_or_else(|| {
                        ApateError::corrupt(
                            "orphan_thumbnail_missing_file",
                            "THUMBNAIL parent_id references non-existent entry",
                        )
                        .with_object_id(entry.object_id)
                    })?;
                    let file = &entries[file_idx];
                    if file.kind != EntryKind::File || file.thumbnail_object_id != entry.object_id {
                        return Err(ApateError::corrupt(
                            "thumbnail_parent_binding_mismatch",
                            "THUMBNAIL parent FILE does not point back to this THUMBNAIL",
                        )
                        .with_object_id(entry.object_id));
                    }
                }
            }
        }

        // Rule 2 & 3: Acyclicity, depth <= 64 (and <= budget.max_dir_depth), rel_path <= 4096 B.
        // Use iterative 3-state traversal to avoid call-stack overflow on deep/cyclic graphs.
        // state: 0 = unvisited, 1 = visiting, 2 = visited
        let n = entries.len();
        let mut state = vec![0u8; n];
        let mut depths = vec![0u16; n];
        let mut rel_path_lens = vec![0usize; n];
        let mut max_depth_seen: u16 = 0;

        for start in 0..n {
            if start % 4096 == 0 {
                cancel.check()?;
            }
            if entries[start].kind == EntryKind::Thumbnail || state[start] == 2 {
                continue;
            }
            let mut chain: Vec<usize> = Vec::new();
            let mut cur = start;
            loop {
                if state[cur] == 1 {
                    return Err(ApateError::corrupt(
                        "directory_cycle_detected",
                        "manifest directory tree contains a cycle",
                    )
                    .with_object_id(entries[cur].object_id));
                }
                if state[cur] == 2 {
                    break;
                }
                state[cur] = 1;
                chain.push(cur);
                let pid = entries[cur].parent_id;
                if pid == 0 {
                    break;
                }
                cur = id_to_index[&pid];
            }

            // Unwind chain from ancestor down to start.
            while let Some(idx) = chain.pop() {
                let pid = entries[idx].parent_id;
                let (d, path_len) = if pid == 0 {
                    (1u16, entries[idx].name_utf8.len())
                } else {
                    let p_idx = id_to_index[&pid];
                    let pd = depths[p_idx];
                    let pl = rel_path_lens[p_idx];
                    let next_d = pd.checked_add(1).ok_or_else(|| {
                        ApateError::corrupt("dir_depth_overflow", "directory depth overflow")
                    })?;
                    let next_len = pl
                        .checked_add(1)
                        .and_then(|v| v.checked_add(entries[idx].name_utf8.len()))
                        .ok_or_else(|| {
                            ApateError::corrupt("rel_path_len_overflow", "relative path length overflow")
                        })?;
                    (next_d, next_len)
                };
                if d > MAX_DIR_DEPTH {
                    return Err(ApateError::corrupt(
                        "dir_depth_exceeds_hard_cap",
                        "directory depth exceeds normative maximum of 64",
                    )
                    .with_object_id(entries[idx].object_id));
                }
                if path_len > MAX_REL_PATH_BYTES {
                    return Err(ApateError::corrupt(
                        "rel_path_exceeds_hard_cap",
                        "canonical relative path exceeds 4,096 UTF-8 bytes",
                    )
                    .with_object_id(entries[idx].object_id));
                }
                depths[idx] = d;
                rel_path_lens[idx] = path_len;
                if d > max_depth_seen {
                    max_depth_seen = d;
                }
                state[idx] = 2;
            }
        }

        // Enforce caller's budget.max_dir_depth AFTER cycle & hard-cap (>64) checks (`SPEC.md §6.3`).
        if max_depth_seen > budget.max_dir_depth {
            return Err(ApateError::resource_limit(
                "dir_depth_exceeds_budget",
                "archive directory depth exceeds caller budget",
                Some(max_depth_seen as u64),
            ));
        }

        // Build canonical relative paths (memoized by depth order).
        let mut rel_paths = vec![String::new(); n];
        let mut order: Vec<usize> = (0..n)
            .filter(|&i| entries[i].kind != EntryKind::Thumbnail)
            .collect();
        order.sort_by_key(|&i| depths[i]);
        for idx in order {
            let pid = entries[idx].parent_id;
            if pid == 0 {
                rel_paths[idx] = entries[idx].name_utf8.clone();
            } else {
                let p_idx = id_to_index[&pid];
                let mut s = String::with_capacity(rel_path_lens[idx]);
                s.push_str(&rel_paths[p_idx]);
                s.push('/');
                s.push_str(&entries[idx].name_utf8);
                rel_paths[idx] = s;
            }
        }

        // Rule 3: No duplicate raw UTF-8 names under the same parent_id.
        let mut sibling_names: HashSet<(u64, &[u8])> = HashSet::with_capacity(entries.len());
        for entry in &entries {
            if entry.kind == EntryKind::Thumbnail {
                continue;
            }
            if !sibling_names.insert((entry.parent_id, entry.name_utf8.as_bytes())) {
                return Err(ApateError::corrupt(
                    "duplicate_sibling_name",
                    "duplicate raw UTF-8 entry name under the same parent directory",
                )
                .with_object_id(entry.object_id));
            }
        }

        // Rule 5: Strict gapless, non-overlapping partition of the payload region.
        let mut spans: Vec<(u64, u64, u64)> = Vec::new(); // (offset, encoded_len, object_id)
        for entry in &entries {
            if matches!(entry.kind, EntryKind::File | EntryKind::Thumbnail) {
                spans.push((
                    entry.payload_offset,
                    entry.payload_encoded_len,
                    entry.object_id,
                ));
            }
        }

        if spans.is_empty() {
            if public_header.payload_region_len() != 0 {
                return Err(ApateError::corrupt(
                    "unreferenced_payload_region",
                    "payload_region_len must be 0 when archive has no data objects",
                ));
            }
        } else {
            spans.sort_unstable_by_key(|&(off, len, id)| (off, len, id));
            let mut expected = public_header.payload_region_offset();
            let region_end = public_header
                .payload_region_offset()
                .checked_add(public_header.payload_region_len())
                .ok_or_else(|| {
                    ApateError::corrupt("payload_region_end_overflow", "payload region end overflow")
                })?;

            for (off, enc_len, oid) in spans {
                if off != expected {
                    return Err(ApateError::corrupt(
                        if off < expected {
                            "payload_region_overlap"
                        } else {
                            "payload_region_gap"
                        },
                        "payload object spans overlap or leave unreferenced gaps",
                    )
                    .with_object_id(oid));
                }
                expected = off.checked_add(enc_len).ok_or_else(|| {
                    ApateError::corrupt("payload_span_overflow", "payload span end overflow")
                        .with_object_id(oid)
                })?;
            }
            if expected != region_end {
                return Err(ApateError::corrupt(
                    "payload_region_trailing_unreferenced",
                    "payload objects do not cover entire payload region",
                ));
            }
        }

        Ok(Self {
            header,
            entries,
            id_to_index,
            rel_paths,
            depths,
        })
    }
}

/// Builds the fixed 64-byte `manifest_aad` (`SPEC.md §6.1`).
pub(crate) fn build_manifest_aad(
    header_sha256: &[u8; 32],
    manifest_ciphertext_len: u64,
) -> [u8; MANIFEST_AAD_LEN] {
    let mut aad = [0u8; MANIFEST_AAD_LEN];
    debug_assert_eq!(DOMAIN_AAD_MANIFEST.len(), 24);
    aad[0..24].copy_from_slice(DOMAIN_AAD_MANIFEST);
    aad[24..56].copy_from_slice(header_sha256);
    aad[56..64].copy_from_slice(&manifest_ciphertext_len.to_le_bytes());
    aad
}

/// Encodes deterministic LE manifest plaintext (`ManifestHeader` + `ManifestEntry` list).
pub(crate) fn encode_manifest_plain(
    created_unix_ms: i64,
    payload_region_offset: u64,
    payload_region_len: u64,
    archive_total_len: u64,
    entries: &[ManifestEntry],
) -> Zeroizing<Vec<u8>> {
    let total_len: usize = MANIFEST_HEADER_LEN
        + entries.iter().map(|e| e.encoded_byte_len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&MANIFEST_MAGIC);
    out.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // manifest_flags
    out.extend_from_slice(&created_unix_ms.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved_0
    out.extend_from_slice(&payload_region_offset.to_le_bytes());
    out.extend_from_slice(&payload_region_len.to_le_bytes());
    out.extend_from_slice(&archive_total_len.to_le_bytes());
    for entry in entries {
        entry.encode_into(&mut out);
    }
    debug_assert_eq!(out.len(), total_len);
    Zeroizing::new(out)
}

/// Seals manifest plaintext into `manifest_nonce (24) || ciphertext (N) || tag (16)`.
pub(crate) fn seal_manifest_envelope(
    manifest_key: &[u8; KEY_LEN],
    manifest_nonce: &[u8; AEAD_NONCE_LEN],
    header_sha256: &[u8; 32],
    mut manifest_plain: Zeroizing<Vec<u8>>,
) -> Result<Vec<u8>, ApateError> {
    let ct_len = (AEAD_NONCE_LEN + manifest_plain.len() + AEAD_TAG_LEN) as u64;
    let aad = build_manifest_aad(header_sha256, ct_len);
    let cipher = XChaCha20Poly1305::new(manifest_key.into());
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(manifest_nonce), &aad, &mut manifest_plain)
        .map_err(|_| ApateError::io("manifest_seal_failed", "failed to encrypt manifest"))?;

    let mut envelope = Vec::with_capacity(ct_len as usize);
    envelope.extend_from_slice(manifest_nonce);
    envelope.extend_from_slice(&manifest_plain);
    envelope.extend_from_slice(tag.as_slice());
    Ok(envelope)
}
