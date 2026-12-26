//! Streaming bounded MP4 top-level box scanner, cover validator, and container dispatcher
//! (`SPEC.md §9.1–§9.3`, `INTERFACES.md §4.1`, `P1-05-MP4-01`, `P1-05-32BIT-01`, `P1-05-CANCEL-01`).

use std::sync::Arc;

use apate_core::constants::{FIXED_HEADER_LEN, SAFE_V2_MAGIC};
use apate_core::{
    inspect, probe_legacy_v1_structure, ApateError, BorrowedRandomReadAt, Budget, CancelToken,
    InspectMode, InspectResult, OffsetSliceReader, PublicHeader, RandomReadAt, V1Confidence,
};

use crate::APATE_V2_CANDIDATE_UUID;

/// Result of scanning top-level ISO BMFF boxes in a seekable source (`SPEC.md §9.2–§9.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mp4ScanOutcome {
    /// Input is shorter than 8 bytes or bytes `[4..8]` are not `b"ftyp"`.
    NotMp4,
    /// Exactly one Apate Safe V2 candidate `uuid` box matched and ALL top-level boxes from
    /// offset 0 through EOF are structurally complete (no duplicates, no trailing truncation/OOB).
    ApatePayload {
        box_offset: u64,
        box_len: u64,
        payload_offset: u64,
        payload_len: u64,
        used_largesize: bool,
        mp4_box_count: u32,
    },
    /// Valid complete MP4 container (`ftyp` + complete top-level framing through EOF) with
    /// zero matching Apate UUID boxes (third-party `uuid` boxes such as XMP are ignored).
    ///
    /// Only returned in `InspectMode::Auto`; in `InspectMode::SafeV2Only`, `scan_mp4_top_level`
    /// returns `Err(ApateErrorCode::NoApatePayload)` directly.
    NoApatePayload {
        mp4_box_count: u32,
        legacy_v1_structure_hint: bool,
    },
    /// ONLY returned in `InspectMode::Auto` when the file started with `ftyp`, zero Apate UUID
    /// boxes were matched, and a top-level box frame became truncated/malformed before EOF
    /// (typical of a Legacy V1 MP4 mask with reversed tail + 4-byte `M`).
    ///
    /// Callers may explicitly invoke read-only Legacy V1 probing; the core never silently restores.
    TruncatedTailNoApatePayload {
        valid_boxes_before_break: u32,
        break_offset: u64,
    },
}

/// Validation metadata for a public cover MP4 approved for Safe V2 wrapping (`SPEC.md §9.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverMp4Validation {
    pub file_len: u64,
    pub mp4_box_count: u32,
}

/// Detected container morphology returned by [`open_apate_payload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerKind {
    Standalone,
    Mp4Uuid {
        box_offset: u64,
        box_len: u64,
        payload_offset: u64,
        payload_len: u64,
        used_largesize: bool,
        mp4_box_count: u32,
    },
}

/// Opened Safe V2 payload source isolated from any outer MP4 container via `OffsetSliceReader`.
pub struct OpenedApateContainer {
    pub payload_source: Arc<dyn RandomReadAt>,
    pub container_kind: ContainerKind,
}

impl OpenedApateContainer {
    #[inline]
    pub fn is_mp4_wrapped(&self) -> bool {
        matches!(self.container_kind, ContainerKind::Mp4Uuid { .. })
    }

    #[inline]
    pub fn container_type_str(&self) -> &'static str {
        match self.container_kind {
            ContainerKind::Standalone => "standalone",
            ContainerKind::Mp4Uuid { .. } => "mp4_uuid",
        }
    }
}

#[derive(Clone, Copy)]
struct MatchedApateBox {
    box_offset: u64,
    box_len: u64,
    payload_offset: u64,
    payload_len: u64,
    used_largesize: bool,
}

/// Streaming, O(1)-memory MP4 top-level box scanner (`SPEC.md §9.1–§9.3`, `P1-05-MP4-01`).
///
/// Guarantees:
/// - Checks `CancelToken` on entry BEFORE any underlying read (`P1-05-CANCEL-01`: 0 reads).
/// - Rejects non-seekable sources with `LOCAL_COPY_REQUIRED(10)` and invalid budgets with `INVALID_ARGUMENT(17)`.
/// - Reads only 8–32 B box headers and jumps by checked `u64` arithmetic (`P1-05-32BIT-01`); never buffers `mdat`.
/// - Enforces `budget.max_mp4_top_level_boxes` (default `65_536`, hard cap `262_144`) -> `RESOURCE_LIMIT(6)` without V1 fallback.
/// - Scans through EOF even after finding an Apate UUID box to reject duplicates (`CORRUPT(2)`) and trailing truncation (`CORRUPT(2)`).
/// - Rejects Apate UUID boxes with `size == 0`, OOB/truncated boundaries, or duplicate occurrences with `CORRUPT(2)` in ALL modes (zero V1 fallback).
pub fn scan_mp4_top_level(
    source: &dyn RandomReadAt,
    mode: InspectMode,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<Mp4ScanOutcome, ApateError> {
    // Entry first check: CancelToken -> 0 underlying reads (`P1-05-CANCEL-01`).
    cancel.check()?;
    if !source.can_seek() {
        return Err(ApateError::local_copy_required(
            "source_not_seekable",
            "source does not support random positioning",
        ));
    }
    budget.validate()?;

    if mode == InspectMode::LegacyV1Only {
        return Ok(Mp4ScanOutcome::NotMp4);
    }

    let file_len = source.len();
    if file_len < 8 {
        return Ok(Mp4ScanOutcome::NotMp4);
    }

    let mut first_hdr = [0u8; 8];
    source.read_exact_at(0, &mut first_hdr)?;
    if &first_hdr[4..8] != b"ftyp" {
        return Ok(Mp4ScanOutcome::NotMp4);
    }

    let mut offset: u64 = 0;
    let mut box_count: u32 = 0;
    let mut matched: Option<MatchedApateBox> = None;

    let fail_malformed = |matched: Option<MatchedApateBox>,
                          mode: InspectMode,
                          valid_boxes_before_break: u32,
                          break_offset: u64,
                          reason: &'static str,
                          msg: &'static str|
     -> Result<Mp4ScanOutcome, ApateError> {
        if matched.is_some() || mode == InspectMode::SafeV2Only {
            Err(ApateError::corrupt(reason, msg))
        } else {
            Ok(Mp4ScanOutcome::TruncatedTailNoApatePayload {
                valid_boxes_before_break,
                break_offset,
            })
        }
    };

    while offset < file_len {
        cancel.check()?;

        box_count = box_count.saturating_add(1);
        if box_count > budget.max_mp4_top_level_boxes {
            return Err(ApateError::resource_limit(
                "mp4_box_count_exceeds_budget",
                "MP4 top-level box count exceeds budget",
                Some(box_count as u64),
            ));
        }

        let rem = file_len - offset;
        let valid_so_far = box_count - 1;
        if rem < 8 {
            return fail_malformed(
                matched,
                mode,
                valid_so_far,
                offset,
                "mp4_truncated_box_header",
                "MP4 top-level box header is truncated (< 8 bytes remaining)",
            );
        }

        let hdr = if offset == 0 {
            first_hdr
        } else {
            let mut buf = [0u8; 8];
            source.read_exact_at(offset, &mut buf)?;
            buf
        };

        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let box_type = &hdr[4..8];

        let (header_len, effective_size, used_largesize) = match size32 {
            0 => {
                // Extend-to-EOF box (`SPEC.md §9.1`).
                if box_type == b"uuid" {
                    if rem < 24 {
                        return fail_malformed(
                            matched,
                            mode,
                            valid_so_far,
                            offset,
                            "mp4_malformed_uuid_box",
                            "MP4 uuid box with size == 0 has fewer than 24 bytes remaining",
                        );
                    }
                    let mut ut = [0u8; 16];
                    source.read_exact_at(offset + 8, &mut ut)?;
                    if ut == APATE_V2_CANDIDATE_UUID {
                        return Err(ApateError::corrupt(
                            "mp4_apate_uuid_size_zero",
                            "Apate Safe V2 uuid box must not declare size == 0",
                        ));
                    }
                }
                if box_count == 1 && rem < 16 {
                    return fail_malformed(
                        matched,
                        mode,
                        valid_so_far,
                        offset,
                        "mp4_ftyp_too_small",
                        "MP4 ftyp box is smaller than minimum 16 bytes",
                    );
                }
                // Non-Apate `size == 0` legally extends to EOF and terminates top-level scanning.
                break;
            }
            1 => {
                if rem < 16 {
                    return fail_malformed(
                        matched,
                        mode,
                        valid_so_far,
                        offset,
                        "mp4_truncated_largesize",
                        "MP4 64-bit box header is truncated (< 16 bytes remaining)",
                    );
                }
                let mut large_buf = [0u8; 8];
                source.read_exact_at(offset + 8, &mut large_buf)?;
                let largesize = u64::from_be_bytes(large_buf);
                if largesize < 16 {
                    return fail_malformed(
                        matched,
                        mode,
                        valid_so_far,
                        offset,
                        "mp4_invalid_largesize",
                        "MP4 64-bit largesize is smaller than 16 bytes",
                    );
                }
                (16u64, largesize, true)
            }
            2..=7 => {
                return fail_malformed(
                    matched,
                    mode,
                    valid_so_far,
                    offset,
                    "mp4_malformed_box_size",
                    "MP4 top-level box size is in invalid range 2..=7",
                );
            }
            _ => (8u64, size32 as u64, false),
        };

        // For `uuid` boxes, verify minimum header+usertype length BEFORE bounds check,
        // and if bounds are out-of-range while usertype is readable, peek usertype so a
        // truncated/OOB Apate UUID box ALWAYS returns CORRUPT(2) even in `Auto` (`SPEC.md §9.2`).
        if box_type == b"uuid" {
            let min_uuid_box = header_len + 16; // 24 for 32-bit, 32 for 64-bit
            if effective_size < min_uuid_box {
                return fail_malformed(
                    matched,
                    mode,
                    valid_so_far,
                    offset,
                    "mp4_malformed_uuid_box",
                    "MP4 uuid box is smaller than minimum header + 16-byte usertype",
                );
            }
            let end_opt = offset.checked_add(effective_size).filter(|&end| end <= file_len);
            if end_opt.is_none() {
                if rem >= min_uuid_box {
                    let mut ut = [0u8; 16];
                    source.read_exact_at(offset + header_len, &mut ut)?;
                    if ut == APATE_V2_CANDIDATE_UUID {
                        return Err(ApateError::corrupt(
                            "mp4_apate_uuid_out_of_bounds",
                            "Apate Safe V2 uuid box boundary is truncated or exceeds file length",
                        ));
                    }
                }
                return fail_malformed(
                    matched,
                    mode,
                    valid_so_far,
                    offset,
                    "mp4_box_out_of_bounds",
                    "MP4 top-level box extends past end of file or overflows u64",
                );
            }
        }

        let next_offset = match offset.checked_add(effective_size) {
            Some(end) if end <= file_len => end,
            _ => {
                return fail_malformed(
                    matched,
                    mode,
                    valid_so_far,
                    offset,
                    "mp4_box_out_of_bounds",
                    "MP4 top-level box extends past end of file or overflows u64",
                );
            }
        };

        // First box (`ftyp`) must hold header + major_brand (4 B) + minor_version (4 B).
        if box_count == 1 && (effective_size < 16 || effective_size < header_len + 8) {
            return fail_malformed(
                matched,
                mode,
                valid_so_far,
                offset,
                "mp4_ftyp_too_small",
                "MP4 ftyp box is smaller than minimum valid size",
            );
        }

        if box_type == b"uuid" {
            let min_uuid_box = header_len + 16;
            let mut usertype = [0u8; 16];
            source.read_exact_at(offset + header_len, &mut usertype)?;
            if usertype == APATE_V2_CANDIDATE_UUID {
                if matched.is_some() {
                    return Err(ApateError::corrupt(
                        "mp4_duplicate_apate_uuid",
                        "MP4 contains duplicate Apate Safe V2 uuid boxes",
                    ));
                }
                matched = Some(MatchedApateBox {
                    box_offset: offset,
                    box_len: effective_size,
                    payload_offset: offset + min_uuid_box,
                    payload_len: effective_size - min_uuid_box,
                    used_largesize,
                });
            }
        }

        offset = next_offset;
    }

    if let Some(m) = matched {
        Ok(Mp4ScanOutcome::ApatePayload {
            box_offset: m.box_offset,
            box_len: m.box_len,
            payload_offset: m.payload_offset,
            payload_len: m.payload_len,
            used_largesize: m.used_largesize,
            mp4_box_count: box_count,
        })
    } else if mode == InspectMode::SafeV2Only {
        Err(ApateError::no_apate_payload(
            "mp4_no_apate_payload",
            "valid MP4 container contains no Apate Safe V2 uuid payload",
        ))
    } else {
        let legacy_v1_structure_hint = probe_legacy_v1_structure(source, cancel)?.is_some();
        Ok(Mp4ScanOutcome::NoApatePayload {
            mp4_box_count: box_count,
            legacy_v1_structure_hint,
        })
    }
}

/// Validates a public cover MP4 for write-side wrapping or cover replacement (`SPEC.md §9.1–§9.2`,
/// `INTERFACES.md §4.2`, `P1-05-MP4-01`).
///
/// Enforces:
/// - Pre-cancel check (0 reads -> `CANCELLED(5)`), seekable source (`LOCAL_COPY_REQUIRED(10)`), valid budget (`INVALID_ARGUMENT(17)`).
/// - Starts with valid `ftyp` box (`>= 16 B`, and `>= 24 B` if 64-bit `largesize`); non-MP4 -> `UNSUPPORTED(1)`.
/// - Rejects ANY `size == 0` extend-to-EOF box -> `UNSUPPORTED(1)` (or `CORRUPT(2)` if it is an Apate UUID box with `size == 0`).
/// - Rejects any existing Apate Safe V2 `uuid` box -> `CORRUPT(2)` (no double wrapping; third-party `uuid` boxes like XMP are allowed).
/// - Rejects any truncated/malformed/OOB box -> `CORRUPT(2)`.
/// - Enforces `box_count <= budget.max_mp4_top_level_boxes` -> `RESOURCE_LIMIT(6)`.
pub fn validate_cover_mp4_for_wrap(
    cover: &dyn RandomReadAt,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<CoverMp4Validation, ApateError> {
    cancel.check()?;
    if !cover.can_seek() {
        return Err(ApateError::local_copy_required(
            "cover_not_seekable",
            "cover MP4 source does not support random positioning",
        ));
    }
    budget.validate()?;

    let file_len = cover.len();
    if file_len < 8 {
        return Err(ApateError::unsupported(
            "cover_not_mp4",
            "cover file is too short to be a valid MP4 container",
        ));
    }

    let mut first_hdr = [0u8; 8];
    cover.read_exact_at(0, &mut first_hdr)?;
    if &first_hdr[4..8] != b"ftyp" {
        return Err(ApateError::unsupported(
            "cover_not_mp4_ftyp",
            "cover file does not begin with an ISO BMFF ftyp box",
        ));
    }

    let mut offset: u64 = 0;
    let mut box_count: u32 = 0;

    while offset < file_len {
        cancel.check()?;

        box_count = box_count.saturating_add(1);
        if box_count > budget.max_mp4_top_level_boxes {
            return Err(ApateError::resource_limit(
                "cover_mp4_box_count_exceeds_budget",
                "cover MP4 top-level box count exceeds budget",
                Some(box_count as u64),
            ));
        }

        let rem = file_len - offset;
        if rem < 8 {
            return Err(ApateError::corrupt(
                "cover_mp4_truncated_box_header",
                "cover MP4 top-level box header is truncated",
            ));
        }

        let hdr = if offset == 0 {
            first_hdr
        } else {
            let mut buf = [0u8; 8];
            cover.read_exact_at(offset, &mut buf)?;
            buf
        };

        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let box_type = &hdr[4..8];

        let (header_len, effective_size) = match size32 {
            0 => {
                // If an Apate UUID box itself has size == 0, report CORRUPT(2);
                // any other size == 0 box in a write cover MUST return UNSUPPORTED(1) (`SPEC.md §9.1`).
                if box_type == b"uuid" && rem >= 24 {
                    let mut ut = [0u8; 16];
                    cover.read_exact_at(offset + 8, &mut ut)?;
                    if ut == APATE_V2_CANDIDATE_UUID {
                        return Err(ApateError::corrupt(
                            "cover_mp4_apate_uuid_size_zero",
                            "cover MP4 contains malformed size == 0 Apate uuid box",
                        ));
                    }
                }
                return Err(ApateError::unsupported(
                    "cover_mp4_size_zero_box_unsupported",
                    "cover MP4 contains an extend-to-EOF (size == 0) box and cannot safely append a uuid box",
                ));
            }
            1 => {
                if rem < 16 {
                    return Err(ApateError::corrupt(
                        "cover_mp4_truncated_largesize",
                        "cover MP4 64-bit box header is truncated",
                    ));
                }
                let mut large_buf = [0u8; 8];
                cover.read_exact_at(offset + 8, &mut large_buf)?;
                let largesize = u64::from_be_bytes(large_buf);
                if largesize < 16 {
                    return Err(ApateError::corrupt(
                        "cover_mp4_invalid_largesize",
                        "cover MP4 64-bit largesize is smaller than 16 bytes",
                    ));
                }
                (16u64, largesize)
            }
            2..=7 => {
                return Err(ApateError::corrupt(
                    "cover_mp4_malformed_box_size",
                    "cover MP4 box size is in invalid range 2..=7",
                ));
            }
            _ => (8u64, size32 as u64),
        };

        let next_offset = match offset.checked_add(effective_size) {
            Some(end) if end <= file_len => end,
            _ => {
                return Err(ApateError::corrupt(
                    "cover_mp4_box_out_of_bounds",
                    "cover MP4 box extends past end of file or overflows u64",
                ));
            }
        };

        if box_count == 1 && (effective_size < 16 || effective_size < header_len + 8) {
            return Err(ApateError::corrupt(
                "cover_mp4_ftyp_too_small",
                "cover MP4 ftyp box is smaller than minimum valid size",
            ));
        }

        #[cfg(feature = "covers")]
        if box_type == b"free" && effective_size >= header_len + 16 {
            let mut marker = [0; 16];
            cover.read_exact_at(offset + header_len, &mut marker)?;
            if marker == crate::lf::MARK {
                return Err(ApateError::corrupt("lf_already_wrapped", "This cover already contains a payload"));
            }
        }

        if box_type == b"uuid" {
            let min_uuid_box = header_len + 16;
            if effective_size < min_uuid_box {
                return Err(ApateError::corrupt(
                    "cover_mp4_malformed_uuid_box",
                    "cover MP4 uuid box is smaller than minimum header + 16-byte usertype",
                ));
            }
            let mut usertype = [0u8; 16];
            cover.read_exact_at(offset + header_len, &mut usertype)?;
            if usertype == APATE_V2_CANDIDATE_UUID {
                return Err(ApateError::corrupt(
                    "cover_mp4_already_contains_apate_uuid",
                    "cover MP4 already contains an Apate Safe V2 uuid box; refusing double wrapping",
                ));
            }
        }

        offset = next_offset;
    }

    Ok(CoverMp4Validation {
        file_len,
        mp4_box_count: box_count,
    })
}

/// Inspects any standalone `.apate`, MP4-wrapped `.mp4`, plain MP4, or Legacy V1 input
/// using `apate-mp4` for all MP4 top-level scanning and `apate-core` strictly isolated via
/// `OffsetSliceReader` (`SPEC.md §3.2, §9.2–§9.3`, `INTERFACES.md §4.1`).
pub fn inspect_container(
    source: &dyn RandomReadAt,
    mode: InspectMode,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<InspectResult, ApateError> {
    cancel.check()?;
    if !source.can_seek() {
        return Err(ApateError::local_copy_required(
            "source_not_seekable",
            "source does not support random positioning",
        ));
    }
    budget.validate()?;

    if mode != InspectMode::LegacyV1Only && budget.max_header_bytes < FIXED_HEADER_LEN as u32 {
        return Err(ApateError::resource_limit(
            "header_budget_below_fixed_header",
            "budget max_header_bytes is smaller than fixed public header (128 bytes)",
            Some(FIXED_HEADER_LEN as u64),
        ));
    }

    if mode == InspectMode::LegacyV1Only {
        return inspect(source, mode, budget, cancel);
    }

    let source_len = source.len();
    let mut prefix = [0u8; 8];
    let prefix_len = source_len.min(8) as usize;
    if prefix_len > 0 {
        source.read_exact_at(0, &mut prefix[..prefix_len])?;
    }

    // 1. Standalone Safe V2 magic locks permanently to Safe V2 path.
    if prefix_len == 8 && prefix == SAFE_V2_MAGIC {
        return inspect(source, mode, budget, cancel);
    }

    // 2. MP4 top-level `ftyp` path routed exclusively through `apate-mp4::scan_mp4_top_level`.
    if prefix_len == 8 && &prefix[4..8] == b"ftyp" {
        return match scan_mp4_top_level(source, mode, budget, cancel)? {
            Mp4ScanOutcome::ApatePayload {
                payload_offset,
                payload_len,
                used_largesize,
                mp4_box_count,
                ..
            } => {
                let slice = OffsetSliceReader::new(
                    BorrowedRandomReadAt(source),
                    payload_offset,
                    payload_len,
                )?;
                let header = PublicHeader::parse_and_validate(&slice, budget, cancel, true)?;
                Ok(InspectResult::SafeV2Mp4Wrapped {
                    public_info: header.to_public_info(budget),
                    box_payload_offset: payload_offset,
                    box_payload_len: payload_len,
                    used_largesize,
                    mp4_box_count,
                })
            }
            Mp4ScanOutcome::NoApatePayload {
                mp4_box_count,
                legacy_v1_structure_hint,
            } => Ok(InspectResult::Mp4NoApatePayload {
                mp4_box_count,
                legacy_v1_structure_hint,
            }),
            Mp4ScanOutcome::TruncatedTailNoApatePayload { .. } => {
                // Only reachable in `InspectMode::Auto` with 0 Apate UUIDs matched.
                if let Some(expected_layer_plain_len) = probe_legacy_v1_structure(source, cancel)? {
                    Ok(InspectResult::LegacyV1 {
                        confidence: V1Confidence::StructureOnly,
                        mask_id: None,
                        expected_layer_plain_len,
                    })
                } else {
                    Err(ApateError::unsupported(
                        "unrecognized_format",
                        "input is neither Safe V2 nor valid Legacy V1",
                    ))
                }
            }
            Mp4ScanOutcome::NotMp4 => Err(ApateError::unsupported(
                "unrecognized_format",
                "input format is not recognized",
            )),
        };
    }

    // 3. Remaining inputs: SafeV2Only rejects; Auto probes Legacy V1 read-only.
    if mode == InspectMode::SafeV2Only {
        return Err(ApateError::unsupported(
            "unrecognized_format",
            "input is not an Apate Safe V2 container",
        ));
    }

    if let Some(expected_layer_plain_len) = probe_legacy_v1_structure(source, cancel)? {
        Ok(InspectResult::LegacyV1 {
            confidence: V1Confidence::StructureOnly,
            mask_id: None,
            expected_layer_plain_len,
        })
    } else {
        Err(ApateError::unsupported(
            "unrecognized_format",
            "input format is not recognized",
        ))
    }
}

/// Detects whether `source` is a standalone `.apate` container or an MP4-wrapped Safe V2
/// container, returning a strictly isolated `RandomReadAt` payload reader (`OffsetSliceReader`
/// for MP4-wrapped containers).
///
/// For MP4-wrapped inputs, validates `PublicHeader::parse_and_validate(..., missing_magic_is_corrupt: true)`
/// BEFORE returning so missing `APATEV2\0` magic or header corruption inside a matched Apate
/// UUID box deterministically returns `CORRUPT(2)` (never `UNSUPPORTED(1)` and never V1 fallback).
pub fn open_apate_payload(
    source: Arc<dyn RandomReadAt>,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<OpenedApateContainer, ApateError> {
    cancel.check()?;
    if !source.can_seek() {
        return Err(ApateError::local_copy_required(
            "source_not_seekable",
            "source does not support random positioning",
        ));
    }
    budget.validate()?;
    if budget.max_header_bytes < FIXED_HEADER_LEN as u32 {
        return Err(ApateError::resource_limit(
            "header_budget_below_fixed_header",
            "budget max_header_bytes is smaller than fixed public header (128 bytes)",
            Some(FIXED_HEADER_LEN as u64),
        ));
    }

    let len = source.len();
    if len < 8 {
        return Err(ApateError::unsupported(
            "unrecognized_format",
            "input is shorter than Safe V2 or MP4 header",
        ));
    }

    let mut prefix = [0u8; 8];
    source.read_exact_at(0, &mut prefix)?;

    if prefix == SAFE_V2_MAGIC {
        return Ok(OpenedApateContainer {
            payload_source: source,
            container_kind: ContainerKind::Standalone,
        });
    }

    if &prefix[4..8] == b"ftyp" {
        match scan_mp4_top_level(source.as_ref(), InspectMode::SafeV2Only, budget, cancel)? {
            Mp4ScanOutcome::ApatePayload {
                box_offset,
                box_len,
                payload_offset,
                payload_len,
                used_largesize,
                mp4_box_count,
            } => {
                let slice = OffsetSliceReader::new(source, payload_offset, payload_len)?;
                // Pre-validate with `missing_magic_is_corrupt = true` so damaged payloads
                // inside a matched Apate UUID box always map to CORRUPT(2) / UNSUPPORTED(1)
                // per `SPEC.md §9.2`.
                let _ = PublicHeader::parse_and_validate(&slice, budget, cancel, true)?;
                return Ok(OpenedApateContainer {
                    payload_source: Arc::new(slice),
                    container_kind: ContainerKind::Mp4Uuid {
                        box_offset,
                        box_len,
                        payload_offset,
                        payload_len,
                        used_largesize,
                        mp4_box_count,
                    },
                });
            }
            Mp4ScanOutcome::NotMp4 => {
                return Err(ApateError::unsupported(
                    "unrecognized_format",
                    "input is not an Apate Safe V2 or MP4 container",
                ));
            }
            Mp4ScanOutcome::NoApatePayload { .. } => {
                return Err(ApateError::no_apate_payload(
                    "mp4_no_apate_payload",
                    "valid MP4 container contains no Apate Safe V2 uuid payload",
                ));
            }
            Mp4ScanOutcome::TruncatedTailNoApatePayload { .. } => {
                return Err(ApateError::corrupt(
                    "mp4_malformed_box_frame",
                    "MP4 top-level box framing is truncated or malformed",
                ));
            }
        }
    }

    Err(ApateError::unsupported(
        "unrecognized_format",
        "input is neither a standalone Safe V2 archive nor an MP4 container",
    ))
}
