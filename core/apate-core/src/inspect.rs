//! Format inspection (`inspect`) supporting `Auto`, `SafeV2Only`, and `LegacyV1Only`
//! (`SPEC.md §3.2, §9.2–9.3`, `INTERFACES.md §4.1`, review refinement #3).
//!
//! Strict anti-fallback guarantee (`ADR-02`):
//! - Once input matches `APATEV2\0` magic or `APATE_V2_CANDIDATE_UUID` in an MP4 box,
//!   it NEVER falls back to Legacy V1.
//! - MP4 `ftyp` box requires minimum 16 bytes (24 bytes for 64-bit `largesize`).
//! - Exceeding `budget.max_mp4_top_level_boxes` in `Auto` or `SafeV2Only` immediately returns
//!   `RESOURCE_LIMIT(6)` and NEVER falls back to Legacy V1.

use crate::budget::{Budget, CancelToken};
use crate::constants::*;
use crate::error::ApateError;
use crate::header::{PublicHeader, SafeV2PublicInfo};
use crate::io::{BorrowedRandomReadAt, OffsetSliceReader, RandomReadAt};

/// Inspection dispatch mode (`INTERFACES.md §4.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InspectMode {
    Auto,
    SafeV2Only,
    LegacyV1Only,
}

/// Legacy V1 detection confidence (`INTERFACES.md §4.1`, `docs/formats.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum V1Confidence {
    KnownMask,
    StructureOnly,
}

/// Output of `inspect()` (`INTERFACES.md §4.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectResult {
    SafeV2Standalone(SafeV2PublicInfo),
    SafeV2Mp4Wrapped {
        public_info: SafeV2PublicInfo,
        box_payload_offset: u64,
        box_payload_len: u64,
        used_largesize: bool,
        mp4_box_count: u32,
    },
    Mp4NoApatePayload {
        mp4_box_count: u32,
        legacy_v1_structure_hint: bool,
    },
    LegacyV1 {
        confidence: V1Confidence,
        mask_id: Option<String>,
        expected_layer_plain_len: u64,
    },
}

impl InspectResult {
    /// Helper that enforces explicit user confirmation for `StructureOnly` Legacy V1 matches,
    /// returning `STRUCTURE_ONLY_V1(8)` when unconfirmed (`INTERFACES.md §2.1`).
    pub fn require_confirmed_v1(&self, user_confirmed: bool) -> Result<(), ApateError> {
        if let InspectResult::LegacyV1 {
            confidence: V1Confidence::StructureOnly,
            expected_layer_plain_len,
            ..
        } = self
        {
            if !user_confirmed {
                return Err(ApateError::structure_only_v1(
                    "legacy_v1_structure_only_requires_confirmation",
                    "input matches Legacy V1 structure only; explicit user confirmation required",
                )
                .with_detail_u64(*expected_layer_plain_len));
            }
        }
        Ok(())
    }
}

/// Inspects an input source strictly read-only (`INTERFACES.md §4.1`).
pub fn inspect(
    source: &dyn RandomReadAt,
    mode: InspectMode,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<InspectResult, ApateError> {
    // First line: cancel check (0 underlying reads, `P1-05-CANCEL-01`).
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
        return match probe_legacy_v1_structure(source, cancel)? {
            Some(expected_layer_plain_len) => Ok(InspectResult::LegacyV1 {
                confidence: V1Confidence::StructureOnly,
                mask_id: None,
                expected_layer_plain_len,
            }),
            None => Err(ApateError::unsupported(
                "not_legacy_v1",
                "input does not match Legacy V1 structure",
            )),
        };
    }

    // Read up to 128 bytes prefix once.
    let source_len = source.len();
    let read_len = source_len.min(FIXED_HEADER_LEN as u64) as usize;
    let mut prefix = [0u8; FIXED_HEADER_LEN];
    if read_len > 0 {
        source.read_exact_at(0, &mut prefix[..read_len])?;
    }

    // 1. Standalone Safe V2 magic locks permanently to Safe V2 path (no V1 fallback).
    if read_len >= 8 && prefix[0..8] == SAFE_V2_MAGIC {
        let header =
            PublicHeader::parse_from_fixed_header_bytes(&prefix, read_len, source, budget, cancel)?;
        return Ok(InspectResult::SafeV2Standalone(header.to_public_info(budget)));
    }

    // 2. MP4 top-level `ftyp` probe (`SPEC.md §9.2–§9.3` & review refinement #3).
    if read_len >= 8 && &prefix[4..8] == b"ftyp" {
        match probe_mp4_boxes(source, mode, budget, cancel)? {
            Mp4ProbeOutcome::MatchedPayload {
                payload_offset,
                payload_len,
                used_largesize,
                box_count,
            } => {
                let slice = OffsetSliceReader::new(
                    BorrowedRandomReadAt(source),
                    payload_offset,
                    payload_len,
                )?;
                let header = PublicHeader::parse_and_validate(&slice, budget, cancel, true)?;
                return Ok(InspectResult::SafeV2Mp4Wrapped {
                    public_info: header.to_public_info(budget),
                    box_payload_offset: payload_offset,
                    box_payload_len: payload_len,
                    used_largesize,
                    mp4_box_count: box_count,
                });
            }
            Mp4ProbeOutcome::CompleteWithoutPayload { box_count } => {
                if mode == InspectMode::SafeV2Only {
                    return Err(ApateError::no_apate_payload(
                        "mp4_no_apate_payload",
                        "valid MP4 container has no Apate Safe V2 uuid payload",
                    ));
                }
                let legacy_v1_structure_hint = probe_legacy_v1_structure(source, cancel)?.is_some();
                return Ok(InspectResult::Mp4NoApatePayload {
                    mp4_box_count: box_count,
                    legacy_v1_structure_hint,
                });
            }
            Mp4ProbeOutcome::MalformedBeforeMatch => {
                // Only reachable in InspectMode::Auto when 0 Apate UUIDs were hit (`SPEC.md §9.3`).
                if let Some(expected_layer_plain_len) = probe_legacy_v1_structure(source, cancel)? {
                    return Ok(InspectResult::LegacyV1 {
                        confidence: V1Confidence::StructureOnly,
                        mask_id: None,
                        expected_layer_plain_len,
                    });
                }
                return Err(ApateError::unsupported(
                    "unrecognized_format",
                    "input is neither Safe V2 nor valid Legacy V1",
                ));
            }
        }
    }

    // 3. Remaining inputs: SafeV2Only rejects; Auto probes Legacy V1.
    if mode == InspectMode::SafeV2Only {
        return Err(ApateError::unsupported(
            "unrecognized_format",
            "input is not an Apate Safe V2 container",
        ));
    }

    if let Some(expected_layer_plain_len) = probe_legacy_v1_structure(source, cancel)? {
        return Ok(InspectResult::LegacyV1 {
            confidence: V1Confidence::StructureOnly,
            mask_id: None,
            expected_layer_plain_len,
        });
    }

    Err(ApateError::unsupported(
        "unrecognized_format",
        "input format is not recognized",
    ))
}

enum Mp4ProbeOutcome {
    MatchedPayload {
        payload_offset: u64,
        payload_len: u64,
        used_largesize: bool,
        box_count: u32,
    },
    CompleteWithoutPayload {
        box_count: u32,
    },
    MalformedBeforeMatch,
}

/// Streaming, O(1)-memory MP4 top-level box scanner (`SPEC.md §9.2`, review #3).
fn probe_mp4_boxes(
    source: &dyn RandomReadAt,
    mode: InspectMode,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<Mp4ProbeOutcome, ApateError> {
    let file_len = source.len();
    let mut offset: u64 = 0;
    let mut box_count: u32 = 0;
    let mut matched: Option<(u64, u64, bool)> = None;

    let fail_malformed = |matched: Option<(u64, u64, bool)>,
                          mode: InspectMode,
                          reason: &'static str,
                          msg: &'static str|
     -> Result<Mp4ProbeOutcome, ApateError> {
        if matched.is_some() || mode == InspectMode::SafeV2Only {
            Err(ApateError::corrupt(reason, msg))
        } else {
            Ok(Mp4ProbeOutcome::MalformedBeforeMatch)
        }
    };

    while offset < file_len {
        cancel.check()?;

        box_count = box_count.saturating_add(1);
        // Review #3: exceeding max_mp4_top_level_boxes in Auto MUST return RESOURCE_LIMIT(6) (no V1 fallback).
        if box_count > budget.max_mp4_top_level_boxes {
            return Err(ApateError::resource_limit(
                "mp4_box_count_exceeds_budget",
                "MP4 top-level box count exceeds budget",
                Some(box_count as u64),
            ));
        }

        let rem = file_len - offset;
        if rem < 8 {
            return fail_malformed(
                matched,
                mode,
                "mp4_truncated_box_header",
                "MP4 top-level box header is truncated",
            );
        }

        let mut hdr = [0u8; 8];
        source.read_exact_at(offset, &mut hdr)?;
        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let box_type = &hdr[4..8];

        let (header_len, effective_size, used_largesize) = match size32 {
            0 => {
                // Extend-to-EOF box. If this is an Apate UUID box, it is CORRUPT (`SPEC.md §9.1`).
                if box_type == b"uuid" && rem >= 24 {
                    let mut ut = [0u8; 16];
                    source.read_exact_at(offset + 8, &mut ut)?;
                    if ut == APATE_V2_CANDIDATE_UUID {
                        return Err(ApateError::corrupt(
                            "mp4_apate_uuid_size_zero",
                            "Apate Safe V2 uuid box must not use size == 0",
                        ));
                    }
                }
                // Check ftyp minimum 16 B even if size == 0.
                if box_count == 1 && rem < 16 {
                    return fail_malformed(
                        matched,
                        mode,
                        "mp4_ftyp_too_small",
                        "MP4 ftyp box is smaller than 16 bytes",
                    );
                }
                // Non-Apate size == 0 extends cleanly to EOF as last top-level box.
                break;
            }
            1 => {
                if rem < 16 {
                    return fail_malformed(
                        matched,
                        mode,
                        "mp4_truncated_largesize",
                        "MP4 64-bit box header is truncated",
                    );
                }
                let mut large_buf = [0u8; 8];
                source.read_exact_at(offset + 8, &mut large_buf)?;
                let largesize = u64::from_be_bytes(large_buf);
                if largesize < 16 {
                    return fail_malformed(
                        matched,
                        mode,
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
                    "mp4_malformed_box_size",
                    "MP4 box size is in invalid range 2..=7",
                );
            }
            _ => (8u64, size32 as u64, false),
        };

        let next_offset = match offset.checked_add(effective_size) {
            Some(end) if end <= file_len => end,
            _ => {
                return fail_malformed(
                    matched,
                    mode,
                    "mp4_box_out_of_bounds",
                    "MP4 box extends past end of file",
                );
            }
        };

        // review refinement #3: ftyp box must be at least 16 bytes (header + 8 B major/minor).
        if box_count == 1 && (effective_size < 16 || effective_size < header_len + 8) {
            return fail_malformed(
                matched,
                mode,
                "mp4_ftyp_too_small",
                "MP4 ftyp box is smaller than minimum valid size",
            );
        }

        if box_type == b"uuid" {
            let min_uuid_box = header_len + 16;
            if effective_size < min_uuid_box {
                return fail_malformed(
                    matched,
                    mode,
                    "mp4_malformed_uuid_box",
                    "MP4 uuid box is too small to hold 16-byte usertype",
                );
            }
            let mut usertype = [0u8; 16];
            source.read_exact_at(offset + header_len, &mut usertype)?;
            if usertype == APATE_V2_CANDIDATE_UUID {
                if matched.is_some() {
                    return Err(ApateError::corrupt(
                        "mp4_duplicate_apate_uuid",
                        "MP4 contains duplicate Apate Safe V2 uuid boxes",
                    ));
                }
                let payload_offset = offset + min_uuid_box;
                let payload_len = effective_size - min_uuid_box;
                matched = Some((payload_offset, payload_len, used_largesize));
            }
        }

        offset = next_offset;
    }

    if let Some((payload_offset, payload_len, used_largesize)) = matched {
        Ok(Mp4ProbeOutcome::MatchedPayload {
            payload_offset,
            payload_len,
            used_largesize,
            box_count,
        })
    } else {
        Ok(Mp4ProbeOutcome::CompleteWithoutPayload { box_count })
    }
}

/// Checks Legacy V1 mathematical structure invariants (`docs/formats.md`):
/// - `L >= 5`
/// - Last 4 bytes LE signed `i32` `M`: `1 <= M < 306_783_378`
/// - `N = L - M - 4 >= 0`, `H = min(M, N)`, `T = max(M, N)`, `T + H + 4 == L`
pub fn probe_legacy_v1_structure(
    source: &dyn RandomReadAt,
    cancel: &CancelToken,
) -> Result<Option<u64>, ApateError> {
    cancel.check()?;
    let l = source.len();
    if l < 5 {
        return Ok(None);
    }
    let mut tail = [0u8; 4];
    source.read_exact_at(l - 4, &mut tail)?;
    let m = i32::from_le_bytes(tail);
    if !(1..LEGACY_V1_MAX_MASK_LEN).contains(&m) {
        return Ok(None);
    }
    let m_u64 = m as u64;
    let Some(m_plus_4) = m_u64.checked_add(4) else {
        return Ok(None);
    };
    let Some(n) = l.checked_sub(m_plus_4) else {
        return Ok(None);
    };
    let h = m_u64.min(n);
    let t = m_u64.max(n);
    if t.checked_add(h).and_then(|v| v.checked_add(4)) == Some(l) {
        Ok(Some(n))
    } else {
        Ok(None)
    }
}
