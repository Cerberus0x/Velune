//! Velune offline CLI. Safe V2 files still use the candidate format.
//!
//! Strictly `#![forbid(unsafe_code)]`, zero network access, sanitized error diagnostics,
//! and `--json` structured output across all subcommands.

#![forbid(unsafe_code)]

mod cli;
mod fs_io;
mod json;
#[cfg(feature = "covers")]
mod lf;
mod passphrase;
mod terminal;

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;

use apate_core::{
    create, export, generate_recovery_key, list, lock, plan_create, plan_export_with_probe,
    read_at, verify_all_with_note, ApateError, ApateErrorCode, AppearanceSpec,
    AppearanceVerifyNote, Budget, CancelToken, CreateCredentials, CreateOptions,
    DirOrFile, ExportPolicy, ExportScope, ExportSelection, InspectResult, KdfProfile, ListQuery,
    NameMapping, PublicHeader, RandomReadAt, RenameReason, SafeV2PublicInfo, TargetCapabilities,
    V1Confidence, VerifyAllReport, VerifyStatus, STATUS_OK,
};
use apate_mp4::{
    create_mp4_wrapped, extract_standalone_apate, inspect_container, open_apate_payload,
    rewrap_mp4_cover, validate_cover_mp4_for_wrap, ContainerKind, WrapOptions,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cli::{help_text, parse_args, Command};
use crate::fs_io::{
    collect_source_inputs, entity_identity_no_follow, paths_are_same_file,
    strip_trailing_separators, validate_output_parent_dir, write_file_atomically_no_overwrite,
    FileRandomReadAt, FsArchiveTargetSink, FsExportTargetSink, FsReadonlyTargetProbe,
};
use crate::json::{hex_encode, JsonVal};

pub fn run() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() == 2 && args[1] == "--help-zh" {
        print!("{}", include_str!("help.zh-CN.txt"));
        return ExitCode::SUCCESS;
    }
    if args.len() == 2 && matches!(args[1].as_str(), "--version" | "-V") {
        let train = include_str!("../../../release.properties");
        let value = |key: &str| {
            train
                .lines()
                .find_map(|s| s.strip_prefix(key))
                .expect("version field")
        };
        println!("Velune {}", value("version="));
        return ExitCode::SUCCESS;
    }
    let parsed = match parse_args(&args) {
        Ok(p) => p,
        Err(err) => {
            let wants_json = args.iter().any(|a| a == "--json");
            print_sanitized_error(&err, wants_json);
            return ExitCode::from(err.code.as_exit_code() as u8);
        }
    };

    let json_mode = parsed.json;
    match run_command(parsed.command, parsed.budget, json_mode) {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            print_sanitized_error(&err, json_mode);
            ExitCode::from(err.code.as_exit_code() as u8)
        }
    }
}

fn print_sanitized_error(err: &ApateError, json_mode: bool) {
    if json_mode {
        let mut fields = vec![
            ("ok", JsonVal::Bool(false)),
            ("error_code", JsonVal::U64(err.code.as_u32() as u64)),
            (
                "error_name",
                JsonVal::Str(err.code.constant_name().to_owned()),
            ),
            ("reason", JsonVal::Str(err.reason.to_owned())),
            ("safe_message", JsonVal::Str(err.safe_message.clone())),
        ];
        if let Some(oid) = err.object_id {
            fields.push(("object_id", JsonVal::U64(oid)));
        }
        if let Some(ci) = err.chunk_index {
            fields.push(("chunk_index", JsonVal::U64(ci)));
        }
        if let Some(d) = err.detail_u64 {
            fields.push(("detail_u64", JsonVal::U64(d)));
        }
        if let Some(ref c) = err.cleanup {
            let mut cfields = vec![
                ("cleanup_attempted", JsonVal::Bool(true)),
                ("target_deleted", JsonVal::Bool(c.target_deleted)),
                (
                    "residual_bytes_possible",
                    JsonVal::Bool(c.residual_bytes_possible),
                ),
            ];
            if let Some(ce) = c.cleanup_error {
                cfields.push(("cleanup_error_code", JsonVal::U64(ce.as_u32() as u64)));
                cfields.push((
                    "cleanup_error_name",
                    JsonVal::Str(ce.constant_name().to_owned()),
                ));
            }
            fields.push(("cleanup", JsonVal::Obj(cfields)));
        }
        eprintln!("{}", JsonVal::Obj(fields).to_json_string());
    } else {
        eprintln!("{}", terminal::guidance(err));
        if err
            .cleanup
            .as_ref()
            .is_some_and(|c| c.residual_bytes_possible)
        {
            eprintln!("A partial copy may remain. Check the destination before sharing it.");
        }
        if !std::io::IsTerminal::is_terminal(&io::stderr()) || err.cleanup.is_some() {
            eprintln!("{err}");
        }
    }
}

fn name_mappings_json(mappings: &[NameMapping]) -> JsonVal {
    JsonVal::Arr(
        mappings
            .iter()
            .map(|m| {
                JsonVal::Obj(vec![
                    ("object_id", JsonVal::U64(m.object_id)),
                    (
                        "original_rel_path",
                        JsonVal::Str(m.original_rel_path.clone()),
                    ),
                    ("mapped_rel_path", JsonVal::Str(m.mapped_rel_path.clone())),
                    ("has_bidi_control", JsonVal::Bool(m.has_bidi_control)),
                    (
                        "reasons",
                        JsonVal::Arr(
                            m.reasons
                                .iter()
                                .map(|&r| JsonVal::Str(rename_reason_str(r).to_owned()))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect(),
    )
}

fn public_info_json(info: &SafeV2PublicInfo) -> JsonVal {
    JsonVal::Obj(vec![
        ("format_major", JsonVal::U64(info.format_major as u64)),
        ("format_minor", JsonVal::U64(info.format_minor as u64)),
        ("cipher_suite_id", JsonVal::U64(info.cipher_suite_id as u64)),
        ("required_features", JsonVal::U64(info.required_features)),
        ("optional_features", JsonVal::U64(info.optional_features)),
        ("snapshot_id", JsonVal::Str(hex_encode(&info.snapshot_id))),
        ("chunk_size", JsonVal::U64(info.chunk_size as u64)),
        ("slot_count", JsonVal::U64(info.slot_count as u64)),
        ("has_recovery_slot", JsonVal::Bool(info.has_recovery_slot)),
        ("kdf_profile_id", JsonVal::U64(info.kdf_profile_id as u64)),
        ("kdf_mem_kib", JsonVal::U64(info.kdf_mem_kib as u64)),
        ("kdf_t_cost", JsonVal::U64(info.kdf_t_cost as u64)),
        ("kdf_p_cost", JsonVal::U64(info.kdf_p_cost as u64)),
        ("exceeds_kdf_budget", JsonVal::Bool(info.exceeds_kdf_budget)),
        (
            "exceeds_manifest_budget",
            JsonVal::Bool(info.exceeds_manifest_budget),
        ),
        (
            "manifest_ciphertext_len",
            JsonVal::U64(info.manifest_ciphertext_len),
        ),
        ("payload_region_len", JsonVal::U64(info.payload_region_len)),
        ("archive_total_len", JsonVal::U64(info.archive_total_len)),
    ])
}

fn rename_reason_str(r: RenameReason) -> &'static str {
    match r {
        RenameReason::IllegalCharsOrTrailing => "ILLEGAL_CHARS_OR_TRAILING",
        RenameReason::WindowsReservedName => "WINDOWS_RESERVED_NAME",
        RenameReason::CaseOrUnicodeCollision => "CASE_OR_UNICODE_COLLISION",
        RenameReason::PathOrSegmentTruncated => "PATH_OR_SEGMENT_TRUNCATED",
        RenameReason::ExistingTargetConflict => "EXISTING_TARGET_CONFLICT",
    }
}

fn appearance_note_json(public_media_not_authenticated: bool) -> JsonVal {
    JsonVal::Obj(vec![(
        "public_media_not_cryptographically_authenticated",
        JsonVal::Bool(public_media_not_authenticated),
    )])
}

/// Payload opened by [`open_payload`]: canonical standalone/MP4-uuid containers keep
/// their exact `ContainerKind`, seven-cover files carry their cover label instead.
struct OpenedPayload {
    source: Arc<dyn RandomReadAt>,
    container_type: String,
    wrapped: bool,
    mp4_kind: Option<ContainerKind>,
}

/// Opens a standalone `.velune`, canonical MP4-uuid, or (with `covers`) seven-cover file.
///
/// The canonical path runs first so every existing error (no payload, corrupt box,
/// budget, legacy hints routed by callers) is preserved verbatim. Only when the
/// canonical opener rejects the file is the covered-payload adapter tried; if it
/// also rejects the file, the original canonical error is returned unchanged.
fn open_payload(
    reader: Arc<dyn RandomReadAt>,
    budget: &Budget,
    cancel: &CancelToken,
) -> Result<OpenedPayload, ApateError> {
    match open_apate_payload(Arc::clone(&reader), budget, cancel) {
        Ok(opened) => Ok(OpenedPayload {
            container_type: opened.container_type_str().to_owned(),
            wrapped: opened.is_mp4_wrapped(),
            mp4_kind: Some(opened.container_kind),
            source: opened.payload_source,
        }),
        Err(orig) => {
            #[cfg(feature = "covers")]
            {
                if let Ok(source) = apate_mp4::lf::payload(Arc::clone(&reader), budget, cancel) {
                    let container_type = crate::lf::covered_label(reader.as_ref())
                        .unwrap_or("covered")
                        .to_owned();
                    return Ok(OpenedPayload {
                        source,
                        container_type,
                        wrapped: true,
                        mp4_kind: None,
                    });
                }
            }
            Err(orig)
        }
    }
}

fn verify_report_json(opened: &OpenedPayload, report: &VerifyAllReport) -> JsonVal {
    let failure_val = match &report.first_failure {
        Some(f) => JsonVal::Obj(vec![
            ("object_id", JsonVal::U64(f.object_id)),
            ("kind", JsonVal::Str(f.kind.name().to_owned())),
            (
                "chunk_index",
                match f.chunk_index {
                    Some(ci) => JsonVal::U64(ci),
                    None => JsonVal::Null,
                },
            ),
            ("error_code", JsonVal::U64(f.error_code.as_u32() as u64)),
            (
                "error_name",
                JsonVal::Str(f.error_code.constant_name().to_owned()),
            ),
        ]),
        None => JsonVal::Null,
    };
    let status_str = match report.status {
        VerifyStatus::VerifiedAll => "VERIFIED_ALL",
        VerifyStatus::Failed => "FAILED",
    };
    let appearance_note_val = match &report.appearance_note {
        Some(note) => appearance_note_json(note.public_media_not_cryptographically_authenticated),
        None => JsonVal::Null,
    };
    let mut fields = vec![
        (
            "ok",
            JsonVal::Bool(report.status == VerifyStatus::VerifiedAll),
        ),
        ("status", JsonVal::Str(status_str.to_owned())),
        (
            "container_type",
            JsonVal::Str(opened.container_type.clone()),
        ),
        (
            "files_verified_count",
            JsonVal::U64(report.files_verified_count as u64),
        ),
        (
            "files_total_count",
            JsonVal::U64(report.files_total_count as u64),
        ),
        (
            "thumbnails_verified_count",
            JsonVal::U64(report.thumbnails_verified_count as u64),
        ),
        (
            "thumbnails_total_count",
            JsonVal::U64(report.thumbnails_total_count as u64),
        ),
        ("bytes_verified", JsonVal::U64(report.bytes_verified)),
        ("first_failure", failure_val),
        ("appearance_note", appearance_note_val),
    ];
    if let Some(ContainerKind::Mp4Uuid {
        box_offset,
        box_len,
        payload_offset,
        payload_len,
        used_largesize,
        mp4_box_count,
    }) = opened.mp4_kind
    {
        fields.push(("box_offset", JsonVal::U64(box_offset)));
        fields.push(("box_len", JsonVal::U64(box_len)));
        fields.push(("box_payload_offset", JsonVal::U64(payload_offset)));
        fields.push(("box_payload_len", JsonVal::U64(payload_len)));
        fields.push(("used_largesize", JsonVal::Bool(used_largesize)));
        fields.push(("mp4_box_count", JsonVal::U64(mp4_box_count as u64)));
    }
    JsonVal::Obj(fields)
}

fn run_command(cmd: Command, budget: Budget, json_mode: bool) -> Result<u32, ApateError> {
    let cancel = CancelToken::new();

    match cmd {
        #[cfg(feature = "lf-lab")]
        Command::Lab {
            files,
            creds,
            cancel_file,
        } => lf::run(files, budget, creds, cancel_file, &cancel),
        #[cfg(feature = "covers")]
        Command::Wrap {
            still,
            input,
            cover,
            out,
            creds,
        } => {
            let outcome = lf::wrap(input, cover, out, creds, &budget, &cancel, still)?;
            if json_mode {
                let obj = JsonVal::Obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    (
                        "container_type",
                        JsonVal::Str(outcome.kind.to_owned()),
                    ),
                    ("output_bytes", JsonVal::U64(outcome.output_bytes)),
                    ("payload_bytes", JsonVal::U64(outcome.payload_bytes)),
                    ("status", JsonVal::Str("VERIFIED_ALL".to_owned())),
                    (
                        "public_cover_authenticated",
                        JsonVal::Bool(false),
                    ),
                    ("appearance_note", appearance_note_json(true)),
                ]);
                println!("{}", obj.to_json_string());
            } else {
                println!(
                    "Saved an encrypted file with a {} cover · {} bytes",
                    outcome.kind, outcome.output_bytes
                );
                println!("The cover is public. Send the original file and keep a separate .velune copy.");
            }
            Ok(STATUS_OK)
        }
        #[cfg(not(feature = "covers"))]
        Command::Wrap { .. } => Err(ApateError::unsupported(
            "cover_wrap_disabled",
            "Cover wrapping is disabled in this build. Create a standalone .velune snapshot.",
        )),
        Command::Help => {
            println!("{}", help_text());
            #[cfg(feature = "lf-lab")]
            println!("Velune lab · sample files only. Covers and file sizes are visible. Send the original without editing it.
  lf-probe INPUT
  lf-wrap INPUT COVER OUTPUT <credential> [--cancel-file PATH]
  lf-extract INPUT OUTPUT <credential> [--cancel-file PATH]");
            Ok(STATUS_OK)
        }

        Command::GenRecoveryKey => {
            let (raw, formatted) = generate_recovery_key()?;
            drop(raw);
            if json_mode {
                let obj = JsonVal::Obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("recovery_key", JsonVal::SecretStr(formatted)),
                ]);
                let serialized = obj.to_zeroizing_json_string();
                let mut stdout = io::stdout().lock();
                stdout
                    .write_all(serialized.as_bytes())
                    .and_then(|_| stdout.write_all(b"\n"))
                    .and_then(|_| stdout.flush())
                    .map_err(|e| ApateError::from_io_error(&e, "stdout_write_failed"))?;
            } else {
                let mut stdout = io::stdout().lock();
                stdout
                    .write_all(formatted.as_bytes())
                    .and_then(|_| stdout.write_all(b"\n"))
                    .and_then(|_| stdout.flush())
                    .map_err(|e| ApateError::from_io_error(&e, "stdout_write_failed"))?;
            }
            Ok(STATUS_OK)
        }

        Command::Inspect { input, mode } => {
            let reader: Arc<dyn RandomReadAt> = Arc::new(FileRandomReadAt::open(&input)?);
            let inspect_res = inspect_container(reader.as_ref(), mode, &budget, &cancel);
            // Seven-cover files the canonical MP4 scan cannot see (non-MP4 covers and
            // large tagged MP4/MOV payloads): only fall back when the canonical result
            // is an error or "no MP4 payload", and only when a covered payload header
            // validates. Otherwise the original inspect result/error is kept verbatim.
            #[cfg(feature = "covers")]
            if mode != apate_core::InspectMode::LegacyV1Only {
                let needs_cover = match &inspect_res {
                    Err(_) => true,
                    Ok(InspectResult::Mp4NoApatePayload { .. }) => true,
                    Ok(_) => false,
                };
                if needs_cover {
                    if let Ok(source) =
                        apate_mp4::lf::payload(Arc::clone(&reader), &budget, &cancel)
                    {
                        if let Ok(header) = PublicHeader::parse_and_validate(
                            source.as_ref(),
                            &budget,
                            &cancel,
                            true,
                        ) {
                            let label = crate::lf::covered_label(reader.as_ref())
                                .unwrap_or("covered");
                            let info = header.to_public_info(&budget);
                            if json_mode {
                                let obj = JsonVal::Obj(vec![
                                    ("ok", JsonVal::Bool(true)),
                                    (
                                        "format",
                                        JsonVal::Str("SAFE_V2_COVERED".to_owned()),
                                    ),
                                    (
                                        "container_type",
                                        JsonVal::Str(label.to_owned()),
                                    ),
                                    ("appearance_note", appearance_note_json(true)),
                                    ("public_info", public_info_json(&info)),
                                ]);
                                println!("{}", obj.to_json_string());
                            } else {
                                println!(
                                    "Velune encrypted file with a {} cover · {} bytes inside",
                                    label, info.archive_total_len
                                );
                                println!("File ID · {}", hex_encode(&info.snapshot_id));
                                println!("Anyone can view the public cover. Verification checks only the encrypted contents.");
                            }
                            return Ok(STATUS_OK);
                        }
                    }
                }
            }
            let res = inspect_res?;
            let exit_code = if matches!(res, InspectResult::Mp4NoApatePayload { .. }) {
                ApateErrorCode::NoApatePayload.as_u32()
            } else {
                STATUS_OK
            };
            if json_mode {
                let obj = match res {
                    InspectResult::SafeV2Standalone(info) => JsonVal::Obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("format", JsonVal::Str("SAFE_V2_STANDALONE".to_owned())),
                        ("container_type", JsonVal::Str("standalone".to_owned())),
                        ("appearance_note", JsonVal::Null),
                        ("public_info", public_info_json(&info)),
                    ]),
                    InspectResult::SafeV2Mp4Wrapped {
                        public_info,
                        box_payload_offset,
                        box_payload_len,
                        used_largesize,
                        mp4_box_count,
                    } => JsonVal::Obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("format", JsonVal::Str("SAFE_V2_MP4_WRAPPED".to_owned())),
                        ("container_type", JsonVal::Str("mp4_uuid".to_owned())),
                        ("box_payload_offset", JsonVal::U64(box_payload_offset)),
                        ("box_payload_len", JsonVal::U64(box_payload_len)),
                        ("used_largesize", JsonVal::Bool(used_largesize)),
                        ("mp4_box_count", JsonVal::U64(mp4_box_count as u64)),
                        ("appearance_note", appearance_note_json(true)),
                        ("public_info", public_info_json(&public_info)),
                    ]),
                    InspectResult::Mp4NoApatePayload {
                        mp4_box_count,
                        legacy_v1_structure_hint,
                    } => JsonVal::Obj(vec![
                        ("ok", JsonVal::Bool(false)),
                        (
                            "error_code",
                            JsonVal::U64(ApateErrorCode::NoApatePayload.as_u32() as u64),
                        ),
                        (
                            "error_name",
                            JsonVal::Str(ApateErrorCode::NoApatePayload.constant_name().to_owned()),
                        ),
                        ("format", JsonVal::Str("MP4_NO_APATE_PAYLOAD".to_owned())),
                        ("container_type", JsonVal::Str("mp4_no_payload".to_owned())),
                        ("mp4_box_count", JsonVal::U64(mp4_box_count as u64)),
                        (
                            "legacy_v1_structure_hint",
                            JsonVal::Bool(legacy_v1_structure_hint),
                        ),
                    ]),
                    InspectResult::LegacyV1 {
                        confidence,
                        mask_id,
                        expected_layer_plain_len,
                    } => JsonVal::Obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("format", JsonVal::Str("LEGACY_V1".to_owned())),
                        (
                            "confidence",
                            JsonVal::Str(match confidence {
                                V1Confidence::KnownMask => "KNOWN_MASK".to_owned(),
                                V1Confidence::StructureOnly => "STRUCTURE_ONLY".to_owned(),
                            }),
                        ),
                        (
                            "mask_id",
                            match mask_id {
                                Some(m) => JsonVal::Str(m),
                                None => JsonVal::Null,
                            },
                        ),
                        (
                            "expected_layer_plain_len",
                            JsonVal::U64(expected_layer_plain_len),
                        ),
                    ]),
                };
                println!("{}", obj.to_json_string());
            } else {
                match res {
                    InspectResult::SafeV2Standalone(info) => {
                        println!(
                            "Velune encrypted file · format {}.{}",
                            info.format_major, info.format_minor
                        );
                        println!("No cover · use verify to check the contents");
                        println!("File ID · {}", hex_encode(&info.snapshot_id));
                        println!("Size · {} bytes", info.archive_total_len);
                        println!(
                            "Recovery key · {}",
                            if info.has_recovery_slot {
                                "enabled"
                            } else {
                                "not set"
                            }
                        );
                        if info.exceeds_kdf_budget {
                            println!("Opening this file needs more memory than the current limit allows.");
                        }
                    }
                    InspectResult::SafeV2Mp4Wrapped {
                        public_info,
                        box_payload_len,
                        ..
                    } => {
                        println!(
                            "Velune encrypted file with a video cover · {} bytes inside",
                            box_payload_len
                        );
                        println!("File ID · {}", hex_encode(&public_info.snapshot_id));
                        println!("Anyone can view the cover. Verification checks only the encrypted contents.");
                    }
                    InspectResult::Mp4NoApatePayload {
                        legacy_v1_structure_hint,
                        ..
                    } => {
                        println!("No Velune file found in this video.");
                        if legacy_v1_structure_hint {
                            println!("For an older file, try the legacy reader.");
                        }
                    }
                    InspectResult::LegacyV1 {
                        expected_layer_plain_len,
                        ..
                    } => {
                        println!(
                            "Possible legacy file · {} bytes inside. Try the legacy reader.",
                            expected_layer_plain_len
                        );
                    }
                }
            }
            Ok(exit_code)
        }

        Command::List {
            input,
            creds,
            parent_id,
            recursive,
            kind_filter,
            name_contains,
            sort_by,
            offset,
            limit,
        } => {
            let reader = Arc::new(FileRandomReadAt::open(&input)?);
            let cred = creds.load_unlock_credential()?;
            let opened = open_payload(reader, &budget, &cancel)?;
            let session = apate_core::unlock(opened.source, cred, &budget, &cancel)?;
            let page = list(
                &session,
                &ListQuery {
                    parent_id,
                    recursive,
                    kind_filter,
                    name_contains_utf8: name_contains,
                    sort_by,
                    offset,
                    limit,
                },
                &cancel,
            )?;
            let _ = lock(&session);

            if json_mode {
                let items_json: Vec<JsonVal> = page
                    .items
                    .iter()
                    .map(|e| {
                        JsonVal::Obj(vec![
                            ("object_id", JsonVal::U64(e.object_id)),
                            ("parent_id", JsonVal::U64(e.parent_id)),
                            (
                                "kind",
                                JsonVal::Str(match e.kind {
                                    DirOrFile::Dir => "DIR".to_owned(),
                                    DirOrFile::File => "FILE".to_owned(),
                                }),
                            ),
                            ("name", JsonVal::Str(e.name.clone())),
                            ("rel_path", JsonVal::Str(e.rel_path.clone())),
                            (
                                "mime",
                                match &e.mime {
                                    Some(m) => JsonVal::Str(m.clone()),
                                    None => JsonVal::Null,
                                },
                            ),
                            ("plain_len", JsonVal::U64(e.plain_len)),
                            (
                                "mtime_unix_ms",
                                match e.mtime_unix_ms {
                                    Some(v) => JsonVal::I64(v),
                                    None => JsonVal::Null,
                                },
                            ),
                            (
                                "capture_unix_ms",
                                match e.capture_unix_ms {
                                    Some(v) => JsonVal::I64(v),
                                    None => JsonVal::Null,
                                },
                            ),
                            (
                                "content_sha256",
                                match &e.content_sha256 {
                                    Some(h) => JsonVal::Str(hex_encode(h)),
                                    None => JsonVal::Null,
                                },
                            ),
                            (
                                "thumbnail",
                                match &e.thumbnail {
                                    Some(t) => JsonVal::Obj(vec![
                                        ("object_id", JsonVal::U64(t.object_id)),
                                        ("plain_len", JsonVal::U64(t.plain_len)),
                                        (
                                            "mime",
                                            match &t.mime {
                                                Some(m) => JsonVal::Str(m.clone()),
                                                None => JsonVal::Null,
                                            },
                                        ),
                                    ]),
                                    None => JsonVal::Null,
                                },
                            ),
                        ])
                    })
                    .collect();
                let obj = JsonVal::Obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("total_matching", JsonVal::U64(page.total_matching as u64)),
                    ("has_more", JsonVal::Bool(page.has_more)),
                    ("items", JsonVal::Arr(items_json)),
                ]);
                println!("{}", obj.to_json_string());
            } else {
                if page.items.is_empty() {
                    println!("No files or folders to show.");
                } else {
                    println!("  ID  Type        Bytes  Name");
                }
                for item in &page.items {
                    let kind_str = match item.kind {
                        DirOrFile::Dir => "DIR ",
                        DirOrFile::File => "FILE",
                    };
                    println!(
                        "{:>4} {} {:>12} {}",
                        item.object_id, kind_str, item.plain_len, item.rel_path
                    );
                }
            }
            Ok(STATUS_OK)
        }

        Command::Export {
            input,
            creds,
            out_dir,
            items,
            dry_run,
            target_fs,
            existing_policy,
            rename_policy,
        } => {
            let reader = Arc::new(FileRandomReadAt::open(&input)?);
            let cred = creds.load_unlock_credential()?;
            let opened = open_payload(reader, &budget, &cancel)?;
            let session = apate_core::unlock(opened.source, cred, &budget, &cancel)?;

            let selection = if items.is_empty() {
                ExportSelection::All
            } else {
                ExportSelection::ObjectIds(items)
            };
            let policy = ExportPolicy {
                rename_policy,
                existing_file_policy: existing_policy,
                continue_on_error: false,
            };
            // Strictly read-only probe of `--out-dir` so preview accurately reports existing conflicts
            // without creating directories or modifying files (`P1-06-S03-01`).
            let probe = FsReadonlyTargetProbe::new(out_dir.clone())?;
            let plan =
                plan_export_with_probe(&session, &selection, &target_fs, &policy, &probe, &cancel)?;

            if dry_run {
                let _ = lock(&session);
                let ok_status = !plan.has_blocking_conflicts;
                if json_mode {
                    let mappings = name_mappings_json(&plan.name_mappings);
                    let conflicts: Vec<JsonVal> = plan
                        .existing_conflicts
                        .iter()
                        .map(|c| {
                            JsonVal::Obj(vec![
                                ("object_id", JsonVal::U64(c.object_id)),
                                (
                                    "original_rel_path",
                                    JsonVal::Str(c.original_rel_path.clone()),
                                ),
                                (
                                    "conflicted_rel_path",
                                    JsonVal::Str(c.conflicted_rel_path.clone()),
                                ),
                                (
                                    "resolved_rel_path",
                                    match &c.resolved_rel_path {
                                        Some(p) => JsonVal::Str(p.clone()),
                                        None => JsonVal::Null,
                                    },
                                ),
                                ("action", JsonVal::Str(c.action.name().to_owned())),
                            ])
                        })
                        .collect();
                    let plan_items: Vec<JsonVal> = plan
                        .items
                        .iter()
                        .map(|it| {
                            JsonVal::Obj(vec![
                                ("object_id", JsonVal::U64(it.object_id)),
                                (
                                    "kind",
                                    JsonVal::Str(match it.kind {
                                        DirOrFile::Dir => "DIR".to_owned(),
                                        DirOrFile::File => "FILE".to_owned(),
                                    }),
                                ),
                                (
                                    "original_rel_path",
                                    JsonVal::Str(it.original_rel_path.clone()),
                                ),
                                ("mapped_rel_path", JsonVal::Str(it.mapped_rel_path.clone())),
                                ("plain_len", JsonVal::U64(it.plain_len)),
                                ("has_bidi_control", JsonVal::Bool(it.has_bidi_control)),
                                ("action", JsonVal::Str(it.action.name().to_owned())),
                            ])
                        })
                        .collect();
                    let mut fields = vec![
                        ("ok", JsonVal::Bool(ok_status)),
                        ("dry_run", JsonVal::Bool(true)),
                        (
                            "has_blocking_conflicts",
                            JsonVal::Bool(plan.has_blocking_conflicts),
                        ),
                        (
                            "scope",
                            JsonVal::Str(match plan.scope {
                                ExportScope::FullArchive => "FULL_ARCHIVE".to_owned(),
                                ExportScope::PartialSelection => "PARTIAL_SELECTION".to_owned(),
                            }),
                        ),
                        (
                            "selected_files_count",
                            JsonVal::U64(plan.selected_files_count as u64),
                        ),
                        (
                            "total_files_in_archive",
                            JsonVal::U64(plan.total_files_in_archive as u64),
                        ),
                        ("total_plain_bytes", JsonVal::U64(plan.total_plain_bytes)),
                        (
                            "bidi_warning_object_ids",
                            JsonVal::Arr(
                                plan.bidi_warning_object_ids
                                    .iter()
                                    .map(|&id| JsonVal::U64(id))
                                    .collect(),
                            ),
                        ),
                        ("existing_conflicts", JsonVal::Arr(conflicts)),
                        ("name_mappings", mappings),
                        ("items", JsonVal::Arr(plan_items)),
                    ];
                    if plan.has_blocking_conflicts {
                        fields.push((
                            "error_code",
                            JsonVal::U64(ApateErrorCode::InvalidPath.as_u32() as u64),
                        ));
                        fields.push((
                            "error_name",
                            JsonVal::Str(ApateErrorCode::InvalidPath.constant_name().to_owned()),
                        ));
                    }
                    println!("{}", JsonVal::Obj(fields).to_json_string());
                } else {
                    println!(
                        "Export preview · {} items ({} files, {} bytes) · {} names to change · {} conflicts · {} names with directional marks",
                        plan.items.len(),
                        plan.selected_files_count,
                        plan.total_plain_bytes,
                        plan.name_mappings.len(),
                        plan.existing_conflicts.len(),
                        plan.bidi_warning_object_ids.len()
                    );
                    if plan.has_blocking_conflicts {
                        println!(
                            "Choose a new destination to avoid conflicts. No files were written."
                        );
                    }
                    for c in &plan.existing_conflicts {
                        match &c.resolved_rel_path {
                            Some(new_p) => println!(
                                "  conflict id={} {} -> {} [{}]",
                                c.object_id,
                                c.conflicted_rel_path,
                                new_p,
                                c.action.name()
                            ),
                            None => println!(
                                "  conflict id={} {} [{}]",
                                c.object_id,
                                c.conflicted_rel_path,
                                c.action.name()
                            ),
                        }
                    }
                    for m in &plan.name_mappings {
                        println!(
                            "  id={} {} -> {}",
                            m.object_id, m.original_rel_path, m.mapped_rel_path
                        );
                    }
                }
                return if plan.has_blocking_conflicts {
                    Ok(ApateErrorCode::InvalidPath.as_u32())
                } else {
                    Ok(STATUS_OK)
                };
            }

            let mut sink = FsExportTargetSink::new(out_dir)?;
            let mut progress = terminal::Feedback::new("Exporting", json_mode);
            let report = export(&session, &plan, &mut sink, &mut progress, &cancel);
            let _ = lock(&session);
            let report = report?;

            drop(progress);
            if json_mode {
                let obj = JsonVal::Obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    (
                        "scope",
                        JsonVal::Str(match report.scope {
                            ExportScope::FullArchive => "FULL_ARCHIVE".to_owned(),
                            ExportScope::PartialSelection => "PARTIAL_SELECTION".to_owned(),
                        }),
                    ),
                    (
                        "succeeded_items",
                        JsonVal::Arr(
                            report
                                .succeeded_items
                                .iter()
                                .map(|&id| JsonVal::U64(id))
                                .collect(),
                        ),
                    ),
                    (
                        "skipped_items",
                        JsonVal::Arr(
                            report
                                .skipped_items
                                .iter()
                                .map(|&id| JsonVal::U64(id))
                                .collect(),
                        ),
                    ),
                    ("bytes_exported", JsonVal::U64(report.bytes_exported)),
                    (
                        "unverified_remaining_count",
                        JsonVal::U64(report.unverified_remaining_count as u64),
                    ),
                    (
                        "all_selected_files_verified",
                        JsonVal::Bool(report.all_selected_files_verified),
                    ),
                    (
                        "name_mappings_count",
                        JsonVal::U64(report.name_mappings.len() as u64),
                    ),
                    ("name_mappings", name_mappings_json(&report.name_mappings)),
                ]);
                println!("{}", obj.to_json_string());
            } else {
                println!(
                    "Exported {} items ({} bytes) · {} skipped · {} still unchecked. Exported files are unencrypted.",
                    report.succeeded_items.len(),
                    report.bytes_exported,
                    report.skipped_items.len(),
                    report.unverified_remaining_count
                );
            }
            Ok(STATUS_OK)
        }

        Command::Verify { input, creds } => {
            let reader = Arc::new(FileRandomReadAt::open(&input)?);
            let cred = creds.load_unlock_credential()?;
            let mut progress = terminal::Feedback::new("Checking", json_mode);
            let opened = open_payload(reader, &budget, &cancel)?;
            let note = if opened.wrapped {
                Some(AppearanceVerifyNote {
                    public_media_not_cryptographically_authenticated: true,
                })
            } else {
                None
            };
            let report = verify_all_with_note(
                opened.source.clone(),
                cred,
                &budget,
                note,
                &mut progress,
                &cancel,
                opened.wrapped,
            )?;

            drop(progress);
            if json_mode {
                println!("{}", verify_report_json(&opened, &report).to_json_string());
            } else {
                match report.status {
                    VerifyStatus::VerifiedAll => {
                        println!(
                            "Verified all encrypted contents · files {}/{} · previews {}/{} · {} bytes",
                            report.files_verified_count,
                            report.files_total_count,
                            report.thumbnails_verified_count,
                            report.thumbnails_total_count,
                            report.bytes_verified
                        );
                        if opened.wrapped {
                            println!("The public cover is outside this check.");
                        }
                    }
                    VerifyStatus::Failed => {
                        if let Some(ref f) = report.first_failure {
                            println!(
                                "Verification stopped at item {}. Try the original file. [{}]",
                                f.object_id, f.error_code
                            );
                        } else {
                            println!("Verification stopped. Try the original file.");
                        }
                    }
                }
            }

            match report.status {
                VerifyStatus::VerifiedAll => Ok(STATUS_OK),
                VerifyStatus::Failed => {
                    let code = report
                        .first_failure
                        .map(|f| f.error_code.as_u32())
                        .unwrap_or(apate_core::ApateErrorCode::Corrupt.as_u32());
                    Ok(code)
                }
            }
        }

        Command::ReadAt {
            input,
            creds,
            object_id,
            offset,
            len,
            out_file,
        } => {
            // Validate output boundary and SameSourceTarget BEFORE unlocking if --out is given.
            if let Some(ref out_path) = out_file {
                let clean_out = strip_trailing_separators(out_path);
                if paths_are_same_file(&input, &clean_out) {
                    return Err(ApateError::same_source_target(
                        "read_at_same_source_target",
                        "read-at output target resolves to the same file as source archive",
                    ));
                }
                if clean_out.symlink_metadata().is_ok() {
                    return Err(ApateError::invalid_path(
                        "read_at_target_exists",
                        "read-at output file already exists; refusing to overwrite",
                    ));
                }
                if let Some(parent) = clean_out.parent() {
                    validate_output_parent_dir(parent)?;
                }
            }

            let reader = Arc::new(FileRandomReadAt::open(&input)?);
            let cred = creds.load_unlock_credential()?;
            let opened = open_payload(reader, &budget, &cancel)?;
            let session = apate_core::unlock(opened.source, cred, &budget, &cancel)?;

            // Unify check priority with core BEFORE allocating any buffer (`P1-06-IO-02`):
            // offset/overflow OUT_OF_BOUNDS(4) takes precedence over single-read budget RESOURCE_LIMIT(6)
            // with ZERO over-budget heap allocation!
            let validated_len = match session.validate_read_at(object_id, offset, len, &cancel) {
                Ok(n) => n,
                Err(e) => {
                    let _ = lock(&session);
                    return Err(e);
                }
            };

            let mut buf = Zeroizing::new(vec![0u8; validated_len]);
            let read_res = read_at(&session, object_id, offset, &mut buf, &cancel);
            let _ = lock(&session);
            let n = read_res?;

            let data = &buf[..n];
            if let Some(ref out_path) = out_file {
                // Atomic 0o600 temp file + hard_link no-overwrite commit with honest CleanupReport (`P1-06-S04-01`).
                write_file_atomically_no_overwrite(out_path, data)?;
                if json_mode {
                    let digest: [u8; 32] = Sha256::digest(data).into();
                    let obj = JsonVal::Obj(vec![
                        ("ok", JsonVal::Bool(true)),
                        ("object_id", JsonVal::U64(object_id)),
                        ("offset", JsonVal::U64(offset)),
                        ("bytes_read", JsonVal::U64(n as u64)),
                        ("sha256", JsonVal::Str(hex_encode(&digest))),
                    ]);
                    println!("{}", obj.to_json_string());
                }
            } else if json_mode {
                let digest: [u8; 32] = Sha256::digest(data).into();
                let obj = JsonVal::Obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("object_id", JsonVal::U64(object_id)),
                    ("offset", JsonVal::U64(offset)),
                    ("bytes_read", JsonVal::U64(n as u64)),
                    ("sha256", JsonVal::Str(hex_encode(&digest))),
                    ("data_hex", JsonVal::Str(hex_encode(data))),
                ]);
                println!("{}", obj.to_json_string());
            } else {
                io::stdout()
                    .write_all(data)
                    .map_err(|e| ApateError::from_io_error(&e, "stdout_write_failed"))?;
                io::stdout()
                    .flush()
                    .map_err(|e| ApateError::from_io_error(&e, "stdout_flush_failed"))?;
            }
            Ok(STATUS_OK)
        }

        Command::Create {
            out,
            inputs,
            mp4_cover,
            mp4_force_largesize,
            creds,
            kdf_profile,
            with_recovery_key,
            chunk_size,
            created_unix_ms,
        } => {
            if !json_mode && kdf_profile == KdfProfile::LowMemory {
                eprintln!(
                    "Low-memory mode makes password guessing easier. Use the standard profile when possible."
                );
            }

            // P1-06-R2-CARBON-BLK-01: validate ALL source path ancestors WITHOUT following symlinks
            // BEFORE any SameSourceTarget check or file scanning!
            let sources = collect_source_inputs(&inputs)?;
            let target_eid = entity_identity_no_follow(&out);
            if let Some(ref teid) = target_eid {
                if sources.iter().any(|s| s.entity_id.as_ref() == Some(teid)) {
                    return Err(ApateError::same_source_target(
                        "create_same_source_target",
                        "output archive path resolves to the same entity as an input source",
                    ));
                }
            }

            // Optional public MP4 cover pre-check (blocks SameSourceTarget and invalid covers BEFORE
            // writing a single byte; NEVER silently falls back to standalone `.velune`!).
            let validated_cover = if let Some(ref cover_path) = mp4_cover {
                if paths_are_same_file(cover_path, &out) {
                    return Err(ApateError::same_source_target(
                        "create_mp4_same_cover_target",
                        "output archive path resolves to the same entity as --mp4-cover",
                    ));
                }
                let cover_reader = Arc::new(FileRandomReadAt::open(cover_path)?);
                if let (Some(ref teid), Some(ceid)) = (&target_eid, cover_reader.entity_id()) {
                    if teid == &ceid {
                        return Err(ApateError::same_source_target(
                            "create_mp4_same_cover_target",
                            "output archive path resolves to the same entity as --mp4-cover",
                        ));
                    }
                }
                let cover_val =
                    validate_cover_mp4_for_wrap(cover_reader.as_ref(), &budget, &cancel)?;
                if cover_val
                    .mp4_box_count
                    .checked_add(1)
                    .map(|n| n > budget.max_mp4_top_level_boxes)
                    .unwrap_or(true)
                {
                    return Err(ApateError::resource_limit(
                        "mp4_wrapped_box_count_exceeds_budget",
                        "wrapped MP4 top-level box count (cover + uuid) exceeds budget",
                        Some(cover_val.mp4_box_count as u64 + 1),
                    ));
                }
                Some(cover_reader)
            } else {
                None
            };

            let options = CreateOptions {
                chunk_size,
                enable_recovery_key: with_recovery_key,
                kdf_profile,
                created_unix_ms,
            };
            let target_caps = TargetCapabilities {
                target_entity_id: target_eid.clone(),
                supports_readback: true,
            };
            let plan = plan_create(
                &sources,
                &AppearanceSpec::StandaloneApate,
                &target_caps,
                &options,
                &budget,
                &cancel,
            )?;

            let mut output_bytes = plan.estimated_archive_bytes;
            if let Some(ref cover) = validated_cover {
                output_bytes = wrapped_len(cover.len(), output_bytes, mp4_force_largesize)?;
            }
            space(&out, output_bytes)?;
            let passphrase = creds.load_passphrase_bytes()?;
            let create_creds = CreateCredentials {
                passphrase,
                kdf_profile,
                enable_recovery_key: with_recovery_key,
            };

            let mut progress = terminal::Feedback::new("Encrypting", json_mode);
            let (result, mp4_meta) = if let Some(cover_reader) = validated_cover {
                let sink = FsArchiveTargetSink::create_new(out)?;
                let wrap_opts = WrapOptions {
                    force_largesize: mp4_force_largesize,
                };
                let mp4_res = create_mp4_wrapped(
                    &plan,
                    &create_creds,
                    cover_reader,
                    &wrap_opts,
                    &budget,
                    target_eid.as_ref(),
                    sink,
                    &mut progress,
                    &cancel,
                )?;
                let meta = (
                    mp4_res.total_mp4_len,
                    mp4_res.cover_len,
                    mp4_res.box_offset,
                    mp4_res.box_len,
                    mp4_res.payload_offset,
                    mp4_res.payload_len,
                    mp4_res.used_largesize,
                    mp4_res.mp4_box_count,
                );
                (mp4_res.create_result, Some(meta))
            } else {
                let mut sink = FsArchiveTargetSink::create_new(out)?;
                let res = create(
                    &plan,
                    &create_creds,
                    &AppearanceSpec::StandaloneApate,
                    &mut sink,
                    &mut progress,
                    &cancel,
                )?;
                (res, None)
            };

            drop(progress);
            if json_mode {
                let excluded: Vec<JsonVal> = plan
                    .excluded_items
                    .iter()
                    .map(|ex| {
                        JsonVal::Obj(vec![
                            ("rel_path", JsonVal::Str(ex.rel_path.clone())),
                            ("reason", JsonVal::Str(ex.reason.code_str().to_owned())),
                        ])
                    })
                    .collect();
                let mut fields = vec![
                    ("ok", JsonVal::Bool(true)),
                    (
                        "container_type",
                        JsonVal::Str(if mp4_meta.is_some() {
                            "mp4_uuid".to_owned()
                        } else {
                            "standalone".to_owned()
                        }),
                    ),
                    (
                        "snapshot_id",
                        JsonVal::Str(hex_encode(&result.snapshot_id)),
                    ),
                    ("archive_total_len", JsonVal::U64(result.archive_total_len)),
                    ("dir_count", JsonVal::U64(result.dir_count as u64)),
                    ("file_count", JsonVal::U64(result.file_count as u64)),
                    (
                        "thumbnail_count",
                        JsonVal::U64(result.thumbnail_count as u64),
                    ),
                    (
                        "kdf_profile",
                        JsonVal::Str(kdf_profile.name().to_owned()),
                    ),
                    (
                        "kdf_warning",
                        match kdf_profile {
                            KdfProfile::LowMemory => JsonVal::Str(
                                "LowMemory Argon2id profile (19 MiB, t=2, p=1) provides reduced offline brute-force resistance compared to Standard (64 MiB, t=3, p=1).".to_owned(),
                            ),
                            KdfProfile::Standard => JsonVal::Null,
                        },
                    ),
                    (
                        "verification_status",
                        JsonVal::Str(result.verification_status.name().to_owned()),
                    ),
                    (
                        "recovery_key",
                        match result.recovery_key {
                            Some(rk) => JsonVal::SecretStr(rk),
                            None => JsonVal::Null,
                        },
                    ),
                    ("excluded_items", JsonVal::Arr(excluded)),
                ];
                if let Some((
                    total_mp4_len,
                    cover_len,
                    box_offset,
                    box_len,
                    payload_offset,
                    payload_len,
                    used_largesize,
                    mp4_box_count,
                )) = mp4_meta
                {
                    fields.push(("total_mp4_len", JsonVal::U64(total_mp4_len)));
                    fields.push(("cover_len", JsonVal::U64(cover_len)));
                    fields.push(("box_offset", JsonVal::U64(box_offset)));
                    fields.push(("box_len", JsonVal::U64(box_len)));
                    fields.push(("box_payload_offset", JsonVal::U64(payload_offset)));
                    fields.push(("box_payload_len", JsonVal::U64(payload_len)));
                    fields.push(("used_largesize", JsonVal::Bool(used_largesize)));
                    fields.push(("mp4_box_count", JsonVal::U64(mp4_box_count as u64)));
                    fields.push(("appearance_note", appearance_note_json(true)));
                } else {
                    fields.push(("appearance_note", JsonVal::Null));
                }
                let obj = JsonVal::Obj(fields);
                let serialized = obj.to_zeroizing_json_string();
                let mut stdout = io::stdout().lock();
                stdout
                    .write_all(serialized.as_bytes())
                    .and_then(|_| stdout.write_all(b"\n"))
                    .and_then(|_| stdout.flush())
                    .map_err(|e| ApateError::from_io_error(&e, "stdout_write_failed"))?;
            } else {
                if let Some((total, ..)) = mp4_meta {
                    println!(
                        "Saved an encrypted file with an MP4 cover · {} bytes",
                        total
                    );
                    println!("Anyone can view the cover. Verification checks only the encrypted contents.");
                } else {
                    println!(
                        "Saved an encrypted file · {} bytes · {} folders · {} files",
                        result.archive_total_len, result.dir_count, result.file_count
                    );
                    println!("Open it again with velune verify to check your copy.");
                }
                if !plan.excluded_items.is_empty() {
                    println!(
                        "Skipped {} item(s). Symbolic links are excluded.",
                        plan.excluded_items.len()
                    );
                }
                if let Some(rk) = result.recovery_key {
                    let mut stdout = io::stdout().lock();
                    stdout
                        .write_all(b"Recovery key (shown once). Keep it offline, separate from your file.\n")
                        .and_then(|_| stdout.write_all(rk.as_bytes()))
                        .and_then(|_| stdout.write_all(b"\n"))
                        .and_then(|_| stdout.flush())
                        .map_err(|e| ApateError::from_io_error(&e, "stdout_write_failed"))?;
                }
            }
            Ok(STATUS_OK)
        }

        Command::RewrapMp4 {
            input,
            mp4_cover,
            out,
            mp4_force_largesize,
            creds,
        } => {
            if paths_are_same_file(&input, &out) || paths_are_same_file(&mp4_cover, &out) {
                return Err(ApateError::same_source_target(
                    "rewrap_mp4_same_source_target",
                    "rewrap-mp4 output path resolves to the same file as --in or --mp4-cover",
                ));
            }
            let target_eid = entity_identity_no_follow(&out);
            let archive_reader = Arc::new(FileRandomReadAt::open(&input)?);
            let cover_reader = Arc::new(FileRandomReadAt::open(&mp4_cover)?);
            if let Some(ref teid) = target_eid {
                if archive_reader.entity_id().as_ref() == Some(teid)
                    || cover_reader.entity_id().as_ref() == Some(teid)
                {
                    return Err(ApateError::same_source_target(
                        "rewrap_mp4_same_source_target",
                        "rewrap-mp4 output path resolves to the same entity as --in or --mp4-cover",
                    ));
                }
            }

            // Pre-validate source archive and new cover BEFORE creating output temp file.
            let opened_pre = open_apate_payload(
                Arc::clone(&archive_reader) as Arc<dyn RandomReadAt>,
                &budget,
                &cancel,
            )?;
            let _ = PublicHeader::parse_and_validate(
                opened_pre.payload_source.as_ref(),
                &budget,
                &cancel,
                opened_pre.is_mp4_wrapped(),
            )?;
            let cover_val = validate_cover_mp4_for_wrap(cover_reader.as_ref(), &budget, &cancel)?;
            if cover_val
                .mp4_box_count
                .checked_add(1)
                .map(|n| n > budget.max_mp4_top_level_boxes)
                .unwrap_or(true)
            {
                return Err(ApateError::resource_limit(
                    "mp4_rewrap_box_count_exceeds_budget",
                    "rewrapped MP4 top-level box count exceeds budget",
                    Some(cover_val.mp4_box_count as u64 + 1),
                ));
            }

            space(
                &out,
                wrapped_len(
                    cover_reader.len(),
                    opened_pre.payload_source.len(),
                    mp4_force_largesize,
                )?,
            )?;
            let verify_cred = if creds.is_specified() {
                Some(creds.load_unlock_credential()?)
            } else {
                None
            };

            let mut sink = FsArchiveTargetSink::create_new(out)?;
            let mut progress = terminal::Feedback::new("Changing cover", json_mode);
            let res = rewrap_mp4_cover(
                archive_reader,
                cover_reader,
                &WrapOptions {
                    force_largesize: mp4_force_largesize,
                },
                &budget,
                target_eid.as_ref(),
                &mut sink,
                verify_cred,
                &mut progress,
                &cancel,
            )?;

            drop(progress);
            if json_mode {
                let obj = JsonVal::Obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("container_type", JsonVal::Str("mp4_uuid".to_owned())),
                    (
                        "source_was_mp4_wrapped",
                        JsonVal::Bool(res.source_was_mp4_wrapped),
                    ),
                    ("total_mp4_len", JsonVal::U64(res.total_mp4_len)),
                    ("cover_len", JsonVal::U64(res.cover_len)),
                    ("box_offset", JsonVal::U64(res.box_offset)),
                    ("box_len", JsonVal::U64(res.box_len)),
                    ("box_payload_offset", JsonVal::U64(res.payload_offset)),
                    ("box_payload_len", JsonVal::U64(res.payload_len)),
                    ("used_largesize", JsonVal::Bool(res.used_largesize)),
                    ("mp4_box_count", JsonVal::U64(res.mp4_box_count as u64)),
                    (
                        "verification_status",
                        JsonVal::Str(res.verification_status.name().to_owned()),
                    ),
                    ("appearance_note", appearance_note_json(true)),
                ]);
                println!("{}", obj.to_json_string());
            } else {
                println!("Changed the MP4 cover · {} bytes", res.total_mp4_len);
                println!("Anyone can view the cover. Verification checks only the encrypted contents.");
            }
            Ok(STATUS_OK)
        }

        Command::ExtractApate { input, out, creds } => {
            if paths_are_same_file(&input, &out) {
                return Err(ApateError::same_source_target(
                    "extract_apate_same_source_target",
                    "extract-velune output path resolves to the same file as --in",
                ));
            }
            let target_eid = entity_identity_no_follow(&out);
            let mp4_reader = Arc::new(FileRandomReadAt::open(&input)?);
            if let (Some(ref teid), Some(seid)) = (&target_eid, mp4_reader.entity_id()) {
                if teid == &seid {
                    return Err(ApateError::same_source_target(
                        "extract_apate_same_source_target",
                        "extract-velune output path resolves to the same entity as --in",
                    ));
                }
            }

            // Pre-validate MP4-wrapped source BEFORE creating output temp file.
            let opened_pre = open_apate_payload(
                Arc::clone(&mp4_reader) as Arc<dyn RandomReadAt>,
                &budget,
                &cancel,
            )?;
            if !opened_pre.is_mp4_wrapped() {
                return Err(ApateError::unsupported(
                    "extract_input_not_mp4_wrapped",
                    "extract-velune requires an MP4-wrapped Safe V2 input",
                ));
            }

            space(&out, opened_pre.payload_source.len())?;
            let verify_cred = if creds.is_specified() {
                Some(creds.load_unlock_credential()?)
            } else {
                None
            };

            let mut sink = FsArchiveTargetSink::create_new(out)?;
            let mut progress = terminal::Feedback::new("Saving encrypted file", json_mode);
            let res = extract_standalone_apate(
                mp4_reader,
                &budget,
                target_eid.as_ref(),
                &mut sink,
                verify_cred,
                &mut progress,
                &cancel,
            )?;

            drop(progress);
            if json_mode {
                let obj = JsonVal::Obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("container_type", JsonVal::Str("standalone".to_owned())),
                    ("payload_len", JsonVal::U64(res.payload_len)),
                    (
                        "source_mp4_box_count",
                        JsonVal::U64(res.source_mp4_box_count as u64),
                    ),
                    (
                        "source_used_largesize",
                        JsonVal::Bool(res.source_used_largesize),
                    ),
                    (
                        "verification_status",
                        JsonVal::Str(res.verification_status.name().to_owned()),
                    ),
                ]);
                println!("{}", obj.to_json_string());
            } else {
                println!(
                    "Saved the encrypted file without its cover · {} bytes",
                    res.payload_len
                );
            }
            Ok(STATUS_OK)
        }
    }
}

fn wrapped_len(cover: u64, payload: u64, force_largesize: bool) -> Result<u64, ApateError> {
    let header = apate_mp4::encode_apate_uuid_box_header_with_options(
        payload,
        &WrapOptions { force_largesize },
    )?;
    cover
        .checked_add(header.len())
        .and_then(|n| n.checked_add(payload))
        .ok_or_else(|| ApateError::resource_limit("lf_output_size", "Output length overflow", None))
}

fn space(path: &std::path::Path, bytes: u64) -> Result<(), ApateError> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        validate_output_parent_dir(parent)?;
        let stats = rustix::fs::statvfs(parent)
            .map_err(|_| ApateError::io("lf_volume", "Cannot check destination free space"))?;
        let available = stats.f_bavail.checked_mul(stats.f_frsize).ok_or_else(|| {
            ApateError::resource_limit("lf_free_space", "Volume size overflow", None)
        })?;
        apate_core::lf_stream::require_space(bytes, 0, available)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, bytes);
        Err(ApateError::unsupported(
            "lf_space",
            "Local archive writes require a supported Unix volume",
        ))
    }
}
