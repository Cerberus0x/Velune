//! Zero-dependency CLI argument parser for `apate-cli`.

use std::path::PathBuf;

use apate_core::{
    ApateError, Budget, DirOrFile, ExistingFilePolicy, InspectMode, KdfProfile, ListSort,
    RenamePolicy, TargetFsProfile,
};

use crate::passphrase::CredentialArgs;

#[derive(Debug)]
pub struct ParsedCli {
    pub json: bool,
    pub budget: Budget,
    pub command: Command,
}

#[derive(Debug)]
pub enum Command {
    Help,
    #[cfg(feature = "lf-lab")]
    Lab {
        files: Vec<String>,
        creds: CredentialArgs,
        cancel_file: Option<PathBuf>,
    },
    Inspect {
        input: PathBuf,
        mode: InspectMode,
    },
    List {
        input: PathBuf,
        creds: CredentialArgs,
        parent_id: Option<u64>,
        recursive: bool,
        kind_filter: Option<DirOrFile>,
        name_contains: Option<String>,
        sort_by: ListSort,
        offset: u32,
        limit: u32,
    },
    Export {
        input: PathBuf,
        creds: CredentialArgs,
        out_dir: PathBuf,
        items: Vec<u64>,
        dry_run: bool,
        target_fs: TargetFsProfile,
        existing_policy: ExistingFilePolicy,
        rename_policy: RenamePolicy,
    },
    Verify {
        input: PathBuf,
        creds: CredentialArgs,
    },
    ReadAt {
        input: PathBuf,
        creds: CredentialArgs,
        object_id: u64,
        offset: u64,
        len: u64,
        out_file: Option<PathBuf>,
    },
    Wrap {
        still: bool,
        input: PathBuf,
        cover: PathBuf,
        out: PathBuf,
        creds: CredentialArgs,
    },
    Create {
        out: PathBuf,
        inputs: Vec<PathBuf>,
        mp4_cover: Option<PathBuf>,
        mp4_force_largesize: bool,
        creds: CredentialArgs,
        kdf_profile: KdfProfile,
        with_recovery_key: bool,
        chunk_size: u32,
        created_unix_ms: i64,
    },
    RewrapMp4 {
        input: PathBuf,
        mp4_cover: PathBuf,
        out: PathBuf,
        mp4_force_largesize: bool,
        creds: CredentialArgs,
    },
    ExtractApate {
        input: PathBuf,
        out: PathBuf,
        creds: CredentialArgs,
    },
    GenRecoveryKey,
}

pub fn help_text() -> &'static str {
    "Velune · Offline file tools
Encrypt files and open them on another device. Send the original file when sharing.

  velune <command> [options]
  velune --version
  velune --help-zh                中文使用说明

Try a round trip on macOS or Linux
  velune create --out trip.velune --with-recovery-key sunset.jpg
  velune wrap --input trip.velune --cover coast.jpg --out journey.jpg
  velune verify journey.jpg
  velune ls trip.velune
  velune export --dry-run --out-dir restored trip.velune
  velune export --out-dir restored trip.velune

Existing .apate files still open. The extract-apate command also remains available.

Commands
  inspect <file>                  Show public information without opening the contents
  ls | list <file>                Browse files and folders
  verify <file>                   Check every encrypted file, excluding the public cover
  export --out-dir <dir> <file>   Save unencrypted copies in a new folder
  read-at --object-id <id> --offset <n> --len <n> [--out <file>] <input>
                                  Read part of a file. Without --out, stdout carries raw bytes.
  create [--out <file>] <inputs...> Encrypt files or folders without a cover (Unix)
  wrap --input <file.velune> --cover <cover> --out <file>
                                    Put an encrypted file inside a public cover (Unix)
  --jpeg-still                    With wrap, use only the main JPG image, omitting appended video or HDR layers.
  extract-velune --in <video.mp4> [--out <file.velune>]
                                  Save the encrypted file without its MP4 cover (Unix)
  gen-recovery-key                Print a new key. It cannot open an existing file.

On Windows use recovery commands with a credential file and a new local folder.
Send the original file through cloud drives or messaging apps.

Browsing
  inspect --mode auto|safe-v2-only|legacy-v1-only
  ls --kind file|dir --name-contains <text> --parent-id <id> --no-recursive
  ls --sort object-id|name|capture-time|mtime --offset <n> --limit <n>

Common options
  --json                          Structured JSON output
  --budget standard|restricted    Select budget preset (default: standard)
  --max-kdf-mem-kib <N>           Limit password processing memory in KiB
  --max-manifest-bytes <N>        Limit the file index in bytes
  --max-thumbnail-bytes <N>       Limit preview reads in bytes
  --max-chunk-size <N>            Limit chunk size in bytes
  --max-header-bytes <N>          Limit header size in bytes
  --max-dir-depth <N>             Limit folder depth
  --max-mp4-top-level-boxes <N>   Limit MP4 top-level boxes (up to 262144)

Unlocking files
  In a Unix terminal, enter your password when asked. Input stays hidden.
  With a file or pipe, every UTF-8 byte counts, including a final newline.
  --passphrase-file <PATH>        Read password from file
  --passphrase-env <VAR>          Read password from env var
  --passphrase-fd <FD>            Read password from Unix fd
  --passphrase-stdin              Read password from stdin
  --recovery-key-file <PATH>      Read a saved recovery key from a file
  --recovery-key-env <VAR>        Read recovery key from env var

Putting a cover on a file (Unix)
  velune wrap --input trip.velune --cover cover.png --out trip.png --passphrase-stdin
                                  Covers: PNG, JPEG, GIF, PDF, MKV, MP4 and MOV files.
                                  The result is verified with your credential before it is saved.
                                  Anyone can view the cover. The files inside stay encrypted.
                                  Keep the original .velune file separately.

Creating a file (Unix)
  --out <file>                    Default: Velune.velune. Existing files are never replaced.
  --kdf-profile standard|low-memory  Argon2id profile (default: standard)
  --with-recovery-key             Show a recovery key once. Store it separately.
  --chunk-size <BYTES>            Power-of-two chunk size 16384..=4194304 (default: 65536)
  --created-unix-ms <I64>         Optional UTC ms timestamp (0 = omit, default: 0)

Exporting files
  --out-dir <DIR>                 Save copies in this folder
  --item <OBJECT_ID>              Save one item. Repeat to select more, omit for all.
  --dry-run | --plan-only         Review names and conflicts without saving
  --target-fs auto|windows|macos|linux|android-saf|cross-platform
  --existing fail|skip|rename     Choose how to handle existing files (default: fail)
  --reject-rename                 Stop if a name needs to change
"
}

fn next_val(args: &[String], idx: &mut usize) -> Result<String, ApateError> {
    *idx += 1;
    args.get(*idx).cloned().ok_or_else(|| {
        ApateError::invalid_argument("missing_option_value", "CLI option requires a value")
    })
}

fn parse_u64_arg(s: &str) -> Result<u64, ApateError> {
    s.parse::<u64>()
        .map_err(|_| ApateError::invalid_argument("invalid_u64_arg", "expected unsigned integer"))
}

fn parse_u32_arg(s: &str) -> Result<u32, ApateError> {
    s.parse::<u32>().map_err(|_| {
        ApateError::invalid_argument("invalid_u32_arg", "expected 32-bit unsigned integer")
    })
}

fn parse_u16_arg(s: &str) -> Result<u16, ApateError> {
    s.parse::<u16>().map_err(|_| {
        ApateError::invalid_argument("invalid_u16_arg", "expected 16-bit unsigned integer")
    })
}

fn parse_i64_arg(s: &str) -> Result<i64, ApateError> {
    s.parse::<i64>().map_err(|_| {
        ApateError::invalid_argument("invalid_i64_arg", "expected signed 64-bit integer")
    })
}

pub(super) fn try_parse_common_flag(
    args: &[String],
    idx: &mut usize,
    json: &mut bool,
    budget: &mut Budget,
    creds: Option<&mut CredentialArgs>,
) -> Result<bool, ApateError> {
    match args[*idx].as_str() {
        "--json" => {
            *json = true;
            Ok(true)
        }
        "--budget" => {
            let v = next_val(args, idx)?;
            *budget = match v.as_str() {
                "standard" => Budget::standard(),
                "restricted" => Budget::restricted(),
                _ => {
                    return Err(ApateError::invalid_argument(
                        "invalid_budget_preset",
                        "budget preset must be 'standard' or 'restricted'",
                    ))
                }
            };
            Ok(true)
        }
        "--max-kdf-mem-kib" => {
            budget.max_kdf_mem_kib = parse_u32_arg(&next_val(args, idx)?)?;
            Ok(true)
        }
        "--max-manifest-bytes" => {
            budget.max_manifest_bytes = parse_u64_arg(&next_val(args, idx)?)?;
            Ok(true)
        }
        "--max-thumbnail-bytes" => {
            budget.max_thumbnail_bytes = parse_u32_arg(&next_val(args, idx)?)?;
            Ok(true)
        }
        "--max-chunk-size" => {
            budget.max_chunk_size = parse_u32_arg(&next_val(args, idx)?)?;
            Ok(true)
        }
        "--max-header-bytes" => {
            budget.max_header_bytes = parse_u32_arg(&next_val(args, idx)?)?;
            Ok(true)
        }
        "--max-dir-depth" => {
            budget.max_dir_depth = parse_u16_arg(&next_val(args, idx)?)?;
            Ok(true)
        }
        "--max-mp4-top-level-boxes" => {
            budget.max_mp4_top_level_boxes = parse_u32_arg(&next_val(args, idx)?)?;
            Ok(true)
        }
        "--passphrase-file" => {
            let c = creds.ok_or_else(|| {
                ApateError::invalid_argument("unexpected_option", "credential flag not valid here")
            })?;
            c.passphrase_file = Some(PathBuf::from(next_val(args, idx)?));
            Ok(true)
        }
        "--passphrase-env" => {
            let c = creds.ok_or_else(|| {
                ApateError::invalid_argument("unexpected_option", "credential flag not valid here")
            })?;
            c.passphrase_env = Some(next_val(args, idx)?);
            Ok(true)
        }
        "--passphrase-fd" => {
            let c = creds.ok_or_else(|| {
                ApateError::invalid_argument("unexpected_option", "credential flag not valid here")
            })?;
            c.passphrase_fd = Some(parse_u32_arg(&next_val(args, idx)?)?);
            Ok(true)
        }
        "--passphrase-stdin" => {
            let c = creds.ok_or_else(|| {
                ApateError::invalid_argument("unexpected_option", "credential flag not valid here")
            })?;
            c.passphrase_stdin = true;
            Ok(true)
        }
        "--recovery-key-file" => {
            let c = creds.ok_or_else(|| {
                ApateError::invalid_argument("unexpected_option", "credential flag not valid here")
            })?;
            c.recovery_key_file = Some(PathBuf::from(next_val(args, idx)?));
            Ok(true)
        }
        "--recovery-key-env" => {
            let c = creds.ok_or_else(|| {
                ApateError::invalid_argument("unexpected_option", "credential flag not valid here")
            })?;
            c.recovery_key_env = Some(next_val(args, idx)?);
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub fn parse_args(args: &[String]) -> Result<ParsedCli, ApateError> {
    let mut json = false;
    let mut budget = Budget::standard();

    if args.len() < 2 {
        return Ok(ParsedCli {
            json,
            budget,
            command: Command::Help,
        });
    }

    // Allow leading --json before subcommand as well.
    let mut sub_idx = 1;
    while sub_idx < args.len() && args[sub_idx] == "--json" {
        json = true;
        sub_idx += 1;
    }
    if sub_idx >= args.len() {
        return Ok(ParsedCli {
            json,
            budget,
            command: Command::Help,
        });
    }

    let sub = args[sub_idx].as_str();
    if !cfg!(feature = "mp4-lab") && sub == "rewrap-mp4" {
        return Err(ApateError::unsupported(
            "mp4_write_disabled",
            "Use velune wrap with a standard encrypted file and an MP4 cover.",
        ));
    }
    if cfg!(windows)
        && matches!(
            sub,
            "create" | "wrap" | "rewrap-mp4" | "extract-apate" | "extract-velune"
        )
    {
        return Err(ApateError::unsupported(
            "windows_recovery",
            "Windows supports list, verify and export to a new local folder",
        ));
    }
    if matches!(sub, "-h" | "--help" | "help") {
        return Ok(ParsedCli {
            json,
            budget,
            command: Command::Help,
        });
    }

    let mut i = sub_idx + 1;
    match sub {
        #[cfg(feature = "lf-lab")]
        "lf-wrap" | "lf-extract" | "lf-probe" => crate::lf::parse(args, i, json, budget),
        "inspect" => {
            let mut mode = InspectMode::Auto;
            let mut input: Option<PathBuf> = None;
            while i < args.len() {
                if try_parse_common_flag(args, &mut i, &mut json, &mut budget, None)? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--mode" => {
                        let v = next_val(args, &mut i)?;
                        mode =
                            match v.as_str() {
                                "auto" => InspectMode::Auto,
                                "safe-v2-only" => InspectMode::SafeV2Only,
                                "legacy-v1-only" => InspectMode::LegacyV1Only,
                                _ => return Err(ApateError::invalid_argument(
                                    "invalid_inspect_mode",
                                    "inspect mode must be auto, safe-v2-only, or legacy-v1-only",
                                )),
                            };
                    }
                    s if s.starts_with('-') => {
                        return Err(ApateError::invalid_argument(
                            "unknown_option",
                            "unrecognized option for inspect",
                        ));
                    }
                    _ => {
                        if input.is_some() {
                            return Err(ApateError::invalid_argument(
                                "extra_positional_arg",
                                "inspect accepts exactly one input path",
                            ));
                        }
                        input = Some(PathBuf::from(&args[i]));
                    }
                }
                i += 1;
            }
            let input = input.ok_or_else(|| {
                ApateError::invalid_argument("missing_input", "inspect requires an <INPUT> path")
            })?;
            Ok(ParsedCli {
                json,
                budget,
                command: Command::Inspect { input, mode },
            })
        }

        "ls" | "list" => {
            let mut creds = CredentialArgs::default();
            let mut parent_id: Option<u64> = None;
            let mut recursive = true;
            let mut kind_filter: Option<DirOrFile> = None;
            let mut name_contains: Option<String> = None;
            let mut sort_by = ListSort::ObjectIdAsc;
            let mut offset: u32 = 0;
            let mut limit: u32 = apate_core::constants::MAX_LIST_PAGE_LIMIT;
            let mut input: Option<PathBuf> = None;

            while i < args.len() {
                if try_parse_common_flag(args, &mut i, &mut json, &mut budget, Some(&mut creds))? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--parent-id" => {
                        parent_id = Some(parse_u64_arg(&next_val(args, &mut i)?)?);
                    }
                    "--recursive" => recursive = true,
                    "--no-recursive" => recursive = false,
                    "--kind" => {
                        let v = next_val(args, &mut i)?;
                        kind_filter = Some(match v.as_str() {
                            "dir" => DirOrFile::Dir,
                            "file" => DirOrFile::File,
                            _ => {
                                return Err(ApateError::invalid_argument(
                                    "invalid_kind_filter",
                                    "kind must be 'dir' or 'file'",
                                ))
                            }
                        });
                    }
                    "--name-contains" => {
                        name_contains = Some(next_val(args, &mut i)?);
                    }
                    "--sort" => {
                        let v = next_val(args, &mut i)?;
                        sort_by = match v.as_str() {
                            "object-id" => ListSort::ObjectIdAsc,
                            "name" => ListSort::NameAsc,
                            "capture-time" => ListSort::CaptureTimeDesc,
                            "mtime" => ListSort::MtimeDesc,
                            _ => {
                                return Err(ApateError::invalid_argument(
                                    "invalid_sort",
                                    "sort must be object-id, name, capture-time, or mtime",
                                ))
                            }
                        };
                    }
                    "--offset" => offset = parse_u32_arg(&next_val(args, &mut i)?)?,
                    "--limit" => limit = parse_u32_arg(&next_val(args, &mut i)?)?,
                    s if s.starts_with('-') => {
                        return Err(ApateError::invalid_argument(
                            "unknown_option",
                            "unrecognized option for ls",
                        ));
                    }
                    _ => {
                        if input.is_some() {
                            return Err(ApateError::invalid_argument(
                                "extra_positional_arg",
                                "ls accepts exactly one input path",
                            ));
                        }
                        input = Some(PathBuf::from(&args[i]));
                    }
                }
                i += 1;
            }
            let input = input.ok_or_else(|| {
                ApateError::invalid_argument("missing_input", "ls requires an <INPUT> path")
            })?;
            Ok(ParsedCli {
                json,
                budget,
                command: Command::List {
                    input,
                    creds,
                    parent_id,
                    recursive,
                    kind_filter,
                    name_contains,
                    sort_by,
                    offset,
                    limit,
                },
            })
        }

        "export" => {
            let mut creds = CredentialArgs::default();
            let mut out_dir: Option<PathBuf> = None;
            let mut items: Vec<u64> = Vec::new();
            let mut dry_run = false;
            let mut target_fs = TargetFsProfile::host_default();
            let mut existing_policy = ExistingFilePolicy::Fail;
            let mut rename_policy = RenamePolicy::SanitizeAndDisambiguate;
            let mut input: Option<PathBuf> = None;

            while i < args.len() {
                if try_parse_common_flag(args, &mut i, &mut json, &mut budget, Some(&mut creds))? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--out-dir" => out_dir = Some(PathBuf::from(next_val(args, &mut i)?)),
                    "--item" => items.push(parse_u64_arg(&next_val(args, &mut i)?)?),
                    "--dry-run" | "--plan-only" => dry_run = true,
                    "--reject-rename" => rename_policy = RenamePolicy::RejectRename,
                    "--target-fs" => {
                        let v = next_val(args, &mut i)?;
                        target_fs = match v.as_str() {
                            "auto" => TargetFsProfile::host_default(),
                            "windows" => TargetFsProfile::windows(),
                            "macos" => TargetFsProfile::macos(),
                            "linux" => TargetFsProfile::linux(),
                            "android-saf" => TargetFsProfile::android_saf(),
                            "cross-platform" => TargetFsProfile::cross_platform(),
                            _ => {
                                return Err(ApateError::invalid_argument(
                                    "invalid_target_fs",
                                    "target-fs must be auto, windows, macos, linux, android-saf, or cross-platform",
                                ))
                            }
                        };
                    }
                    "--existing" => {
                        let v = next_val(args, &mut i)?;
                        existing_policy = match v.as_str() {
                            "fail" => ExistingFilePolicy::Fail,
                            "skip" => ExistingFilePolicy::Skip,
                            "rename" => ExistingFilePolicy::RenameWithSuffix,
                            _ => {
                                return Err(ApateError::invalid_argument(
                                    "invalid_existing_policy",
                                    "existing policy must be fail, skip, or rename",
                                ))
                            }
                        };
                    }
                    s if s.starts_with('-') => {
                        return Err(ApateError::invalid_argument(
                            "unknown_option",
                            "unrecognized option for export",
                        ));
                    }
                    _ => {
                        if input.is_some() {
                            return Err(ApateError::invalid_argument(
                                "extra_positional_arg",
                                "export accepts exactly one input archive",
                            ));
                        }
                        input = Some(PathBuf::from(&args[i]));
                    }
                }
                i += 1;
            }
            let input = input.ok_or_else(|| {
                ApateError::invalid_argument("missing_input", "export requires an <INPUT> archive")
            })?;
            let out_dir = match out_dir {
                Some(d) => d,
                None if dry_run => PathBuf::from("."),
                None => {
                    return Err(ApateError::invalid_argument(
                        "missing_out_dir",
                        "export requires --out-dir <DIR>",
                    ))
                }
            };
            Ok(ParsedCli {
                json,
                budget,
                command: Command::Export {
                    input,
                    creds,
                    out_dir,
                    items,
                    dry_run,
                    target_fs,
                    existing_policy,
                    rename_policy,
                },
            })
        }

        "verify" => {
            let mut creds = CredentialArgs::default();
            let mut input: Option<PathBuf> = None;
            while i < args.len() {
                if try_parse_common_flag(args, &mut i, &mut json, &mut budget, Some(&mut creds))? {
                    i += 1;
                    continue;
                }
                if args[i].starts_with('-') {
                    return Err(ApateError::invalid_argument(
                        "unknown_option",
                        "unrecognized option for verify",
                    ));
                }
                if input.is_some() {
                    return Err(ApateError::invalid_argument(
                        "extra_positional_arg",
                        "verify accepts exactly one input path",
                    ));
                }
                input = Some(PathBuf::from(&args[i]));
                i += 1;
            }
            let input = input.ok_or_else(|| {
                ApateError::invalid_argument("missing_input", "verify requires an <INPUT> path")
            })?;
            Ok(ParsedCli {
                json,
                budget,
                command: Command::Verify { input, creds },
            })
        }

        "read-at" => {
            let mut creds = CredentialArgs::default();
            let mut object_id: Option<u64> = None;
            let mut offset: Option<u64> = None;
            let mut len: Option<u64> = None;
            let mut out_file: Option<PathBuf> = None;
            let mut input: Option<PathBuf> = None;

            while i < args.len() {
                if try_parse_common_flag(args, &mut i, &mut json, &mut budget, Some(&mut creds))? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--object-id" => object_id = Some(parse_u64_arg(&next_val(args, &mut i)?)?),
                    "--offset" => offset = Some(parse_u64_arg(&next_val(args, &mut i)?)?),
                    "--len" => len = Some(parse_u64_arg(&next_val(args, &mut i)?)?),
                    "--out" => out_file = Some(PathBuf::from(next_val(args, &mut i)?)),
                    s if s.starts_with('-') => {
                        return Err(ApateError::invalid_argument(
                            "unknown_option",
                            "unrecognized option for read-at",
                        ));
                    }
                    _ => {
                        if input.is_some() {
                            return Err(ApateError::invalid_argument(
                                "extra_positional_arg",
                                "read-at accepts exactly one input archive",
                            ));
                        }
                        input = Some(PathBuf::from(&args[i]));
                    }
                }
                i += 1;
            }

            let input = input.ok_or_else(|| {
                ApateError::invalid_argument("missing_input", "read-at requires an <INPUT> archive")
            })?;
            let object_id = object_id.ok_or_else(|| {
                ApateError::invalid_argument("missing_object_id", "read-at requires --object-id")
            })?;
            let offset = offset.ok_or_else(|| {
                ApateError::invalid_argument("missing_offset", "read-at requires --offset")
            })?;
            let len = len.ok_or_else(|| {
                ApateError::invalid_argument("missing_len", "read-at requires --len")
            })?;

            Ok(ParsedCli {
                json,
                budget,
                command: Command::ReadAt {
                    input,
                    creds,
                    object_id,
                    offset,
                    len,
                    out_file,
                },
            })
        }

        "wrap" => {
            if !cfg!(feature = "covers") {
                return Err(ApateError::unsupported(
                    "cover_wrap_disabled",
                    "Cover wrapping is disabled in this build. Create a standalone .velune snapshot.",
                ));
            }
            let mut creds = CredentialArgs::default();
            let mut input: Option<PathBuf> = None;
            let mut still = false;
            let mut cover: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;
            while i < args.len() {
                if try_parse_common_flag(args, &mut i, &mut json, &mut budget, Some(&mut creds))? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--input" | "--in" => {
                        if input.is_some() {
                            return Err(ApateError::invalid_argument(
                                "duplicate_in_option",
                                "wrap accepts only one input archive",
                            ));
                        }
                        input = Some(PathBuf::from(next_val(args, &mut i)?));
                    }
                    "--jpeg-still" if !still => still = true,
                    "--cover" => {
                        if cover.is_some() {
                            return Err(ApateError::invalid_argument(
                                "duplicate_cover_option",
                                "wrap accepts only one cover file",
                            ));
                        }
                        cover = Some(PathBuf::from(next_val(args, &mut i)?));
                    }
                    "--out" => {
                        if out.is_some() {
                            return Err(ApateError::invalid_argument(
                                "duplicate_out_option",
                                "wrap accepts only one output file",
                            ));
                        }
                        out = Some(PathBuf::from(next_val(args, &mut i)?));
                    }
                    s if s.starts_with('-') => {
                        return Err(ApateError::invalid_argument(
                            "unknown_option",
                            "unrecognized option for wrap",
                        ));
                    }
                    _ => {
                        return Err(ApateError::invalid_argument(
                            "extra_positional_arg",
                            "wrap uses --input, --cover and --out options",
                        ));
                    }
                }
                i += 1;
            }
            let input = input.ok_or_else(|| {
                ApateError::invalid_argument("missing_input", "wrap requires --input <ARCHIVE>")
            })?;
            let cover = cover.ok_or_else(|| {
                ApateError::invalid_argument("missing_cover", "wrap requires --cover <FILE>")
            })?;
            let out = out.ok_or_else(|| {
                ApateError::invalid_argument("missing_out", "wrap requires --out <FILE>")
            })?;
            Ok(ParsedCli {
                json,
                budget,
                command: Command::Wrap {
                    still,
                    input,
                    cover,
                    out,
                    creds,
                },
            })
        }

        "create" => {
            let mut creds = CredentialArgs::default();
            let mut out: Option<PathBuf> = None;
            let mut mp4_cover: Option<PathBuf> = None;
            let mut mp4_force_largesize = false;
            let mut inputs: Vec<PathBuf> = Vec::new();
            let mut kdf_profile = KdfProfile::Standard;
            let mut with_recovery_key = false;
            let mut chunk_size = apate_core::constants::DEFAULT_CHUNK_SIZE;
            let mut created_unix_ms: i64 = 0;

            while i < args.len() {
                if try_parse_common_flag(args, &mut i, &mut json, &mut budget, Some(&mut creds))? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--out" => out = Some(PathBuf::from(next_val(args, &mut i)?)),
                    "--mp4-cover" | "--mp4-force-largesize" if !cfg!(feature = "mp4-lab") => {
                        return Err(ApateError::unsupported(
                            "mp4_write_disabled",
                            "Use velune wrap with a standard encrypted file and an MP4 cover.",
                        ));
                    }
                    "--mp4-cover" => mp4_cover = Some(PathBuf::from(next_val(args, &mut i)?)),
                    "--mp4-force-largesize" => mp4_force_largesize = true,
                    "--kdf-profile" | "--kdf" => {
                        let v = next_val(args, &mut i)?;
                        kdf_profile = match v.as_str() {
                            "standard" => KdfProfile::Standard,
                            "low-memory" => KdfProfile::LowMemory,
                            _ => {
                                return Err(ApateError::invalid_argument(
                                    "invalid_kdf_profile",
                                    "kdf-profile must be 'standard' or 'low-memory'",
                                ))
                            }
                        };
                    }
                    "--with-recovery-key" | "--recovery-key" => with_recovery_key = true,
                    "--chunk-size" => chunk_size = parse_u32_arg(&next_val(args, &mut i)?)?,
                    "--created-unix-ms" => {
                        created_unix_ms = parse_i64_arg(&next_val(args, &mut i)?)?
                    }
                    "--" => {
                        i += 1;
                        while i < args.len() {
                            inputs.push(PathBuf::from(&args[i]));
                            i += 1;
                        }
                        break;
                    }
                    s if s.starts_with('-') => {
                        return Err(ApateError::invalid_argument(
                            "unknown_option",
                            "unrecognized option for create",
                        ));
                    }
                    _ => inputs.push(PathBuf::from(&args[i])),
                }
                i += 1;
            }
            let out = match out {
                Some(path) => path,
                None if mp4_cover.is_some() => {
                    return Err(ApateError::invalid_argument(
                        "missing_out",
                        "choose an MP4 output with --out",
                    ));
                }
                None => PathBuf::from("Velune.velune"),
            };
            if mp4_force_largesize && mp4_cover.is_none() {
                return Err(ApateError::invalid_argument(
                    "largesize_without_mp4_cover",
                    "--mp4-force-largesize requires --mp4-cover <COVER.MP4>",
                ));
            }
            Ok(ParsedCli {
                json,
                budget,
                command: Command::Create {
                    out,
                    inputs,
                    mp4_cover,
                    mp4_force_largesize,
                    creds,
                    kdf_profile,
                    with_recovery_key,
                    chunk_size,
                    created_unix_ms,
                },
            })
        }

        "rewrap-mp4" => {
            let mut creds = CredentialArgs::default();
            let mut input: Option<PathBuf> = None;
            let mut mp4_cover: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;
            let mut mp4_force_largesize = false;

            while i < args.len() {
                if try_parse_common_flag(args, &mut i, &mut json, &mut budget, Some(&mut creds))? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--in" => {
                        if input.is_some() {
                            return Err(ApateError::invalid_argument(
                                "duplicate_in_option",
                                "rewrap-mp4 accepts only one input archive",
                            ));
                        }
                        input = Some(PathBuf::from(next_val(args, &mut i)?));
                    }
                    "--mp4-cover" => mp4_cover = Some(PathBuf::from(next_val(args, &mut i)?)),
                    "--out" => out = Some(PathBuf::from(next_val(args, &mut i)?)),
                    "--mp4-force-largesize" => mp4_force_largesize = true,
                    s if s.starts_with('-') => {
                        return Err(ApateError::invalid_argument(
                            "unknown_option",
                            "unrecognized option for rewrap-mp4",
                        ));
                    }
                    _ => {
                        if input.is_some() {
                            return Err(ApateError::invalid_argument(
                                "extra_positional_arg",
                                "rewrap-mp4 accepts at most one input archive",
                            ));
                        }
                        input = Some(PathBuf::from(&args[i]));
                    }
                }
                i += 1;
            }
            let input = input.ok_or_else(|| {
                ApateError::invalid_argument(
                    "missing_in",
                    "rewrap-mp4 requires --in <ARCHIVE_OR_MP4>",
                )
            })?;
            let mp4_cover = mp4_cover.ok_or_else(|| {
                ApateError::invalid_argument(
                    "missing_mp4_cover",
                    "rewrap-mp4 requires --mp4-cover <NEW_COVER.MP4>",
                )
            })?;
            let out = out.ok_or_else(|| {
                ApateError::invalid_argument(
                    "missing_out",
                    "rewrap-mp4 requires --out <TARGET.MP4>",
                )
            })?;
            Ok(ParsedCli {
                json,
                budget,
                command: Command::RewrapMp4 {
                    input,
                    mp4_cover,
                    out,
                    mp4_force_largesize,
                    creds,
                },
            })
        }

        "extract-velune" | "extract-apate" => {
            let mut creds = CredentialArgs::default();
            let mut input: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;

            while i < args.len() {
                if try_parse_common_flag(args, &mut i, &mut json, &mut budget, Some(&mut creds))? {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--in" => {
                        if input.is_some() {
                            return Err(ApateError::invalid_argument(
                                "duplicate_in_option",
                                "extract-velune accepts only one input MP4",
                            ));
                        }
                        input = Some(PathBuf::from(next_val(args, &mut i)?));
                    }
                    "--out" => out = Some(PathBuf::from(next_val(args, &mut i)?)),
                    s if s.starts_with('-') => {
                        return Err(ApateError::invalid_argument(
                            "unknown_option",
                            "unrecognized option for extract-velune",
                        ));
                    }
                    _ => {
                        if input.is_some() {
                            return Err(ApateError::invalid_argument(
                                "extra_positional_arg",
                                "extract-velune accepts at most one input MP4",
                            ));
                        }
                        input = Some(PathBuf::from(&args[i]));
                    }
                }
                i += 1;
            }
            let input = input.ok_or_else(|| {
                ApateError::invalid_argument(
                    "missing_in",
                    "extract-velune requires --in <WRAPPED.MP4>",
                )
            })?;
            let out = out.unwrap_or_else(|| PathBuf::from("Velune.velune"));
            Ok(ParsedCli {
                json,
                budget,
                command: Command::ExtractApate { input, out, creds },
            })
        }

        "gen-recovery-key" => {
            while i < args.len() {
                if try_parse_common_flag(args, &mut i, &mut json, &mut budget, None)? {
                    i += 1;
                    continue;
                }
                return Err(ApateError::invalid_argument(
                    "unknown_option",
                    "unrecognized argument for gen-recovery-key",
                ));
            }
            Ok(ParsedCli {
                json,
                budget,
                command: Command::GenRecoveryKey,
            })
        }

        _ => Err(ApateError::invalid_argument(
            "unknown_subcommand",
            "unrecognized CLI subcommand",
        )),
    }
}
