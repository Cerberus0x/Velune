//! Independent end-to-end integration tests for the compiled `apate-cli` binary
//! (Gemini Helium Extra).
//!
//! Run with:
//! `cargo test -p apate-cli --test helium_cli_integration`

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use apate_core::{
    create, export, format_recovery_key, lock, plan_create, plan_export, read_at, unlock,
    verify_all, ApateError, AppearanceSpec, Budget, CancelToken, CleanupReport, CreateCredentials,
    CreateOptions, EntityIdentity, ExportFileWriter, ExportPolicy, ExportSelection,
    ExportTargetSink, KdfProfile, MemoryArchiveSink, MemoryDataSource, NoopProgress, RandomReadAt,
    SourceInput, SourceInputKind, TargetCapabilities, TargetFsProfile, UnlockCredential,
    VerifyStatus,
};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;
use zeroize::Zeroizing;

/// Serializes in-process `apate_core::{create, unlock, verify_all}` calls across parallel test
/// threads because `apate-core` enforces a process-global `max_concurrent_kdf = 1` semaphore.
static IN_PROCESS_KDF_MUTEX: Mutex<()> = Mutex::new(());

fn with_kdf_lock<R>(f: impl FnOnce() -> R) -> R {
    let _g = IN_PROCESS_KDF_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_apate-cli")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        getrandom::getrandom(&mut rnd).unwrap();
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("apate_helium_cli_{prefix}_{hex}"));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sha256_bytes(data: &[u8]) -> String {
    let d: [u8; 32] = Sha256::digest(data).into();
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn deterministic_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed;
    while out.len() < len {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let bytes = (z ^ (z >> 31)).to_le_bytes();
        let rem = len - out.len();
        out.extend_from_slice(&bytes[..rem.min(8)]);
    }
    out
}

/// Snapshot directory tree relative paths -> `None` for DIR, `Some(sha256)` for FILE.
fn snapshot_tree(root: &Path) -> BTreeMap<String, Option<String>> {
    let mut map = BTreeMap::new();
    for entry in WalkDir::new(root).min_depth(1).sort_by_file_name() {
        let entry = entry.unwrap();
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if entry.file_type().is_dir() {
            map.insert(rel, None);
        } else {
            let bytes = fs::read(entry.path()).unwrap();
            map.insert(rel, Some(sha256_bytes(&bytes)));
        }
    }
    map
}

fn count_all_entries(root: &Path) -> usize {
    if !root.exists() {
        return 0;
    }
    WalkDir::new(root).min_depth(1).into_iter().count()
}

fn extract_json_str(json: &str, key: &str) -> String {
    let marker = format!("\"{key}\":\"");
    let start = json
        .find(&marker)
        .unwrap_or_else(|| panic!("key {key} not found in json: {json}"))
        + marker.len();
    let rest = &json[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return out,
            '\\' => match chars.next().expect("escape char") {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let h: String = chars.by_ref().take(4).collect();
                    let cp = u32::from_str_radix(&h, 16).unwrap();
                    out.push(char::from_u32(cp).unwrap());
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    panic!("unterminated json string for key {key}");
}

fn extract_all_json_str_values(json: &str, key: &str) -> Vec<String> {
    let marker = format!("\"{key}\":\"");
    let mut vals = Vec::new();
    let mut search = json;
    while let Some(pos) = search.find(&marker) {
        let val = extract_json_str(&search[pos..], key);
        vals.push(val);
        search = &search[pos + marker.len()..];
    }
    vals
}

fn extract_object_id_for_rel_path(ls_json: &str, rel_path: &str) -> u64 {
    let needle = format!("\"rel_path\":\"{rel_path}\"");
    let pos = ls_json
        .find(&needle)
        .unwrap_or_else(|| panic!("rel_path {rel_path} not found in {ls_json}"));
    let prefix = &ls_json[..pos];
    let oid_marker = "\"object_id\":";
    let oid_pos = prefix.rfind(oid_marker).unwrap() + oid_marker.len();
    let num_str: String = prefix[oid_pos..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    num_str.parse().unwrap()
}

fn resolve_evidence_cli_bin() -> (PathBuf, &'static str) {
    if let Some(p) = std::env::var_os("APATE_P106_EVIDENCE_CLI_BIN").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(p);
        let profile = if path.components().any(|c| c.as_os_str() == "release") {
            "release"
        } else if path.components().any(|c| c.as_os_str() == "debug") || cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        (path, profile)
    } else {
        (
            PathBuf::from(cli_bin()),
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            },
        )
    }
}

fn run_with_time_l_bin(
    bin: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
) -> (Output, f64, Option<u64>) {
    let t0 = Instant::now();
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = Command::new("/usr/bin/time");
        c.arg("-l").arg(bin);
        c
    } else {
        Command::new(bin)
    };
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("spawn apate-cli");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let max_rss_bytes = if cfg!(target_os = "macos") {
        let stderr = String::from_utf8_lossy(&output.stderr);
        stderr.lines().find_map(|line| {
            if line.contains("maximum resident set size") {
                line.split_whitespace().next()?.parse::<u64>().ok()
            } else {
                None
            }
        })
    } else {
        None
    };
    (output, elapsed_ms, max_rss_bytes)
}

#[test]
fn cli_multitree_dual_slot_standard_and_low_memory_isolated_recovery() {
    let tmp = TempDir::new("multitree");
    let src_root = tmp.path().join("vault_src");
    let empty_dir = src_root.join("empty_dir");
    let deep_dir = src_root.join("d1/d2/d3/d4/d5/d6/d7/d8");
    fs::create_dir_all(&empty_dir).unwrap();
    fs::create_dir_all(&deep_dir).unwrap();

    // Synthesize diverse files across Unicode, reserved names, BiDi, empty, and multi-chunk binary.
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("empty.bin", Vec::new()),
        ("deep_file.txt", b"deeply nested content".to_vec()),
        ("中文_日本語_🔐.txt", "多语言内容 🚀 こんにちは".as_bytes().to_vec()),
        ("CON.txt", b"windows reserved name payload".to_vec()),
        ("caf\u{00E9}.txt", b"nfc-form-bytes".to_vec()),
        ("report\u{202E}fdp.txt", b"bidi-control-filename".to_vec()),
        ("binary_multi.bin", deterministic_payload(0x4845_4C49_554D_0001, 200_013)),
    ];
    for (name, bytes) in &files {
        let target = if *name == "deep_file.txt" {
            deep_dir.join(name)
        } else {
            src_root.join(name)
        };
        fs::write(&target, bytes).unwrap();
    }

    // Probe dynamically whether host FS allows separate NFC & NFD siblings.
    let nfd_distinct = {
        let nfd_path = src_root.join("cafe\u{0301}.txt");
        if nfd_path.exists() {
            false
        } else {
            fs::write(&nfd_path, b"nfd-form-bytes").unwrap();
            let count = fs::read_dir(&src_root)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    let s = e.file_name().to_string_lossy().into_owned();
                    s == "caf\u{00E9}.txt" || s == "cafe\u{0301}.txt"
                })
                .count();
            if count < 2 {
                // Host FS folded NFC/NFD; restore NFC bytes cleanly.
                fs::write(src_root.join("caf\u{00E9}.txt"), b"nfc-form-bytes").unwrap();
                false
            } else {
                true
            }
        }
    };
    eprintln!("host_fs_keeps_nfc_nfd_distinct={nfd_distinct}");

    // Symlink outside source tree MUST be excluded, never followed.
    let outside_secret = tmp.path().join("outside_secret.txt");
    fs::write(&outside_secret, b"OUTSIDE_SECRET_SENTINEL").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, src_root.join("escape_link")).unwrap();

    // Exact raw UTF-8 passphrase with leading/trailing spaces and NFC bytes.
    let pw = "  apate-helium-caf\u{00E9}-🔐  ";
    let pw_file = tmp.path().join("pass.raw");
    fs::write(&pw_file, pw.as_bytes()).unwrap();

    for profile in ["standard", "low-memory"] {
        let archive = tmp.path().join(format!("multi_{profile}.apate"));
        let create_out = Command::new(cli_bin())
            .args([
                "create",
                "--json",
                "--kdf-profile",
                profile,
                "--with-recovery-key",
                "--passphrase-file",
                pw_file.to_str().unwrap(),
                "--out",
                archive.to_str().unwrap(),
                src_root.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            create_out.status.success(),
            "create ({profile}) failed: {}",
            String::from_utf8_lossy(&create_out.stderr)
        );
        let create_json = String::from_utf8(create_out.stdout).unwrap();
        assert!(create_json.contains("\"verification_status\":\"VERIFIED_ALL\""));
        #[cfg(unix)]
        assert!(create_json.contains("SYMLINK_NOT_SUPPORTED"));
        let rk = extract_json_str(&create_json, "recovery_key");
        assert_eq!(rk.len(), 74);

        // Copy archive + credentials into a clean isolated directory (renamed to neutral .dat).
        let isolated = TempDir::new(&format!("iso_{profile}"));
        let iso_archive = isolated.path().join("backup_blob.dat");
        let iso_pw = isolated.path().join("p.key");
        let iso_rk = isolated.path().join("r.key");
        fs::copy(&archive, &iso_archive).unwrap();
        fs::write(&iso_pw, pw.as_bytes()).unwrap();
        fs::write(&iso_rk, rk.as_bytes()).unwrap();

        // inspect
        let ins = Command::new(cli_bin())
            .current_dir(isolated.path())
            .args(["inspect", "--json", "backup_blob.dat"])
            .output()
            .unwrap();
        assert!(ins.status.success());
        let ins_json = String::from_utf8(ins.stdout).unwrap();
        assert!(ins_json.contains("\"format\":\"SAFE_V2_STANDALONE\""));
        assert!(ins_json.contains("\"has_recovery_slot\":true"));

        // ls via passphrase vs recovery key MUST be byte-for-byte identical JSON!
        let ls_pw = Command::new(cli_bin())
            .current_dir(isolated.path())
            .args(["ls", "--json", "--passphrase-file", "p.key", "backup_blob.dat"])
            .output()
            .unwrap();
        let ls_rk = Command::new(cli_bin())
            .current_dir(isolated.path())
            .args(["ls", "--json", "--recovery-key-file", "r.key", "backup_blob.dat"])
            .output()
            .unwrap();
        assert!(ls_pw.status.success() && ls_rk.status.success());
        assert_eq!(ls_pw.stdout, ls_rk.stdout);
        let ls_json = String::from_utf8(ls_pw.stdout).unwrap();
        assert!(ls_json.contains("CON.txt"));
        assert!(ls_json.contains("中文_日本語_🔐.txt"));
        assert!(ls_json.contains("empty.bin"));
        assert!(ls_json.contains("empty_dir"));
        assert!(!ls_json.contains("escape_link"));

        // verify via passphrase vs recovery key MUST match identically!
        let ver_pw = Command::new(cli_bin())
            .current_dir(isolated.path())
            .args(["verify", "--json", "--passphrase-file", "p.key", "backup_blob.dat"])
            .output()
            .unwrap();
        let ver_rk = Command::new(cli_bin())
            .current_dir(isolated.path())
            .args(["verify", "--json", "--recovery-key-file", "r.key", "backup_blob.dat"])
            .output()
            .unwrap();
        assert!(ver_pw.status.success() && ver_rk.status.success());
        assert_eq!(ver_pw.stdout, ver_rk.stdout);
        assert!(String::from_utf8(ver_pw.stdout).unwrap().contains("\"status\":\"VERIFIED_ALL\""));

        // read-at cross-chunk on binary_multi.bin via passphrase vs recovery key
        let bin_oid = extract_object_id_for_rel_path(&ls_json, "vault_src/binary_multi.bin");
        let bin_oid_s = bin_oid.to_string();
        let ra_pw = Command::new(cli_bin())
            .current_dir(isolated.path())
            .args([
                "read-at",
                "--passphrase-file",
                "p.key",
                "--object-id",
                &bin_oid_s,
                "--offset",
                "65500",
                "--len",
                "120",
                "backup_blob.dat",
            ])
            .output()
            .unwrap();
        let ra_rk = Command::new(cli_bin())
            .current_dir(isolated.path())
            .args([
                "read-at",
                "--recovery-key-file",
                "r.key",
                "--object-id",
                &bin_oid_s,
                "--offset",
                "65500",
                "--len",
                "120",
                "backup_blob.dat",
            ])
            .output()
            .unwrap();
        assert!(ra_pw.status.success() && ra_rk.status.success());
        assert_eq!(ra_pw.stdout, ra_rk.stdout);
        let expected_bin = &files.iter().find(|(n, _)| *n == "binary_multi.bin").unwrap().1;
        assert_eq!(ra_pw.stdout, expected_bin[65_500..65_620]);

        // export via passphrase vs recovery key MUST produce identical trees & bytes
        let out_pw = isolated.path().join("exp_pw");
        let out_rk = isolated.path().join("exp_rk");
        let exp_pw = Command::new(cli_bin())
            .current_dir(isolated.path())
            .args([
                "export",
                "--json",
                "--passphrase-file",
                "p.key",
                "--out-dir",
                out_pw.to_str().unwrap(),
                "backup_blob.dat",
            ])
            .output()
            .unwrap();
        let exp_rk = Command::new(cli_bin())
            .current_dir(isolated.path())
            .args([
                "export",
                "--json",
                "--recovery-key-file",
                "r.key",
                "--out-dir",
                out_rk.to_str().unwrap(),
                "backup_blob.dat",
            ])
            .output()
            .unwrap();
        assert!(exp_pw.status.success(), "{}", String::from_utf8_lossy(&exp_pw.stderr));
        assert!(exp_rk.status.success(), "{}", String::from_utf8_lossy(&exp_rk.stderr));
        assert_eq!(snapshot_tree(&out_pw), snapshot_tree(&out_rk));
        assert_eq!(
            fs::read(out_pw.join("vault_src/binary_multi.bin")).unwrap(),
            *expected_bin
        );
        assert!(out_pw.join("vault_src/empty_dir").is_dir());
        assert_eq!(fs::read(out_pw.join("vault_src/empty.bin")).unwrap().len(), 0);
        assert!(!out_pw.join("vault_src/escape_link").exists());

        // Standard-only restricted budget check: passphrase fails RESOURCE_LIMIT(6), recovery succeeds!
        if profile == "standard" {
            let ins_r = Command::new(cli_bin())
                .current_dir(isolated.path())
                .args(["inspect", "--budget", "restricted", "--json", "backup_blob.dat"])
                .output()
                .unwrap();
            assert!(ins_r.status.success());
            assert!(String::from_utf8(ins_r.stdout)
                .unwrap()
                .contains("\"exceeds_kdf_budget\":true"));

            let pw_r = Command::new(cli_bin())
                .current_dir(isolated.path())
                .args([
                    "verify",
                    "--budget",
                    "restricted",
                    "--passphrase-file",
                    "p.key",
                    "backup_blob.dat",
                ])
                .output()
                .unwrap();
            assert_eq!(pw_r.status.code(), Some(6));

            let rk_r = Command::new(cli_bin())
                .current_dir(isolated.path())
                .args([
                    "verify",
                    "--budget",
                    "restricted",
                    "--recovery-key-file",
                    "r.key",
                    "backup_blob.dat",
                ])
                .output()
                .unwrap();
            assert!(rk_r.status.success());
        }

        // Exact raw passphrase fidelity: trimmed or NFD passphrase MUST fail with AUTH_FAILED(3)!
        let trimmed_pw = pw.trim();
        let nfd_pw = "  apate-helium-cafe\u{0301}-🔐  ";
        for bad in [trimmed_pw, nfd_pw] {
            let r = Command::new(cli_bin())
                .current_dir(isolated.path())
                .env("APATE_BAD_PW", bad)
                .args(["ls", "--json", "--passphrase-env", "APATE_BAD_PW", "backup_blob.dat"])
                .output()
                .unwrap();
            assert_eq!(r.status.code(), Some(3));
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&r.stdout),
                String::from_utf8_lossy(&r.stderr)
            );
            assert!(!combined.contains("CON.txt"));
            assert!(!combined.contains("binary_multi.bin"));
            assert!(!combined.contains(bad));
        }

        // Wrong recovery key (valid format/checksum, distinct key) -> AUTH_FAILED(3), zero leak, zero output
        let wrong_rk = format_recovery_key(&[0x99u8; 32]);
        let bad_exp_dir = isolated.path().join("bad_rk_out");
        let r_rk = Command::new(cli_bin())
            .current_dir(isolated.path())
            .env("APATE_BAD_RK", wrong_rk.as_str())
            .args([
                "export",
                "--json",
                "--recovery-key-env",
                "APATE_BAD_RK",
                "--out-dir",
                bad_exp_dir.to_str().unwrap(),
                "backup_blob.dat",
            ])
            .output()
            .unwrap();
        assert_eq!(r_rk.status.code(), Some(3));
        assert_eq!(count_all_entries(&bad_exp_dir), 0);
        let combined_rk = format!(
            "{}{}",
            String::from_utf8_lossy(&r_rk.stdout),
            String::from_utf8_lossy(&r_rk.stderr)
        );
        assert!(!combined_rk.contains(wrong_rk.as_str()));
        assert!(!combined_rk.contains("backup_blob.dat"));
        assert!(!combined_rk.contains("binary_multi.bin"));
    }
}

#[test]
fn cli_dry_run_collision_mapping_tamper_zero_residual_and_overwrite_guards() {
    let tmp = TempDir::new("collisions");

    // Seed an archive via apate-core with exact sibling case + NFC/NFD + CON.txt + BiDi names
    // so the test is 100% deterministic even on case-insensitive / normalizing host APFS!
    let pw = b"cli-collision-pw";
    let sources = vec![
        SourceInput {
            rel_path: "CON.txt".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(b"reserved".to_vec())),
                mime: Some("text/plain".to_owned()),
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        },
        SourceInput {
            rel_path: "Photo.JPG".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(b"upper".to_vec())),
                mime: Some("image/jpeg".to_owned()),
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        },
        SourceInput {
            rel_path: "photo.jpg".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(b"lower".to_vec())),
                mime: Some("image/jpeg".to_owned()),
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        },
        SourceInput {
            rel_path: "caf\u{00E9}.txt".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(b"nfc".to_vec())),
                mime: Some("text/plain".to_owned()),
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        },
        SourceInput {
            rel_path: "cafe\u{0301}.txt".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(b"nfd".to_vec())),
                mime: Some("text/plain".to_owned()),
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        },
        SourceInput {
            rel_path: "report\u{202E}fdp.txt".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(b"bidi".to_vec())),
                mime: Some("text/plain".to_owned()),
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        },
        SourceInput {
            rel_path: "multi.bin".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(deterministic_payload(0xBEEF, 140_000))),
                mime: None,
                mtime_unix_ms: None,
                capture_unix_ms: None,
                thumbnail: None,
            },
            entity_id: None,
        },
    ];
    let budget = Budget::standard();
    let cancel = CancelToken::new();
    let opts = CreateOptions {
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
        &opts,
        &budget,
        &cancel,
    )
    .unwrap();
    let mut sink = MemoryArchiveSink::new(true);
    let mut noop = NoopProgress;
    with_kdf_lock(|| {
        create(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(pw.to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut noop,
            &cancel,
        )
    })
    .unwrap();
    let archive_bytes = sink.into_bytes();
    let archive_path = tmp.path().join("conflicts.apate");
    fs::write(&archive_path, &archive_bytes).unwrap();

    // 1. --dry-run --target-fs windows --json
    let dry = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--dry-run",
            "--json",
            "--target-fs",
            "windows",
            "--passphrase-env",
            "APATE_PW",
            archive_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(dry.status.success(), "{}", String::from_utf8_lossy(&dry.stderr));
    let dry_json = String::from_utf8(dry.stdout).unwrap();
    assert!(dry_json.contains("WINDOWS_RESERVED_NAME"));
    assert!(dry_json.contains("CASE_OR_UNICODE_COLLISION"));
    assert!(dry_json.contains("\"bidi_warning_object_ids\":["));
    assert!(!dry_json.contains("\"bidi_warning_object_ids\":[]"));

    let mapped_paths = extract_all_json_str_values(&dry_json, "mapped_rel_path");
    // mapped_rel_path appears once in name_mappings and once in items; deduplicate via BTreeSet
    let items_section = dry_json.split("\"items\":").nth(1).unwrap();
    let expected_mapped: Vec<String> = extract_all_json_str_values(items_section, "mapped_rel_path");
    assert_eq!(expected_mapped.len(), 7);
    assert!(mapped_paths.contains(&"_CON.txt".to_owned()));

    // --reject-rename MUST fail with exit code 15 (INVALID_PATH)
    let rej = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--dry-run",
            "--target-fs",
            "windows",
            "--reject-rename",
            "--passphrase-env",
            "APATE_PW",
            archive_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(rej.status.code(), Some(15));

    // Actual export with --target-fs windows MUST match dry-run mapped_rel_path set 1-to-1
    let exp_dir = tmp.path().join("win_exp");
    let exp = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--json",
            "--target-fs",
            "windows",
            "--passphrase-env",
            "APATE_PW",
            "--out-dir",
            exp_dir.to_str().unwrap(),
            archive_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp.status.success(), "{}", String::from_utf8_lossy(&exp.stderr));
    let tree = snapshot_tree(&exp_dir);
    let actual_paths: Vec<String> = tree.keys().cloned().collect();
    let mut expected_sorted = expected_mapped.clone();
    expected_sorted.sort();
    assert_eq!(actual_paths, expected_sorted);
    assert_eq!(fs::read(exp_dir.join("_CON.txt")).unwrap(), b"reserved");

    // 2. Overwrite refusal (--existing fail default), --existing skip, --existing rename
    fs::write(exp_dir.join("_CON.txt"), b"PREEXISTING_KEEP_ME").unwrap();
    let dup_fail = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--target-fs",
            "windows",
            "--passphrase-env",
            "APATE_PW",
            "--out-dir",
            exp_dir.to_str().unwrap(),
            archive_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(dup_fail.status.code(), Some(15));
    assert_eq!(
        fs::read(exp_dir.join("_CON.txt")).unwrap(),
        b"PREEXISTING_KEEP_ME"
    );

    let dup_skip = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--target-fs",
            "windows",
            "--existing",
            "skip",
            "--passphrase-env",
            "APATE_PW",
            "--out-dir",
            exp_dir.to_str().unwrap(),
            archive_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(dup_skip.status.success());
    assert_eq!(
        fs::read(exp_dir.join("_CON.txt")).unwrap(),
        b"PREEXISTING_KEEP_ME"
    );

    let rename_dir = tmp.path().join("win_exp_rename");
    fs::create_dir_all(&rename_dir).unwrap();
    fs::write(rename_dir.join("_CON.txt"), b"PREEXISTING_RENAME_CASE").unwrap();
    let dup_rename = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--target-fs",
            "windows",
            "--existing",
            "rename",
            "--passphrase-env",
            "APATE_PW",
            "--out-dir",
            rename_dir.to_str().unwrap(),
            archive_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        dup_rename.status.success(),
        "rename export failed: {}",
        String::from_utf8_lossy(&dup_rename.stderr)
    );
    assert_eq!(
        fs::read(rename_dir.join("_CON.txt")).unwrap(),
        b"PREEXISTING_RENAME_CASE"
    );
    assert_eq!(count_all_entries(&rename_dir), 8); // 1 preexisting + 7 exported (disambiguated _CON)

    // 3. Single-byte tamper at archive tail (last file in sorted order: report\u{202E}fdp.txt)
    let mut tampered = archive_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tampered_path = tmp.path().join("tampered.apate");
    fs::write(&tampered_path, &tampered).unwrap();

    let ver_t = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "verify",
            "--json",
            "--passphrase-env",
            "APATE_PW",
            tampered_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ver_t.status.code(), Some(3));
    assert!(String::from_utf8(ver_t.stdout).unwrap().contains("\"status\":\"FAILED\""));

    // 3a. Selective export of the tampered tail file (report\u{202E}fdp.txt) MUST fail with code 3
    // and leave ZERO files in destination.
    let report_oid = {
        let ls_t = Command::new(cli_bin())
            .env("APATE_PW", std::str::from_utf8(pw).unwrap())
            .args([
                "ls",
                "--json",
                "--passphrase-env",
                "APATE_PW",
                tampered_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(ls_t.status.success());
        let ls_str = String::from_utf8(ls_t.stdout).unwrap();
        extract_object_id_for_rel_path(&ls_str, "report\u{202E}fdp.txt")
    };
    let report_oid_s = report_oid.to_string();
    let tampered_single_out = tmp.path().join("tampered_single_exp");
    let exp_t_single = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--json",
            "--target-fs",
            "windows",
            "--item",
            &report_oid_s,
            "--passphrase-env",
            "APATE_PW",
            "--out-dir",
            tampered_single_out.to_str().unwrap(),
            tampered_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(exp_t_single.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&exp_t_single.stderr).contains("\"target_deleted\":true"));
    assert_eq!(count_all_entries(&tampered_single_out), 0);

    // 3b. Full export where the 7th file (report\u{202E}fdp.txt) is tampered: per INTERFACES.md §4.7
    // per-file atomicity, the 6 earlier valid files may be committed, while the failing file and
    // any temp files MUST NOT exist on disk, and CLI MUST exit 3 with target_deleted=true.
    let tampered_out = tmp.path().join("tampered_exp");
    let exp_t = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--json",
            "--target-fs",
            "windows",
            "--passphrase-env",
            "APATE_PW",
            "--out-dir",
            tampered_out.to_str().unwrap(),
            tampered_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(exp_t.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&exp_t.stderr).contains("\"target_deleted\":true"));
    assert_eq!(count_all_entries(&tampered_out), 6);
    for entry in WalkDir::new(&tampered_out).min_depth(1) {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.ends_with(".tmp"), "residual temp file found: {name}");
        assert!(!name.contains("fdp"), "tampered file leaked to disk: {name}");
    }

    // 3c. Single-byte tamper in multi.bin chunk 1 (mid-stream multi-chunk file): selective export
    // MUST abort after writing chunk 0 to temp, delete temp file, and leave ZERO entries on disk.
    let (multi_oid, multi_chunk1_flip_off) = {
        let sess = with_kdf_lock(|| {
            apate_core::unlock(
                Arc::new(apate_core::MemorySource::new(archive_bytes.clone())),
                apate_core::UnlockCredential::Passphrase(Zeroizing::new(pw.to_vec())),
                &budget,
                &cancel,
            )
        })
        .unwrap();
        let view = sess.manifest_view().unwrap();
        let entry = view.find_by_name("multi.bin").unwrap().unwrap();
        let off = entry.payload_offset() as usize + 65_552 + 10;
        let oid = entry.object_id();
        drop(view);
        let _ = apate_core::lock(&sess);
        (oid, off)
    };
    let mut multi_tampered = archive_bytes.clone();
    multi_tampered[multi_chunk1_flip_off] ^= 0x01;
    let multi_tampered_path = tmp.path().join("multi_tampered.apate");
    fs::write(&multi_tampered_path, &multi_tampered).unwrap();
    let multi_out = tmp.path().join("multi_tampered_exp");
    let exp_m = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--json",
            "--target-fs",
            "windows",
            "--item",
            &multi_oid.to_string(),
            "--passphrase-env",
            "APATE_PW",
            "--out-dir",
            multi_out.to_str().unwrap(),
            multi_tampered_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(exp_m.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&exp_m.stderr).contains("\"target_deleted\":true"));
    assert_eq!(count_all_entries(&multi_out), 0);

    // Header tamper / truncate / append -> CORRUPT(2)
    let mut hdr_tampered = archive_bytes.clone();
    hdr_tampered[24] ^= 0x01;
    let hdr_path = tmp.path().join("hdr_tampered.apate");
    fs::write(&hdr_path, &hdr_tampered).unwrap();
    assert_eq!(
        Command::new(cli_bin())
            .args(["inspect", hdr_path.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    let trunc_path = tmp.path().join("trunc.apate");
    fs::write(&trunc_path, &archive_bytes[..archive_bytes.len() - 1]).unwrap();
    assert_eq!(
        Command::new(cli_bin())
            .args(["inspect", trunc_path.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    let mut appended = archive_bytes.clone();
    appended.push(0x00);
    let app_path = tmp.path().join("append.apate");
    fs::write(&app_path, &appended).unwrap();
    assert_eq!(
        Command::new(cli_bin())
            .args(["inspect", app_path.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );

    // 4. Same-source target protection (direct file, hardlink alias, read-at --out archive) & refuse overwrite existing archive
    let src_file = tmp.path().join("precious.bin");
    fs::write(&src_file, b"DO_NOT_OVERWRITE_ME").unwrap();
    let hardlink = tmp.path().join("precious_link.bin");
    fs::hard_link(&src_file, &hardlink).unwrap();

    for target in [&src_file, &hardlink] {
        let same = Command::new(cli_bin())
            .env("APATE_PW", std::str::from_utf8(pw).unwrap())
            .args([
                "create",
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_PW",
                "--out",
                target.to_str().unwrap(),
                src_file.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(same.status.code(), Some(14));
        assert_eq!(fs::read(&src_file).unwrap(), b"DO_NOT_OVERWRITE_ME");
    }

    let ra_same = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "read-at",
            "--passphrase-env",
            "APATE_PW",
            "--object-id",
            "1",
            "--offset",
            "0",
            "--len",
            "4",
            "--out",
            archive_path.to_str().unwrap(),
            archive_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ra_same.status.code(), Some(14));

    let existing_out = tmp.path().join("already_exists.apate");
    fs::write(&existing_out, b"KEEP_EXISTING_ARCHIVE").unwrap();
    let refuse = Command::new(cli_bin())
        .env("APATE_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "create",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_PW",
            "--out",
            existing_out.to_str().unwrap(),
            src_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(refuse.status.code(), Some(15));
    assert_eq!(fs::read(&existing_out).unwrap(), b"KEEP_EXISTING_ARCHIVE");
}

fn dir_total_bytes(dir: &Path) -> u64 {
    if !dir.exists() {
        return 0;
    }
    WalkDir::new(dir)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

fn dir_tmp_stats(dir: &Path) -> (usize, u64) {
    if !dir.exists() {
        return (0, 0);
    }
    let mut count = 0usize;
    let mut bytes = 0u64;
    for e in WalkDir::new(dir).min_depth(1).into_iter().filter_map(|x| x.ok()) {
        if e.file_type().is_file() {
            let name = e.file_name().to_string_lossy();
            if name.ends_with(".tmp") {
                count += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    (count, bytes)
}

fn run_with_time_l_and_disk_peak(
    bin: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    watch_dir: &Path,
) -> (Output, f64, Option<u64>, u64, u64) {
    let stop = Arc::new(AtomicBool::new(false));
    let peak_total = Arc::new(AtomicU64::new(dir_total_bytes(watch_dir)));
    let peak_tmp = Arc::new(AtomicU64::new(dir_tmp_stats(watch_dir).1));
    let stop_bg = stop.clone();
    let peak_total_bg = peak_total.clone();
    let peak_tmp_bg = peak_tmp.clone();
    let watch = watch_dir.to_path_buf();
    let poller = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let total = dir_total_bytes(&watch);
            let tmp_b = dir_tmp_stats(&watch).1;
            peak_total_bg.fetch_max(total, Ordering::Relaxed);
            peak_tmp_bg.fetch_max(tmp_b, Ordering::Relaxed);
            thread::sleep(Duration::from_micros(500));
        }
        let total = dir_total_bytes(&watch);
        let tmp_b = dir_tmp_stats(&watch).1;
        peak_total_bg.fetch_max(total, Ordering::Relaxed);
        peak_tmp_bg.fetch_max(tmp_b, Ordering::Relaxed);
    });

    let (output, elapsed_ms, max_rss) = run_with_time_l_bin(bin, args, envs);
    stop.store(true, Ordering::Relaxed);
    let _ = poller.join();
    (
        output,
        elapsed_ms,
        max_rss,
        peak_total.load(Ordering::Relaxed),
        peak_tmp.load(Ordering::Relaxed),
    )
}

struct CountingFileSource {
    data: Vec<u8>,
    read_calls: AtomicU64,
    bytes_read: AtomicU64,
}

impl CountingFileSource {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            read_calls: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
        }
    }

    fn reset(&self) {
        self.read_calls.store(0, Ordering::SeqCst);
        self.bytes_read.store(0, Ordering::SeqCst);
    }
}

impl RandomReadAt for CountingFileSource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ApateError> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| ApateError::out_of_bounds("cnt_ovf", "overflow"))?;
        if end > self.data.len() as u64 {
            return Err(ApateError::corrupt("cnt_eof", "eof"));
        }
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        self.bytes_read.fetch_add(buf.len() as u64, Ordering::SeqCst);
        buf.copy_from_slice(&self.data[offset as usize..end as usize]);
        Ok(())
    }

    fn entity_id(&self) -> Option<EntityIdentity> {
        None
    }
}

struct HashExportWriter {
    hasher: Sha256,
    bytes: u64,
    results: Arc<Mutex<BTreeMap<String, (u64, String)>>>,
    rel_path: String,
}

impl ExportFileWriter for HashExportWriter {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), ApateError> {
        self.hasher.update(buf);
        self.bytes = self.bytes.saturating_add(buf.len() as u64);
        Ok(())
    }

    fn commit(self: Box<Self>) -> Result<(), ApateError> {
        let digest: [u8; 32] = self.hasher.finalize().into();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        self.results
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(self.rel_path, (self.bytes, hex));
        Ok(())
    }

    fn abort_and_cleanup(self: Box<Self>) -> CleanupReport {
        CleanupReport::deleted()
    }
}

struct HashExportSink {
    results: Arc<Mutex<BTreeMap<String, (u64, String)>>>,
}

impl HashExportSink {
    fn new() -> Self {
        Self {
            results: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

impl ExportTargetSink for HashExportSink {
    fn exists(&self, _target_rel_path: &str) -> Result<bool, ApateError> {
        Ok(false)
    }

    fn create_dir(&mut self, _target_rel_path: &str) -> Result<(), ApateError> {
        Ok(())
    }

    fn begin_file(
        &mut self,
        target_rel_path: &str,
        _mtime_unix_ms: Option<i64>,
    ) -> Result<Box<dyn ExportFileWriter>, ApateError> {
        Ok(Box::new(HashExportWriter {
            hasher: Sha256::new(),
            bytes: 0,
            results: self.results.clone(),
            rel_path: target_rel_path.to_owned(),
        }))
    }
}

#[derive(Default)]
struct R3EvidenceState {
    d01_entries: Vec<String>,
    s04_json: Option<String>,
}

static R3_EVIDENCE: Mutex<R3EvidenceState> = Mutex::new(R3EvidenceState {
    d01_entries: Vec::new(),
    s04_json: None,
});

fn maybe_flush_r3_evidence() {
    let Some(out_path) =
        std::env::var_os("APATE_P106_EVIDENCE_OUT_PATH").filter(|v| !v.is_empty())
    else {
        return;
    };
    let (ev_bin, ev_profile) = resolve_evidence_cli_bin();
    let bin_bytes = fs::read(&ev_bin).expect("read evidence cli binary");
    let bin_len = bin_bytes.len();
    let bin_sha = sha256_bytes(&bin_bytes);
    let commit_json = match std::env::var("APATE_P106_EVIDENCE_COMMIT") {
        Ok(c) if !c.trim().is_empty() => format!("\"{}\"", c.trim()),
        _ => "null".to_owned(),
    };
    let run_id = match std::env::var("APATE_P106_EVIDENCE_RUN_ID") {
        Ok(r) if !r.trim().is_empty() => r.trim().to_owned(),
        _ => "P1-06-R6".to_owned(),
    };
    let guard = R3_EVIDENCE.lock().unwrap_or_else(|e| e.into_inner());
    let s04 = guard.s04_json.as_deref().unwrap_or("null");
    let d01_arr = guard.d01_entries.join(",\n    ");
    let json = format!(
        "{{\n  \"schema_version\": 2,\n  \"run_id\": \"{run_id}\",\n  \"spec_version\": \"0.1-candidate\",\n  \"frozen\": false,\n  \"candidate_commit\": {commit_json},\n  \"build_profile\": \"{ev_profile}\",\n  \"cli_binary_bytes\": {bin_len},\n  \"cli_binary_sha256\": \"{bin_sha}\",\n  \"measurement_method\": {{\n    \"timing_and_rss\": \"macOS /usr/bin/time -l around external apate-cli subprocess\",\n    \"exact_read_counts\": \"independent CountingFileSource around apate-core verify_all and export (never reused across operations)\",\n    \"logical_bytes_read\": \"analytical calculation (two-pass source scan + reopen verify for create)\",\n    \"peak_tmp_file_logical_bytes\": \"periodic 500us fs::metadata().len() sampling of .tmp logical file length (not guaranteed physical disk allocation)\"\n  }},\n  \"d01_16mib\": [\n    {}\n  ],\n  \"s04_fault_injection\": {}\n}}\n",
        d01_arr, s04
    );
    let p = PathBuf::from(out_path);
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&p, json.as_bytes()).unwrap();
}

#[cfg(unix)]
struct ChmodRestoreGuard {
    path: PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for ChmodRestoreGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

#[test]
fn cli_16mib_streaming_perf_and_rss() {
    let (ev_bin, _ev_profile) = resolve_evidence_cli_bin();
    let tmp = TempDir::new("perf16");
    let src_file = tmp.path().join("payload_16mib.bin");
    let sample_bytes: u64 = 16 * 1024 * 1024;
    let data = deterministic_payload(0x16_1616_1616, sample_bytes as usize);
    let expected_sha = sha256_bytes(&data);
    fs::write(&src_file, &data).unwrap();
    drop(data);

    let pw = "cli-16mib-bench-pass";

    for (label, profile) in [("low-memory", "low-memory"), ("standard", "standard")] {
        let create_dir = tmp.path().join(format!("create_{label}"));
        let export_dir = tmp.path().join(format!("export_{label}"));
        fs::create_dir_all(&create_dir).unwrap();
        fs::create_dir_all(&export_dir).unwrap();
        let arch = create_dir.join("perf16.apate");

        let (c_out, c_ms, c_rss, c_peak_disk, c_peak_tmp) = run_with_time_l_and_disk_peak(
            &ev_bin,
            &[
                "create",
                "--json",
                "--kdf-profile",
                profile,
                "--with-recovery-key",
                "--passphrase-env",
                "APATE_BENCH_PW",
                "--out",
                arch.to_str().unwrap(),
                src_file.to_str().unwrap(),
            ],
            &[("APATE_BENCH_PW", pw)],
            &create_dir,
        );
        assert!(c_out.status.success(), "{}", String::from_utf8_lossy(&c_out.stderr));
        let arch_len = fs::metadata(&arch).unwrap().len();
        assert_eq!(arch_len, 16_781_837); // 316 + (24 + 48 + 104 + 17 + 16) + (16_777_216 + 256 * 16)
        assert_eq!(dir_tmp_stats(&create_dir).0, 0);

        let arch_bytes = fs::read(&arch).unwrap();
        let budget = Budget::standard();
        let cancel = CancelToken::new();
        let mut noop = NoopProgress;

        // 1. Independent CountingFileSource measurement for verify_all.
        let verify_counter = Arc::new(CountingFileSource::new(arch_bytes.clone()));
        verify_counter.reset();
        let ver_rep = with_kdf_lock(|| {
            verify_all(
                verify_counter.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(pw.as_bytes().to_vec())),
                &budget,
                &mut noop,
                &cancel,
            )
        })
        .unwrap();
        assert_eq!(ver_rep.status, VerifyStatus::VerifiedAll);
        let verify_exact_reads = verify_counter.read_calls.load(Ordering::SeqCst);
        let verify_exact_bytes_read = verify_counter.bytes_read.load(Ordering::SeqCst);
        assert_eq!(verify_exact_reads, 259);
        assert_eq!(verify_exact_bytes_read, 16_781_837);

        // 2. Independent CountingFileSource measurement for single tail-chunk read_at.
        let tail_sess = with_kdf_lock(|| {
            unlock(
                verify_counter.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(pw.as_bytes().to_vec())),
                &budget,
                &cancel,
            )
        })
        .unwrap();
        verify_counter.reset();
        let mut tail = vec![0u8; 65_536];
        assert_eq!(read_at(&tail_sess, 1, 16_711_680, &mut tail, &cancel).unwrap(), 65_536);
        let tail_reads = verify_counter.read_calls.load(Ordering::SeqCst);
        let tail_bytes_read = verify_counter.bytes_read.load(Ordering::SeqCst);
        assert_eq!(tail_reads, 1);
        assert_eq!(tail_bytes_read, 65_552);
        let _ = lock(&tail_sess);
        drop(verify_counter);

        // 3. Independent CountingFileSource measurement for real `export` (NEVER reuses verify counts!).
        let export_counter = Arc::new(CountingFileSource::new(arch_bytes));
        export_counter.reset();
        let export_sess = with_kdf_lock(|| {
            unlock(
                export_counter.clone(),
                UnlockCredential::Passphrase(Zeroizing::new(pw.as_bytes().to_vec())),
                &budget,
                &cancel,
            )
        })
        .unwrap();
        let export_unlock_reads = export_counter.read_calls.load(Ordering::SeqCst);
        let export_unlock_bytes_read = export_counter.bytes_read.load(Ordering::SeqCst);
        export_counter.reset();
        let exp_plan = plan_export(
            &export_sess,
            &ExportSelection::All,
            &TargetFsProfile::host_default(),
            &ExportPolicy::default(),
            &cancel,
        )
        .unwrap();
        let mut hash_sink = HashExportSink::new();
        let exp_rep = export(&export_sess, &exp_plan, &mut hash_sink, &mut noop, &cancel).unwrap();
        assert_eq!(exp_rep.bytes_exported, sample_bytes);
        let export_payload_reads = export_counter.read_calls.load(Ordering::SeqCst);
        let export_payload_bytes_read = export_counter.bytes_read.load(Ordering::SeqCst);
        let export_total_reads = export_unlock_reads + export_payload_reads;
        let export_total_bytes_read = export_unlock_bytes_read + export_payload_bytes_read;
        let got_exp = hash_sink.results.lock().unwrap();
        assert_eq!(
            got_exp.get("payload_16mib.bin").map(|(n, s)| (*n, s.as_str())),
            Some((sample_bytes, expected_sha.as_str()))
        );
        drop(got_exp);
        let _ = lock(&export_sess);
        drop(export_counter);

        let (v_out, v_ms, v_rss, v_peak_disk, v_peak_tmp) = run_with_time_l_and_disk_peak(
            &ev_bin,
            &[
                "verify",
                "--json",
                "--passphrase-env",
                "APATE_BENCH_PW",
                arch.to_str().unwrap(),
            ],
            &[("APATE_BENCH_PW", pw)],
            &create_dir,
        );
        assert!(v_out.status.success(), "{}", String::from_utf8_lossy(&v_out.stderr));
        assert!(String::from_utf8(v_out.stdout).unwrap().contains("\"status\":\"VERIFIED_ALL\""));

        let (e_out, e_ms, e_rss, e_peak_disk, e_peak_tmp) = run_with_time_l_and_disk_peak(
            &ev_bin,
            &[
                "export",
                "--json",
                "--passphrase-env",
                "APATE_BENCH_PW",
                "--out-dir",
                export_dir.to_str().unwrap(),
                arch.to_str().unwrap(),
            ],
            &[("APATE_BENCH_PW", pw)],
            &export_dir,
        );
        assert!(e_out.status.success(), "{}", String::from_utf8_lossy(&e_out.stderr));
        let exported = fs::read(export_dir.join("payload_16mib.bin")).unwrap();
        assert_eq!(sha256_bytes(&exported), expected_sha);
        assert_eq!(dir_tmp_stats(&export_dir).0, 0);

        let create_logical_bytes_read = 2u64 * sample_bytes + arch_len;
        eprintln!(
            "CLI_16MIB_PERF[{label}]: sample_bytes={sample_bytes} archive_bytes={arch_len} create_ms={c_ms:.1} create_max_rss={c_rss:?} create_peak_tmp_logical={c_peak_tmp} create_logical_bytes_read={create_logical_bytes_read} verify_ms={v_ms:.1} verify_max_rss={v_rss:?} verify_exact_reads={verify_exact_reads} verify_exact_bytes_read={verify_exact_bytes_read} verify_peak_tmp_logical={v_peak_tmp} export_ms={e_ms:.1} export_max_rss={e_rss:?} export_exact_reads={export_total_reads} export_exact_bytes_read={export_total_bytes_read} export_payload_reads={export_payload_reads} export_payload_bytes_read={export_payload_bytes_read} export_peak_tmp_logical={e_peak_tmp}"
        );

        let entry = format!(
            "{{\"kdf_profile\": \"{label}\", \"sample_bytes\": {sample_bytes}, \"archive_bytes\": {arch_len}, \"create\": {{\"elapsed_ms\": {c_ms:.3}, \"max_rss_bytes\": {}, \"logical_bytes_read\": {create_logical_bytes_read}, \"peak_dir_logical_bytes\": {c_peak_disk}, \"peak_tmp_file_logical_bytes\": {c_peak_tmp}}}, \"verify\": {{\"elapsed_ms\": {v_ms:.3}, \"max_rss_bytes\": {}, \"exact_read_calls\": {verify_exact_reads}, \"exact_bytes_read\": {verify_exact_bytes_read}, \"peak_dir_logical_bytes\": {v_peak_disk}, \"peak_tmp_file_logical_bytes\": {v_peak_tmp}, \"single_tail_chunk_read_calls\": {tail_reads}, \"single_tail_chunk_bytes_read\": {tail_bytes_read}}}, \"export\": {{\"elapsed_ms\": {e_ms:.3}, \"max_rss_bytes\": {}, \"exact_read_calls\": {export_total_reads}, \"exact_bytes_read\": {export_total_bytes_read}, \"unlock_read_calls\": {export_unlock_reads}, \"unlock_bytes_read\": {export_unlock_bytes_read}, \"payload_read_calls\": {export_payload_reads}, \"payload_bytes_read\": {export_payload_bytes_read}, \"peak_dir_logical_bytes\": {e_peak_disk}, \"peak_tmp_file_logical_bytes\": {e_peak_tmp}}}}}",
            c_rss.map(|v| v.to_string()).unwrap_or_else(|| "null".to_owned()),
            v_rss.map(|v| v.to_string()).unwrap_or_else(|| "null".to_owned()),
            e_rss.map(|v| v.to_string()).unwrap_or_else(|| "null".to_owned()),
        );
        R3_EVIDENCE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .d01_entries
            .push(entry);
    }
    maybe_flush_r3_evidence();
}

#[test]
fn cli_io_02_read_at_priority_matrix() {
    let tmp = TempDir::new("io02");
    let pw = b"io02-test-pass";
    let sources = vec![SourceInput {
        rel_path: "hello.txt".to_owned(),
        kind: SourceInputKind::File {
            data: Arc::new(MemoryDataSource::new(b"Hello, Apate!".to_vec())), // 13 B
            mime: Some("text/plain".to_owned()),
            mtime_unix_ms: Some(1_766_448_000_000),
            capture_unix_ms: None,
            thumbnail: None,
        },
        entity_id: None,
    }];
    let budget = Budget::standard();
    let cancel = CancelToken::new();
    let opts = CreateOptions {
        chunk_size: 65_536,
        enable_recovery_key: true,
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
        &opts,
        &budget,
        &cancel,
    )
    .unwrap();
    let mut sink = MemoryArchiveSink::new(true);
    let mut noop = NoopProgress;
    with_kdf_lock(|| {
        create(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(pw.to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: true,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut noop,
            &cancel,
        )
    })
    .unwrap();
    let arch = tmp.path().join("s01.apate");
    fs::write(&arch, sink.data()).unwrap();

    // (offset, len, expected_exit_code, expected_error_name_or_none)
    let cases = [
        ("13", "1", 0, None),
        ("14", "0", 4, Some("OUT_OF_BOUNDS")),
        ("14", "4194305", 4, Some("OUT_OF_BOUNDS")),
        ("0", "4194305", 6, Some("RESOURCE_LIMIT")),
    ];
    for (offset, len, expected_code, expected_name) in cases {
        let out = Command::new(cli_bin())
            .env("APATE_IO02_PW", std::str::from_utf8(pw).unwrap())
            .args([
                "read-at",
                "--json",
                "--passphrase-env",
                "APATE_IO02_PW",
                "--object-id",
                "1",
                "--offset",
                offset,
                "--len",
                len,
                arch.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected_code),
            "read-at({offset},{len}) stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if expected_code == 0 {
            let s = String::from_utf8(out.stdout).unwrap();
            assert!(s.contains("\"bytes_read\":0"), "unexpected stdout: {s}");
        } else {
            let s = String::from_utf8_lossy(&out.stderr);
            assert!(
                s.contains(expected_name.unwrap()),
                "missing {} in stderr: {s}",
                expected_name.unwrap()
            );
        }
    }
}

#[test]
fn cli_s03_01_plan_only_existing_conflicts_readonly() {
    let tmp = TempDir::new("s03_plan");
    let pw = b"s03-plan-pass";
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
    let budget = Budget::standard();
    let cancel = CancelToken::new();
    let opts = CreateOptions {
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
        &opts,
        &budget,
        &cancel,
    )
    .unwrap();
    let mut sink = MemoryArchiveSink::new(true);
    let mut noop = NoopProgress;
    with_kdf_lock(|| {
        create(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(pw.to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut noop,
            &cancel,
        )
    })
    .unwrap();
    assert_eq!(sink.data().len(), 566);
    let arch = tmp.path().join("s03.apate");
    fs::write(&arch, sink.data()).unwrap();

    let target_dir = tmp.path().join("existing_target");
    fs::create_dir_all(&target_dir).unwrap();
    let existing_file = target_dir.join("empty.bin");
    fs::write(&existing_file, b"EXISTING_EMPTY_SENTINEL").unwrap();
    let orig_sha = sha256_bytes(&fs::read(&existing_file).unwrap());
    let orig_mtime = fs::metadata(&existing_file).unwrap().modified().unwrap();

    // 1. --plan-only --existing fail
    let fail_out = Command::new(cli_bin())
        .env("APATE_S03_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--plan-only",
            "--json",
            "--item",
            "2",
            "--existing",
            "fail",
            "--out-dir",
            target_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_S03_PW",
            arch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(fail_out.status.code(), Some(15));
    let fail_json = String::from_utf8(fail_out.stdout).unwrap();
    assert!(fail_json.contains("\"ok\":false"));
    assert!(fail_json.contains("\"has_blocking_conflicts\":true"));
    assert!(fail_json.contains("\"FAIL_EXISTING_CONFLICT\""));

    // 2. --plan-only --existing skip
    let skip_out = Command::new(cli_bin())
        .env("APATE_S03_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--plan-only",
            "--json",
            "--item",
            "2",
            "--existing",
            "skip",
            "--out-dir",
            target_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_S03_PW",
            arch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(skip_out.status.success());
    let skip_json = String::from_utf8(skip_out.stdout).unwrap();
    assert!(skip_json.contains("\"ok\":true"));
    assert!(skip_json.contains("\"has_blocking_conflicts\":false"));
    assert!(skip_json.contains("\"SKIP_EXISTING\""));

    // 3. --plan-only --existing rename
    let rename_out = Command::new(cli_bin())
        .env("APATE_S03_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--plan-only",
            "--json",
            "--item",
            "2",
            "--existing",
            "rename",
            "--out-dir",
            target_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_S03_PW",
            arch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rename_out.status.success());
    let rename_json = String::from_utf8(rename_out.stdout).unwrap();
    assert!(rename_json.contains("\"ok\":true"));
    assert!(rename_json.contains("\"RENAME_EXISTING\""));
    let resolved_rel = extract_json_str(&rename_json, "resolved_rel_path");
    assert!(!resolved_rel.is_empty() && resolved_rel != "empty.bin");

    // Verify ALL 3 previews were strictly read-only (0 writes, identical SHA-256 & mtime).
    assert_eq!(count_all_entries(&target_dir), 1);
    assert_eq!(sha256_bytes(&fs::read(&existing_file).unwrap()), orig_sha);
    assert_eq!(
        fs::metadata(&existing_file).unwrap().modified().unwrap(),
        orig_mtime
    );

    // Execute real export --existing rename and confirm 1:1 match with preview.
    let exec_rename = Command::new(cli_bin())
        .env("APATE_S03_PW", std::str::from_utf8(pw).unwrap())
        .args([
            "export",
            "--json",
            "--item",
            "2",
            "--existing",
            "rename",
            "--out-dir",
            target_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_S03_PW",
            arch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exec_rename.status.success(), "{}", String::from_utf8_lossy(&exec_rename.stderr));
    assert_eq!(count_all_entries(&target_dir), 2);
    assert_eq!(sha256_bytes(&fs::read(&existing_file).unwrap()), orig_sha);
    assert_eq!(
        fs::metadata(&existing_file).unwrap().modified().unwrap(),
        orig_mtime
    );
    assert_eq!(fs::read(target_dir.join(&resolved_rel)).unwrap().len(), 0);
}

#[cfg(unix)]
#[test]
fn cli_sec04_pty_echo_protection_and_recovery_key_json() {
    let tmp = TempDir::new("sec04_pty");
    let src_file = tmp.path().join("pty_src.txt");
    fs::write(&src_file, b"PTY synthetic payload").unwrap();

    // Verify gen-recovery-key --json and wrong recovery key error sanitization.
    let gen_out = Command::new(cli_bin())
        .args(["gen-recovery-key", "--json"])
        .output()
        .unwrap();
    assert!(gen_out.status.success());
    let gen_rk = extract_json_str(&String::from_utf8(gen_out.stdout).unwrap(), "recovery_key");
    assert_eq!(gen_rk.len(), 74);
    assert!(gen_rk.starts_with("APV2-"));

    let sentinel_rk = "APV2-XXXX-BAD-SENTINEL-RECOVERY-KEY";
    let bad_arch = tmp.path().join("dummy.apate");
    {
        let sources = vec![SourceInput {
            rel_path: "a.txt".to_owned(),
            kind: SourceInputKind::File {
                data: Arc::new(MemoryDataSource::new(b"x".to_vec())),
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
            &TargetCapabilities::default(),
            &CreateOptions {
                chunk_size: 65_536,
                enable_recovery_key: true,
                kdf_profile: KdfProfile::LowMemory,
                created_unix_ms: 0,
            },
            &Budget::standard(),
            &CancelToken::new(),
        )
        .unwrap();
        let mut sink = MemoryArchiveSink::new(false);
        with_kdf_lock(|| {
            create(
                &plan,
                &CreateCredentials {
                    passphrase: Zeroizing::new(b"pw".to_vec()),
                    kdf_profile: KdfProfile::LowMemory,
                    enable_recovery_key: true,
                },
                &AppearanceSpec::StandaloneApate,
                &mut sink,
                &mut NoopProgress,
                &CancelToken::new(),
            )
        })
        .unwrap();
        fs::write(&bad_arch, sink.data()).unwrap();
    }
    let bad_rk_res = Command::new(cli_bin())
        .env("APATE_SENTINEL_RK", sentinel_rk)
        .args([
            "verify",
            "--json",
            "--recovery-key-env",
            "APATE_SENTINEL_RK",
            bad_arch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_rk_res.status.code(), Some(3));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&bad_rk_res.stdout),
        String::from_utf8_lossy(&bad_rk_res.stderr)
    );
    assert!(!combined.contains(sentinel_rk));

    // Python pty.openpty() + termios harness covering all 4 TTY scenarios.
    let py = r#"
import errno, json, os, pty, select, subprocess, sys, termios, time

cli_bin = sys.argv[1]
work_dir = sys.argv[2]
src_file = sys.argv[3]
empty_path_dir = os.path.join(work_dir, "empty_bin")
os.makedirs(empty_path_dir, exist_ok=True)

def read_until(master, needle, timeout=10.0):
    buf = bytearray()
    deadline = time.time() + timeout
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], 0.05)
        if not r:
            continue
        try:
            chunk = os.read(master, 4096)
        except OSError as e:
            if e.errno == errno.EIO:
                break
            raise
        if not chunk:
            break
        buf.extend(chunk)
        if needle in buf:
            break
    return bytes(buf)

def run_pty(out_path, initial_echo, env_path, send_bytes, expect_prompt, close_eof=False):
    master, slave = pty.openpty()
    attrs = termios.tcgetattr(slave)
    if initial_echo:
        attrs[3] |= termios.ECHO
    else:
        attrs[3] &= ~termios.ECHO
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    env = os.environ.copy()
    env["PATH"] = env_path
    proc = subprocess.Popen(
        [cli_bin, "create", "--json", "--kdf-profile", "low-memory", "--with-recovery-key", "--out", out_path, src_file],
        stdin=slave,
        stdout=subprocess.PIPE,
        stderr=slave,
        env=env,
        close_fds=True,
    )
    os.close(slave)
    captured = b""
    if expect_prompt:
        captured += read_until(master, b"Enter passphrase: ", 10.0)
        assert b"Enter passphrase: " in captured, f"missing prompt: {captured!r}"
        if close_eof:
            # Ctrl-D (VEOF) twice or once on empty canonical line triggers EOF
            os.write(master, b"\x04")
        elif send_bytes:
            os.write(master, send_bytes)
    else:
        # Wait for proc to exit without sending anything
        pass
    stdout_bytes = proc.stdout.read()
    proc.wait(timeout=30)
    # Drain remaining stderr on master
    deadline = time.time() + 1.0
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], 0.05)
        if not r:
            break
        try:
            chunk = os.read(master, 4096)
        except OSError as e:
            if e.errno == errno.EIO:
                break
            raise
        if not chunk:
            break
        captured += chunk
    after_attrs = termios.tcgetattr(master)
    after_echo = bool(after_attrs[3] & termios.ECHO)
    os.close(master)
    return proc.returncode, stdout_bytes.decode("utf-8", "replace"), captured.decode("utf-8", "replace"), after_echo

orig_path = os.environ["PATH"]

# 1. ECHO=true -> restored to ECHO=true, passphrase NOT echoed
arch1 = os.path.join(work_dir, "pty1.apate")
pw1 = "  pty-pw-123  "
rc, out, pty_log, echo_after = run_pty(arch1, True, orig_path, (pw1 + "\n").encode(), True)
assert rc == 0, f"case1 rc={rc} pty={pty_log!r}"
assert echo_after is True, f"case1 echo not restored: {echo_after}"
assert "pty-pw-123" not in pty_log, f"case1 leaked passphrase: {pty_log!r}"
doc1 = json.loads(out)
assert doc1["ok"] is True and doc1["recovery_key"].startswith("APV2-") and len(doc1["recovery_key"]) == 74

# 2. ECHO=false -> stays ECHO=false (never erroneously enabled)
arch2 = os.path.join(work_dir, "pty2.apate")
rc, out, pty_log, echo_after = run_pty(arch2, False, orig_path, (pw1 + "\n").encode(), True)
assert rc == 0, f"case2 rc={rc} pty={pty_log!r}"
assert echo_after is False, f"case2 erroneously turned ECHO on: {echo_after}"
assert "pty-pw-123" not in pty_log

# 3. Missing stty (empty PATH) -> safe failure, NO prompt, ECHO untouched
arch3 = os.path.join(work_dir, "pty3.apate")
rc, out, pty_log, echo_after = run_pty(arch3, True, empty_path_dir, b"", False)
assert rc != 0, f"case3 expected failure when stty missing, got rc=0"
assert "Enter passphrase:" not in pty_log, f"case3 printed prompt without stty: {pty_log!r}"
assert echo_after is True
assert not os.path.exists(arch3)

# 4. EOF after prompt on ECHO=true -> CANCELLED(5), ECHO restored to true
arch4 = os.path.join(work_dir, "pty4.apate")
rc, out, pty_log, echo_after = run_pty(arch4, True, orig_path, b"", True, close_eof=True)
assert rc == 5, f"case4 expected CANCELLED(5), got {rc} pty={pty_log!r}"
assert echo_after is True, f"case4 echo not restored after EOF: {echo_after}"
assert not os.path.exists(arch4)

# 5-8. Explicit raw-byte credential entries connected to synthetic PTY (ECHO=on)
# MUST all be rejected with INVALID_ARGUMENT(17), zero prompt, zero read, zero echo!
def run_explicit_pty(args, sentinel):
    master, slave = pty.openpty()
    attrs = termios.tcgetattr(slave)
    attrs[3] |= termios.ECHO
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    proc = subprocess.Popen(
        [cli_bin] + args,
        stdin=slave,
        stdout=subprocess.PIPE,
        stderr=slave,
        close_fds=True,
    )
    os.close(slave)
    stdout_bytes = proc.stdout.read()
    proc.wait(timeout=15)
    buf = bytearray()
    deadline = time.time() + 0.5
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], 0.05)
        if not r:
            break
        try:
            chunk = os.read(master, 4096)
        except OSError as e:
            if e.errno == errno.EIO:
                break
            raise
        if not chunk:
            break
        buf.extend(chunk)
    after_attrs = termios.tcgetattr(master)
    after_echo = bool(after_attrs[3] & termios.ECHO)
    os.close(master)
    pty_text = buf.decode("utf-8", "replace")
    assert proc.returncode == 17, f"explicit {args} expected rc=17, got {proc.returncode}, pty={pty_text!r}"
    assert "Enter passphrase:" not in pty_text, f"explicit {args} printed prompt: {pty_text!r}"
    assert sentinel not in pty_text, f"explicit {args} leaked sentinel: {pty_text!r}"
    assert sentinel not in stdout_bytes.decode("utf-8", "replace")
    assert after_echo is True

for explicit_args in [
    ["verify", "--passphrase-stdin", arch1],
    ["verify", "--passphrase-fd", "0", arch1],
    ["verify", "--passphrase-file", "/dev/fd/0", arch1],
    ["verify", "--recovery-key-file", "/dev/fd/0", arch1],
]:
    run_explicit_pty(explicit_args, "EXPLICIT_TTY_SENTINEL")

print("PTY_ALL_8_OK")
"#;
    let py_out = Command::new("python3")
        .args(["-c", py, cli_bin(), tmp.path().to_str().unwrap(), src_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        py_out.status.success(),
        "PTY test failed: stdout={} stderr={}",
        String::from_utf8_lossy(&py_out.stdout),
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert!(String::from_utf8_lossy(&py_out.stdout).contains("PTY_ALL_8_OK"));

    // Confirm case 1 archive unlocks with exact raw spaces, fails when trimmed.
    let arch1 = tmp.path().join("pty1.apate");
    let ok_v = Command::new(cli_bin())
        .env("APATE_PTY_PW", "  pty-pw-123  ")
        .args(["verify", "--passphrase-env", "APATE_PTY_PW", arch1.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ok_v.status.success());
    let bad_v = Command::new(cli_bin())
        .env("APATE_PTY_PW", "pty-pw-123")
        .args(["verify", "--passphrase-env", "APATE_PTY_PW", arch1.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_v.status.code(), Some(3));
}

#[cfg(unix)]
#[test]
fn cli_s04_01_root_symlink_permission_revocation_cleanup_and_signal_restart() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("s04_faults");
    let pw = "s04-fault-pass";
    let src_16m = tmp.path().join("big16.bin");
    let data = deterministic_payload(0x5040_5040_5040_5040, 16 * 1024 * 1024);
    let src_16m_sha = sha256_bytes(&data);
    fs::write(&src_16m, &data).unwrap();
    drop(data);

    let (ev_bin, _ev_profile) = resolve_evidence_cli_bin();
    let arch_16m = tmp.path().join("big16.apate");
    let c_init = Command::new(&ev_bin)
        .env("APATE_S04_PW", pw)
        .args([
            "create",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_S04_PW",
            "--out",
            arch_16m.to_str().unwrap(),
            src_16m.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(c_init.status.success(), "{}", String::from_utf8_lossy(&c_init.stderr));

    // (a) Export root itself is a symlink -> rejected (15), outside dir 0 entries.
    let real_outside = tmp.path().join("outside_root");
    fs::create_dir_all(&real_outside).unwrap();
    let root_symlink = tmp.path().join("symlink_out_dir");
    std::os::unix::fs::symlink(&real_outside, &root_symlink).unwrap();
    let sym_exp = Command::new(&ev_bin)
        .env("APATE_S04_PW", pw)
        .args([
            "export",
            "--passphrase-env",
            "APATE_S04_PW",
            "--out-dir",
            root_symlink.to_str().unwrap(),
            arch_16m.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(sym_exp.status.code(), Some(15));
    assert_eq!(count_all_entries(&real_outside), 0);

    let sym_dry = Command::new(&ev_bin)
        .env("APATE_S04_PW", pw)
        .args([
            "export",
            "--plan-only",
            "--passphrase-env",
            "APATE_S04_PW",
            "--out-dir",
            root_symlink.to_str().unwrap(),
            arch_16m.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(sym_dry.status.code(), Some(15));
    assert_eq!(count_all_entries(&real_outside), 0);

    // Check whether current user is non-root before chmod 0555 enforcement tests.
    let euid_out = Command::new("id").arg("-u").output().unwrap();
    let is_root = String::from_utf8_lossy(&euid_out.stdout).trim() == "0";
    assert!(!is_root, "permission revocation test requires non-root user");

    // (b) Pre-export permission revocation (chmod 0555) -> REAUTH_REQUIRED(9), existing untouched.
    let ro_dir = tmp.path().join("ro_export_dir");
    fs::create_dir_all(&ro_dir).unwrap();
    let keep_file = ro_dir.join("keep.txt");
    fs::write(&keep_file, b"KEEP_RO").unwrap();
    let keep_sha = sha256_bytes(&fs::read(&keep_file).unwrap());
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let _ro_guard = ChmodRestoreGuard {
        path: ro_dir.clone(),
        mode: 0o755,
    };
    let ro_exp = Command::new(&ev_bin)
        .env("APATE_S04_PW", pw)
        .args([
            "export",
            "--json",
            "--passphrase-env",
            "APATE_S04_PW",
            "--out-dir",
            ro_dir.to_str().unwrap(),
            arch_16m.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ro_exp.status.code(), Some(9));
    assert_eq!(sha256_bytes(&fs::read(&keep_file).unwrap()), keep_sha);
    assert_eq!(dir_tmp_stats(&ro_dir).0, 0);
    drop(_ro_guard);

    // (c) Mid-export permission revocation (chmod 0555 after .tmp appears) -> commit & remove fail
    // with honest CleanupReport: target_deleted=false, residual_bytes_possible=true!
    let race_dir = tmp.path().join("race_export_dir");
    fs::create_dir_all(&race_dir).unwrap();
    let race_keep = race_dir.join("keep.txt");
    fs::write(&race_keep, b"KEEP_RACE").unwrap();
    let mut child = Command::new(&ev_bin)
        .env("APATE_S04_PW", pw)
        .args([
            "export",
            "--json",
            "--passphrase-env",
            "APATE_S04_PW",
            "--out-dir",
            race_dir.to_str().unwrap(),
            arch_16m.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_tmp = false;
    while Instant::now() < deadline {
        if dir_tmp_stats(&race_dir).0 > 0 {
            fs::set_permissions(&race_dir, fs::Permissions::from_mode(0o555)).unwrap();
            saw_tmp = true;
            break;
        }
        if child.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_micros(250));
    }
    let _race_guard = ChmodRestoreGuard {
        path: race_dir.clone(),
        mode: 0o755,
    };
    assert!(saw_tmp, "did not observe .tmp file during 16 MiB export");
    let race_out = child.wait_with_output().unwrap();
    let race_stderr = String::from_utf8_lossy(&race_out.stderr);
    assert_eq!(race_out.status.code(), Some(9), "stderr={race_stderr}");
    assert!(race_stderr.contains("\"target_deleted\":false"), "stderr={race_stderr}");
    assert!(
        race_stderr.contains("\"residual_bytes_possible\":true"),
        "stderr={race_stderr}"
    );
    assert!(!race_dir.join("big16.bin").exists());
    let (race_tmp_count, race_tmp_bytes) = dir_tmp_stats(&race_dir);
    assert_eq!(race_tmp_count, 1);
    assert_eq!(sha256_bytes(&fs::read(&race_keep).unwrap()), sha256_bytes(b"KEEP_RACE"));
    drop(_race_guard);

    // (c2) Mid-export parent directory move + replacement (`P1-06-S04-01`, `dirfd`-relative):
    //   (c2a) Writable moved dir + replacement dir at orig path with sentinel -> CLI refuses commit
    //         (exit 15), `unlinkat(&parent_fd)` genuinely deletes `.tmp` in moved dir (0 residual!),
    //         and replacement dir at orig path is 100% untouched!
    let move_ok_orig = tmp.path().join("move_writable_orig");
    let move_ok_dest = tmp.path().join("move_writable_dest");
    fs::create_dir_all(&move_ok_orig).unwrap();
    let mut move_ok_child = Command::new(&ev_bin)
        .env("APATE_S04_PW", pw)
        .args([
            "export",
            "--json",
            "--passphrase-env",
            "APATE_S04_PW",
            "--out-dir",
            move_ok_orig.to_str().unwrap(),
            arch_16m.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let move_ok_deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_move_ok_tmp = false;
    while Instant::now() < move_ok_deadline {
        if dir_tmp_stats(&move_ok_orig).0 > 0 {
            fs::rename(&move_ok_orig, &move_ok_dest).unwrap();
            fs::create_dir(&move_ok_orig).unwrap();
            fs::write(move_ok_orig.join("replacement_sentinel.txt"), b"REPLACEMENT_SAFE").unwrap();
            saw_move_ok_tmp = true;
            break;
        }
        if move_ok_child.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_micros(250));
    }
    assert!(saw_move_ok_tmp, "did not observe .tmp file before writable parent-dir move");
    let move_ok_out = move_ok_child.wait_with_output().unwrap();
    let move_ok_stderr = String::from_utf8_lossy(&move_ok_out.stderr);
    assert_eq!(
        move_ok_out.status.code(),
        Some(15),
        "writable parent-dir move must refuse commit with INVALID_PATH(15): {move_ok_stderr}"
    );
    assert!(
        move_ok_stderr.contains("\"target_deleted\":true"),
        "dirfd unlinkat on writable moved dir must genuinely delete temp: {move_ok_stderr}"
    );
    assert!(
        move_ok_stderr.contains("\"residual_bytes_possible\":false"),
        "dirfd unlinkat on writable moved dir must report zero residual: {move_ok_stderr}"
    );
    assert!(!move_ok_dest.join("big16.bin").exists());
    assert!(!move_ok_orig.join("big16.bin").exists());
    let (move_ok_tmp_count, move_ok_tmp_bytes) = dir_tmp_stats(&move_ok_dest);
    assert_eq!(move_ok_tmp_count, 0);
    assert_eq!(move_ok_tmp_bytes, 0);
    assert_eq!(
        fs::read(move_ok_orig.join("replacement_sentinel.txt")).unwrap(),
        b"REPLACEMENT_SAFE"
    );
    assert_eq!(count_all_entries(&move_ok_orig), 1);

    //   (c2b) Moved dir + `chmod 0555` permission revocation + replacement dir at orig path ->
    //         CLI refuses commit (exit 15), `unlinkat(&parent_fd)` hits EACCES and conservatively
    //         reports target_deleted=false, residual_bytes_possible=true, replacement dir untouched!
    let move_orig = tmp.path().join("move_export_orig");
    let move_dest = tmp.path().join("move_export_dest");
    fs::create_dir_all(&move_orig).unwrap();
    let _move_dest_perm_guard = ChmodRestoreGuard {
        path: move_dest.clone(),
        mode: 0o755,
    };
    let mut move_child = Command::new(&ev_bin)
        .env("APATE_S04_PW", pw)
        .args([
            "export",
            "--json",
            "--passphrase-env",
            "APATE_S04_PW",
            "--out-dir",
            move_orig.to_str().unwrap(),
            arch_16m.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let move_deadline = Instant::now() + Duration::from_secs(15);
    let mut saw_move_tmp = false;
    while Instant::now() < move_deadline {
        if dir_tmp_stats(&move_orig).0 > 0 {
            fs::rename(&move_orig, &move_dest).unwrap();
            fs::set_permissions(&move_dest, fs::Permissions::from_mode(0o555)).unwrap();
            fs::create_dir(&move_orig).unwrap();
            fs::write(move_orig.join("replacement_sentinel.txt"), b"REPLACEMENT_RO_SAFE").unwrap();
            saw_move_tmp = true;
            break;
        }
        if move_child.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_micros(250));
    }
    assert!(saw_move_tmp, "did not observe .tmp file before revoked parent-dir move");
    let move_out = move_child.wait_with_output().unwrap();
    let move_stderr = String::from_utf8_lossy(&move_out.stderr);
    assert!(!move_out.status.success(), "move export unexpectedly succeeded");
    assert!(
        move_stderr.contains("\"target_deleted\":false"),
        "revoked parent-dir move must report target_deleted=false: {move_stderr}"
    );
    assert!(
        move_stderr.contains("\"residual_bytes_possible\":true"),
        "revoked parent-dir move must report residual_bytes_possible=true: {move_stderr}"
    );
    assert!(!move_orig.join("big16.bin").exists());
    assert!(!move_dest.join("big16.bin").exists());
    assert_eq!(
        fs::read(move_orig.join("replacement_sentinel.txt")).unwrap(),
        b"REPLACEMENT_RO_SAFE"
    );
    assert_eq!(count_all_entries(&move_orig), 1);
    let (move_tmp_count, move_tmp_bytes) = dir_tmp_stats(&move_dest);
    assert_eq!(move_tmp_count, 1);
    drop(_move_dest_perm_guard);

    // (d) Process interruption (SIGKILL and SIGTERM) during 16 MiB create + safe restart.
    let mut sig_records = Vec::new();
    for sig in ["-KILL", "-TERM"] {
        let sig_dir = tmp.path().join(format!("sig_{}", &sig[1..]));
        fs::create_dir_all(&sig_dir).unwrap();
        let target_arch = sig_dir.join("interrupted.apate");
        let mut p = Command::new(&ev_bin)
            .env("APATE_S04_PW", pw)
            .args([
                "create",
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_S04_PW",
                "--out",
                target_arch.to_str().unwrap(),
                src_16m.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let pid_str = p.id().to_string();
        let sig_deadline = Instant::now() + Duration::from_secs(15);
        let mut saw_arch_tmp = false;
        while Instant::now() < sig_deadline {
            if dir_tmp_stats(&sig_dir).0 > 0 {
                let k = Command::new("kill").args([sig, &pid_str]).output().unwrap();
                assert!(k.status.success());
                saw_arch_tmp = true;
                break;
            }
            if p.try_wait().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_micros(250));
        }
        assert!(saw_arch_tmp, "did not observe .tmp file during create ({sig})");
        let status = p.wait().unwrap();
        assert!(!status.success());
        assert!(!target_arch.exists(), "final archive must not exist after {sig}");
        assert_eq!(sha256_bytes(&fs::read(&src_16m).unwrap()), src_16m_sha);
        let (tmp_cnt, tmp_bytes) = dir_tmp_stats(&sig_dir);
        assert_eq!(tmp_cnt, 1, "expected 1 isolated .tmp after abrupt {sig}");

        // Restart cleanly to the exact same final path.
        let restart = Command::new(&ev_bin)
            .env("APATE_S04_PW", pw)
            .args([
                "create",
                "--json",
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_S04_PW",
                "--out",
                target_arch.to_str().unwrap(),
                src_16m.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(restart.status.success(), "restart failed: {}", String::from_utf8_lossy(&restart.stderr));
        let restart_ver = Command::new(&ev_bin)
            .env("APATE_S04_PW", pw)
            .args([
                "verify",
                "--passphrase-env",
                "APATE_S04_PW",
                target_arch.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(restart_ver.status.success());
        sig_records.push(format!(
            "{{\"signal\": \"{}\", \"final_path_absent_after_kill\": true, \"source_unchanged\": true, \"isolated_tmp_residual_count\": {tmp_cnt}, \"isolated_tmp_residual_bytes\": {tmp_bytes}, \"restart_create_and_verify\": \"PASS\"}}",
            &sig[1..]
        ));
    }

    // (e) read-at --out guards: existing file, dangling symlink, read-only parent dir.
    let ra_dir = tmp.path().join("ra_guards");
    fs::create_dir_all(&ra_dir).unwrap();
    let ra_existing = ra_dir.join("exist.bin");
    fs::write(&ra_existing, b"KEEP_RA").unwrap();
    let ra_exist_res = Command::new(&ev_bin)
        .env("APATE_S04_PW", pw)
        .args([
            "read-at",
            "--passphrase-env",
            "APATE_S04_PW",
            "--object-id",
            "1",
            "--offset",
            "0",
            "--len",
            "16",
            "--out",
            ra_existing.to_str().unwrap(),
            arch_16m.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ra_exist_res.status.code(), Some(15));
    assert_eq!(fs::read(&ra_existing).unwrap(), b"KEEP_RA");

    let ra_dangling = ra_dir.join("dangling.bin");
    let ra_missing_target = ra_dir.join("never_existed.bin");
    std::os::unix::fs::symlink(&ra_missing_target, &ra_dangling).unwrap();
    let ra_dang_res = Command::new(&ev_bin)
        .env("APATE_S04_PW", pw)
        .args([
            "read-at",
            "--passphrase-env",
            "APATE_S04_PW",
            "--object-id",
            "1",
            "--offset",
            "0",
            "--len",
            "16",
            "--out",
            ra_dangling.to_str().unwrap(),
            arch_16m.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ra_dang_res.status.code(), Some(15));
    assert!(!ra_missing_target.exists());

    let ra_ro_dir = tmp.path().join("ra_ro_dir");
    fs::create_dir_all(&ra_ro_dir).unwrap();
    fs::set_permissions(&ra_ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let _ra_ro_guard = ChmodRestoreGuard {
        path: ra_ro_dir.clone(),
        mode: 0o755,
    };
    let ra_ro_out = ra_ro_dir.join("secret_slice.bin");
    let ra_ro_res = Command::new(&ev_bin)
        .env("APATE_S04_PW", pw)
        .args([
            "read-at",
            "--passphrase-env",
            "APATE_S04_PW",
            "--object-id",
            "1",
            "--offset",
            "0",
            "--len",
            "16",
            "--out",
            ra_ro_out.to_str().unwrap(),
            arch_16m.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ra_ro_res.status.code(), Some(9));
    assert_eq!(count_all_entries(&ra_ro_dir), 0);
    drop(_ra_ro_guard);

    // (f) Full 3-path (`export`, `create`, `read-at --out`) x (cleanup_success + cleanup_failure)
    //     x (text + json) matrix directly against `&ev_bin` (Release binary when generating
    //     P1-06-R6 evidence JSON), recording sanitized diagnostics and exact disk residue!
    let tmp_root_str = tmp.path().to_str().unwrap().to_owned();
    let arch_16m_sha = sha256_bytes(&fs::read(&arch_16m).unwrap());
    let mut tampered_16m = fs::read(&arch_16m).unwrap();
    let last_b = tampered_16m.len() - 1;
    tampered_16m[last_b] ^= 0x01;
    let tampered_arch_16m = tmp.path().join("big16_tampered.apate");
    fs::write(&tampered_arch_16m, &tampered_16m).unwrap();
    let tampered_16m_sha = sha256_bytes(&tampered_16m);
    drop(tampered_16m);

    fn has_tmp_file_fast(dir: &Path) -> bool {
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().ends_with(".tmp") {
                return true;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn assert_release_cleanup_diag(
        stderr: &str,
        json_flag: bool,
        expected_code: u32,
        expected_name: &str,
        target_deleted: bool,
        residual_possible: bool,
        cleanup_err: Option<(u32, &str)>,
        forbidden: &[&str],
    ) {
        for tok in forbidden {
            assert!(
                !stderr.contains(tok),
                "release stderr leaked {tok:?}: {stderr}"
            );
        }
        assert!(
            !stderr
                .to_ascii_lowercase()
                .contains("committed target successfully"),
            "release stderr falsely claimed commit success: {stderr}"
        );
        if json_flag {
            assert!(stderr.contains("\"ok\":false"), "stderr={stderr}");
            assert!(
                stderr.contains(&format!("\"error_code\":{expected_code}")),
                "stderr={stderr}"
            );
            assert!(
                stderr.contains(&format!("\"error_name\":\"{expected_name}\"")),
                "stderr={stderr}"
            );
            assert!(
                stderr.contains(&format!("\"target_deleted\":{target_deleted}")),
                "stderr={stderr}"
            );
            assert!(
                stderr.contains(&format!(
                    "\"residual_bytes_possible\":{residual_possible}"
                )),
                "stderr={stderr}"
            );
            if let Some((ce_code, ce_name)) = cleanup_err {
                assert!(
                    stderr.contains(&format!("\"cleanup_error_code\":{ce_code}")),
                    "stderr={stderr}"
                );
                assert!(
                    stderr.contains(&format!("\"cleanup_error_name\":\"{ce_name}\"")),
                    "stderr={stderr}"
                );
            }
        } else {
            assert!(
                stderr.contains(&format!("[{expected_name}({expected_code})]")),
                "stderr={stderr}"
            );
            assert!(
                stderr.contains(&format!(
                    "target_deleted={target_deleted}, residual_bytes_possible={residual_possible}"
                )),
                "stderr={stderr}"
            );
            if let Some((ce_code, ce_name)) = cleanup_err {
                assert!(
                    stderr.contains(&format!("cleanup_error={ce_name}({ce_code})")),
                    "stderr={stderr}"
                );
            }
        }
    }

    let mut matrix_entries: Vec<String> = Vec::new();
    for json_flag in [false, true] {
        let mode = if json_flag { "json" } else { "text" };

        // 1. export — cleanup_success (tampered multi-chunk archive)
        {
            let d = tmp.path().join(format!("m_exp_tamper_{mode}"));
            fs::create_dir_all(&d).unwrap();
            let keep = d.join("keep.txt");
            fs::write(&keep, b"KEEP_M_EXP_TAMPER").unwrap();
            let keep_sha = sha256_bytes(b"KEEP_M_EXP_TAMPER");
            let mut args = vec!["export"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--passphrase-env",
                "APATE_S04_PW",
                "--out-dir",
                d.to_str().unwrap(),
                tampered_arch_16m.to_str().unwrap(),
            ]);
            let out = Command::new(&ev_bin)
                .env("APATE_S04_PW", pw)
                .args(&args)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(3), "stderr={stderr}");
            assert_release_cleanup_diag(
                &stderr,
                json_flag,
                3,
                "AUTH_FAILED",
                true,
                false,
                None,
                &[&tmp_root_str, "big16_tampered.apate", "big16.bin", pw],
            );
            assert!(!d.join("big16.bin").exists());
            let (tc, tb) = dir_tmp_stats(&d);
            assert_eq!((tc, tb), (0, 0));
            assert_eq!(sha256_bytes(&fs::read(&keep).unwrap()), keep_sha);
            assert_eq!(sha256_bytes(&fs::read(&tampered_arch_16m).unwrap()), tampered_16m_sha);
            matrix_entries.push(format!(
                "{{\"path\": \"export\", \"scenario\": \"cleanup_success_tampered\", \"output_mode\": \"{mode}\", \"exit_code\": 3, \"target_deleted\": true, \"residual_bytes_possible\": false, \"final_exists\": false, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"existing_and_source_unchanged\": true}}"
            ));
        }

        // 2. export — cleanup_success (mid-export writable parent-dir move)
        {
            let orig = tmp.path().join(format!("m_exp_move_ok_orig_{mode}"));
            let moved = tmp.path().join(format!("m_exp_move_ok_dest_{mode}"));
            fs::create_dir_all(&orig).unwrap();
            let mut args = vec!["export"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--passphrase-env",
                "APATE_S04_PW",
                "--out-dir",
                orig.to_str().unwrap(),
                arch_16m.to_str().unwrap(),
            ]);
            let mut child = Command::new(&ev_bin)
                .env("APATE_S04_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let dl = Instant::now() + Duration::from_secs(15);
            let mut saw = false;
            while Instant::now() < dl {
                if has_tmp_file_fast(&orig) {
                    fs::rename(&orig, &moved).unwrap();
                    fs::create_dir(&orig).unwrap();
                    fs::write(orig.join("big16.bin"), b"M_EXP_MOVE_OK_SENTINEL").unwrap();
                    saw = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw, "m_exp_move_ok ({mode}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(15), "stderr={stderr}");
            assert_release_cleanup_diag(
                &stderr,
                json_flag,
                15,
                "INVALID_PATH",
                true,
                false,
                None,
                &[&tmp_root_str, "big16.bin", "big16.apate", pw],
            );
            assert!(!moved.join("big16.bin").exists());
            let (tc, tb) = dir_tmp_stats(&moved);
            assert_eq!((tc, tb), (0, 0));
            assert_eq!(fs::read(orig.join("big16.bin")).unwrap(), b"M_EXP_MOVE_OK_SENTINEL");
            assert_eq!(count_all_entries(&orig), 1);
            assert_eq!(sha256_bytes(&fs::read(&arch_16m).unwrap()), arch_16m_sha);
            matrix_entries.push(format!(
                "{{\"path\": \"export\", \"scenario\": \"cleanup_success_parent_move\", \"output_mode\": \"{mode}\", \"exit_code\": 15, \"target_deleted\": true, \"residual_bytes_possible\": false, \"final_exists\": false, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"replacement_and_source_unchanged\": true}}"
            ));
        }

        // 3. export — cleanup_failure (mid-export chmod 0555)
        {
            let d = tmp.path().join(format!("m_exp_ro_{mode}"));
            fs::create_dir_all(&d).unwrap();
            let _g = ChmodRestoreGuard {
                path: d.clone(),
                mode: 0o755,
            };
            let keep = d.join("keep.txt");
            fs::write(&keep, b"KEEP_M_EXP_RO").unwrap();
            let keep_sha = sha256_bytes(b"KEEP_M_EXP_RO");
            let mut args = vec!["export"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--passphrase-env",
                "APATE_S04_PW",
                "--out-dir",
                d.to_str().unwrap(),
                arch_16m.to_str().unwrap(),
            ]);
            let mut child = Command::new(&ev_bin)
                .env("APATE_S04_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let dl = Instant::now() + Duration::from_secs(15);
            let mut saw = false;
            while Instant::now() < dl {
                if has_tmp_file_fast(&d) {
                    fs::set_permissions(&d, fs::Permissions::from_mode(0o555)).unwrap();
                    saw = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw, "m_exp_ro ({mode}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(9), "stderr={stderr}");
            assert_release_cleanup_diag(
                &stderr,
                json_flag,
                9,
                "REAUTH_REQUIRED",
                false,
                true,
                Some((9, "REAUTH_REQUIRED")),
                &[&tmp_root_str, "big16.bin", "big16.apate", pw],
            );
            assert!(!d.join("big16.bin").exists());
            let (tc, tb) = dir_tmp_stats(&d);
            assert_eq!(tc, 1);
            assert_eq!(tb, 16 * 1024 * 1024);
            assert_eq!(sha256_bytes(&fs::read(&keep).unwrap()), keep_sha);
            assert_eq!(sha256_bytes(&fs::read(&arch_16m).unwrap()), arch_16m_sha);
            matrix_entries.push(format!(
                "{{\"path\": \"export\", \"scenario\": \"cleanup_failure_chmod_0555\", \"output_mode\": \"{mode}\", \"exit_code\": 9, \"target_deleted\": false, \"residual_bytes_possible\": true, \"cleanup_error_code\": 9, \"final_exists\": false, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"existing_and_source_unchanged\": true}}"
            ));
        }

        // 4. export — cleanup_failure (mid-export parent move + chmod 0555)
        {
            let orig = tmp.path().join(format!("m_exp_move_ro_orig_{mode}"));
            let moved = tmp.path().join(format!("m_exp_move_ro_dest_{mode}"));
            fs::create_dir_all(&orig).unwrap();
            let _g = ChmodRestoreGuard {
                path: moved.clone(),
                mode: 0o755,
            };
            let mut args = vec!["export"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--passphrase-env",
                "APATE_S04_PW",
                "--out-dir",
                orig.to_str().unwrap(),
                arch_16m.to_str().unwrap(),
            ]);
            let mut child = Command::new(&ev_bin)
                .env("APATE_S04_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let dl = Instant::now() + Duration::from_secs(15);
            let mut saw = false;
            while Instant::now() < dl {
                if has_tmp_file_fast(&orig) {
                    fs::rename(&orig, &moved).unwrap();
                    fs::set_permissions(&moved, fs::Permissions::from_mode(0o555)).unwrap();
                    fs::create_dir(&orig).unwrap();
                    fs::write(orig.join("big16.bin"), b"M_EXP_MOVE_RO_SENTINEL").unwrap();
                    saw = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw, "m_exp_move_ro ({mode}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(15), "stderr={stderr}");
            assert_release_cleanup_diag(
                &stderr,
                json_flag,
                15,
                "INVALID_PATH",
                false,
                true,
                Some((9, "REAUTH_REQUIRED")),
                &[&tmp_root_str, "big16.bin", "big16.apate", pw],
            );
            assert!(!moved.join("big16.bin").exists());
            let (tc, tb) = dir_tmp_stats(&moved);
            assert_eq!(tc, 1);
            assert_eq!(tb, 16 * 1024 * 1024);
            assert_eq!(fs::read(orig.join("big16.bin")).unwrap(), b"M_EXP_MOVE_RO_SENTINEL");
            assert_eq!(count_all_entries(&orig), 1);
            assert_eq!(sha256_bytes(&fs::read(&arch_16m).unwrap()), arch_16m_sha);
            matrix_entries.push(format!(
                "{{\"path\": \"export\", \"scenario\": \"cleanup_failure_parent_move_chmod_0555\", \"output_mode\": \"{mode}\", \"exit_code\": 15, \"target_deleted\": false, \"residual_bytes_possible\": true, \"cleanup_error_code\": 9, \"final_exists\": false, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"replacement_and_source_unchanged\": true}}"
            ));
        }

        // 5. create — cleanup_success (mid-create SOURCE_CHANGED(12))
        {
            let d = tmp.path().join(format!("m_create_srcchg_{mode}"));
            fs::create_dir_all(&d).unwrap();
            let keep = d.join("keep.txt");
            fs::write(&keep, b"KEEP_M_CREATE_SRCCHG").unwrap();
            let keep_sha = sha256_bytes(b"KEEP_M_CREATE_SRCCHG");
            let mut_src = tmp.path().join(format!("m_create_mut_{mode}.bin"));
            fs::write(&mut_src, vec![0x5Au8; 65_536]).unwrap();
            let out_arc = d.join("out.apate");
            let mut args = vec!["create"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_S04_PW",
                "--out",
                out_arc.to_str().unwrap(),
                mut_src.to_str().unwrap(),
            ]);
            let mut child = Command::new(&ev_bin)
                .env("APATE_S04_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let dl = Instant::now() + Duration::from_secs(15);
            let mut saw = false;
            while Instant::now() < dl {
                if has_tmp_file_fast(&d) {
                    fs::write(&mut_src, b"MUTATED_BY_TEST").unwrap();
                    saw = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw, "m_create_srcchg ({mode}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(12), "stderr={stderr}");
            assert_release_cleanup_diag(
                &stderr,
                json_flag,
                12,
                "SOURCE_CHANGED",
                true,
                false,
                None,
                &[&tmp_root_str, "out.apate", pw],
            );
            assert!(!out_arc.exists());
            let (tc, tb) = dir_tmp_stats(&d);
            assert_eq!((tc, tb), (0, 0));
            assert_eq!(sha256_bytes(&fs::read(&keep).unwrap()), keep_sha);
            matrix_entries.push(format!(
                "{{\"path\": \"create\", \"scenario\": \"cleanup_success_source_changed\", \"output_mode\": \"{mode}\", \"exit_code\": 12, \"target_deleted\": true, \"residual_bytes_possible\": false, \"final_exists\": false, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"existing_unchanged\": true}}"
            ));
        }

        // 6. create — cleanup_success (mid-create writable parent-dir move)
        {
            let orig = tmp.path().join(format!("m_create_move_ok_orig_{mode}"));
            let moved = tmp.path().join(format!("m_create_move_ok_dest_{mode}"));
            fs::create_dir_all(&orig).unwrap();
            let out_arc = orig.join("out.apate");
            let mut args = vec!["create"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_S04_PW",
                "--out",
                out_arc.to_str().unwrap(),
                src_16m.to_str().unwrap(),
            ]);
            let mut child = Command::new(&ev_bin)
                .env("APATE_S04_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let dl = Instant::now() + Duration::from_secs(15);
            let mut saw = false;
            while Instant::now() < dl {
                if has_tmp_file_fast(&orig) {
                    fs::rename(&orig, &moved).unwrap();
                    fs::create_dir(&orig).unwrap();
                    fs::write(orig.join("out.apate"), b"M_CREATE_MOVE_OK_SENTINEL").unwrap();
                    saw = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw, "m_create_move_ok ({mode}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(15), "stderr={stderr}");
            assert_release_cleanup_diag(
                &stderr,
                json_flag,
                15,
                "INVALID_PATH",
                true,
                false,
                None,
                &[&tmp_root_str, "out.apate", "big16.bin", pw],
            );
            assert!(!moved.join("out.apate").exists());
            let (tc, tb) = dir_tmp_stats(&moved);
            assert_eq!((tc, tb), (0, 0));
            assert_eq!(fs::read(orig.join("out.apate")).unwrap(), b"M_CREATE_MOVE_OK_SENTINEL");
            assert_eq!(count_all_entries(&orig), 1);
            assert_eq!(sha256_bytes(&fs::read(&src_16m).unwrap()), src_16m_sha);
            matrix_entries.push(format!(
                "{{\"path\": \"create\", \"scenario\": \"cleanup_success_parent_move\", \"output_mode\": \"{mode}\", \"exit_code\": 15, \"target_deleted\": true, \"residual_bytes_possible\": false, \"final_exists\": false, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"replacement_and_source_unchanged\": true}}"
            ));
        }

        // 7. create — cleanup_failure (mid-create chmod 0555)
        {
            let d = tmp.path().join(format!("m_create_ro_{mode}"));
            fs::create_dir_all(&d).unwrap();
            let _g = ChmodRestoreGuard {
                path: d.clone(),
                mode: 0o755,
            };
            let keep = d.join("keep.txt");
            fs::write(&keep, b"KEEP_M_CREATE_RO").unwrap();
            let keep_sha = sha256_bytes(b"KEEP_M_CREATE_RO");
            let out_arc = d.join("out.apate");
            let mut args = vec!["create"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_S04_PW",
                "--out",
                out_arc.to_str().unwrap(),
                src_16m.to_str().unwrap(),
            ]);
            let mut child = Command::new(&ev_bin)
                .env("APATE_S04_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let dl = Instant::now() + Duration::from_secs(15);
            let mut saw = false;
            while Instant::now() < dl {
                if has_tmp_file_fast(&d) {
                    fs::set_permissions(&d, fs::Permissions::from_mode(0o555)).unwrap();
                    saw = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw, "m_create_ro ({mode}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(9), "stderr={stderr}");
            assert_release_cleanup_diag(
                &stderr,
                json_flag,
                9,
                "REAUTH_REQUIRED",
                false,
                true,
                Some((9, "REAUTH_REQUIRED")),
                &[&tmp_root_str, "out.apate", "big16.bin", pw],
            );
            assert!(!out_arc.exists());
            let (tc, tb) = dir_tmp_stats(&d);
            assert_eq!(tc, 1);
            assert!(tb > 16 * 1024 * 1024);
            assert_eq!(sha256_bytes(&fs::read(&keep).unwrap()), keep_sha);
            assert_eq!(sha256_bytes(&fs::read(&src_16m).unwrap()), src_16m_sha);
            matrix_entries.push(format!(
                "{{\"path\": \"create\", \"scenario\": \"cleanup_failure_chmod_0555\", \"output_mode\": \"{mode}\", \"exit_code\": 9, \"target_deleted\": false, \"residual_bytes_possible\": true, \"cleanup_error_code\": 9, \"final_exists\": false, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"existing_and_source_unchanged\": true}}"
            ));
        }

        // 8. create — cleanup_failure (mid-create parent move + chmod 0555)
        {
            let orig = tmp.path().join(format!("m_create_move_ro_orig_{mode}"));
            let moved = tmp.path().join(format!("m_create_move_ro_dest_{mode}"));
            fs::create_dir_all(&orig).unwrap();
            let _g = ChmodRestoreGuard {
                path: moved.clone(),
                mode: 0o755,
            };
            let out_arc = orig.join("out.apate");
            let mut args = vec!["create"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_S04_PW",
                "--out",
                out_arc.to_str().unwrap(),
                src_16m.to_str().unwrap(),
            ]);
            let mut child = Command::new(&ev_bin)
                .env("APATE_S04_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let dl = Instant::now() + Duration::from_secs(15);
            let mut saw = false;
            while Instant::now() < dl {
                if has_tmp_file_fast(&orig) {
                    fs::rename(&orig, &moved).unwrap();
                    fs::set_permissions(&moved, fs::Permissions::from_mode(0o555)).unwrap();
                    fs::create_dir(&orig).unwrap();
                    fs::write(orig.join("out.apate"), b"M_CREATE_MOVE_RO_SENTINEL").unwrap();
                    saw = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw, "m_create_move_ro ({mode}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(15), "stderr={stderr}");
            assert_release_cleanup_diag(
                &stderr,
                json_flag,
                15,
                "INVALID_PATH",
                false,
                true,
                Some((9, "REAUTH_REQUIRED")),
                &[&tmp_root_str, "out.apate", "big16.bin", pw],
            );
            assert!(!moved.join("out.apate").exists());
            let (tc, tb) = dir_tmp_stats(&moved);
            assert_eq!(tc, 1);
            assert!(tb > 16 * 1024 * 1024);
            assert_eq!(fs::read(orig.join("out.apate")).unwrap(), b"M_CREATE_MOVE_RO_SENTINEL");
            assert_eq!(count_all_entries(&orig), 1);
            assert_eq!(sha256_bytes(&fs::read(&src_16m).unwrap()), src_16m_sha);
            matrix_entries.push(format!(
                "{{\"path\": \"create\", \"scenario\": \"cleanup_failure_parent_move_chmod_0555\", \"output_mode\": \"{mode}\", \"exit_code\": 15, \"target_deleted\": false, \"residual_bytes_possible\": true, \"cleanup_error_code\": 9, \"final_exists\": false, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"replacement_and_source_unchanged\": true}}"
            ));
        }

        // 9. read-at --out — cleanup_success (mid-write writable parent-dir move)
        {
            let mut caught = false;
            for attempt in 0..8 {
                let orig = tmp.path().join(format!("m_ra_move_ok_orig_{mode}_{attempt}"));
                let moved = tmp.path().join(format!("m_ra_move_ok_dest_{mode}_{attempt}"));
                fs::create_dir_all(&orig).unwrap();
                let out_slice = orig.join("slice.bin");
                let mut args = vec!["read-at"];
                if json_flag {
                    args.push("--json");
                }
                args.extend([
                    "--passphrase-env",
                    "APATE_S04_PW",
                    "--object-id",
                    "1",
                    "--offset",
                    "0",
                    "--len",
                    "4194304",
                    "--out",
                    out_slice.to_str().unwrap(),
                    arch_16m.to_str().unwrap(),
                ]);
                let mut child = Command::new(&ev_bin)
                    .env("APATE_S04_PW", pw)
                    .args(&args)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                let dl = Instant::now() + Duration::from_secs(15);
                let mut saw = false;
                while Instant::now() < dl {
                    if has_tmp_file_fast(&orig) {
                        fs::rename(&orig, &moved).unwrap();
                        fs::create_dir(&orig).unwrap();
                        fs::write(orig.join("slice.bin"), b"M_RA_MOVE_OK_SENTINEL").unwrap();
                        saw = true;
                        break;
                    }
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                    thread::sleep(Duration::from_micros(50));
                }
                let out = child.wait_with_output().unwrap();
                if !saw || out.status.success() {
                    continue;
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.status.code(), Some(15), "stderr={stderr}");
                assert_release_cleanup_diag(
                    &stderr,
                    json_flag,
                    15,
                    "INVALID_PATH",
                    true,
                    false,
                    None,
                    &[&tmp_root_str, "slice.bin", "big16.apate", pw],
                );
                assert!(!moved.join("slice.bin").exists());
                let (tc, tb) = dir_tmp_stats(&moved);
                assert_eq!((tc, tb), (0, 0));
                assert_eq!(fs::read(orig.join("slice.bin")).unwrap(), b"M_RA_MOVE_OK_SENTINEL");
                assert_eq!(count_all_entries(&orig), 1);
                assert_eq!(sha256_bytes(&fs::read(&arch_16m).unwrap()), arch_16m_sha);
                matrix_entries.push(format!(
                    "{{\"path\": \"read-at --out\", \"scenario\": \"cleanup_success_parent_move\", \"output_mode\": \"{mode}\", \"exit_code\": 15, \"target_deleted\": true, \"residual_bytes_possible\": false, \"final_exists\": false, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"replacement_and_source_unchanged\": true}}"
                ));
                caught = true;
                break;
            }
            assert!(caught, "m_ra_move_ok ({mode}) failed to catch .tmp window");
        }

        // 10. read-at --out — cleanup_failure (mid-write chmod 0555)
        {
            let mut caught = false;
            for attempt in 0..8 {
                let d = tmp.path().join(format!("m_ra_ro_{mode}_{attempt}"));
                fs::create_dir_all(&d).unwrap();
                let _g = ChmodRestoreGuard {
                    path: d.clone(),
                    mode: 0o755,
                };
                let keep = d.join("keep.txt");
                fs::write(&keep, b"KEEP_M_RA_RO").unwrap();
                let keep_sha = sha256_bytes(b"KEEP_M_RA_RO");
                let out_slice = d.join("slice.bin");
                let mut args = vec!["read-at"];
                if json_flag {
                    args.push("--json");
                }
                args.extend([
                    "--passphrase-env",
                    "APATE_S04_PW",
                    "--object-id",
                    "1",
                    "--offset",
                    "0",
                    "--len",
                    "4194304",
                    "--out",
                    out_slice.to_str().unwrap(),
                    arch_16m.to_str().unwrap(),
                ]);
                let mut child = Command::new(&ev_bin)
                    .env("APATE_S04_PW", pw)
                    .args(&args)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                let dl = Instant::now() + Duration::from_secs(15);
                let mut saw = false;
                while Instant::now() < dl {
                    if has_tmp_file_fast(&d) {
                        fs::set_permissions(&d, fs::Permissions::from_mode(0o555)).unwrap();
                        saw = true;
                        break;
                    }
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                    thread::sleep(Duration::from_micros(50));
                }
                let out = child.wait_with_output().unwrap();
                if !saw || out.status.success() {
                    continue;
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                let code = out.status.code().unwrap_or(-1);
                assert!(
                    code == 9 || code == 7,
                    "m_ra_ro ({mode}) unexpected code={code}: {stderr}"
                );
                let (ec, en) = if code == 9 {
                    (9u32, "REAUTH_REQUIRED")
                } else {
                    (7u32, "IO")
                };
                assert_release_cleanup_diag(
                    &stderr,
                    json_flag,
                    ec,
                    en,
                    false,
                    true,
                    Some((9, "REAUTH_REQUIRED")),
                    &[&tmp_root_str, "slice.bin", "big16.apate", pw],
                );
                let final_exists = out_slice.exists();
                if code == 9 {
                    assert!(!final_exists);
                }
                let (tc, tb) = dir_tmp_stats(&d);
                assert_eq!(tc, 1);
                assert_eq!(tb, 4 * 1024 * 1024);
                assert_eq!(sha256_bytes(&fs::read(&keep).unwrap()), keep_sha);
                assert_eq!(sha256_bytes(&fs::read(&arch_16m).unwrap()), arch_16m_sha);
                matrix_entries.push(format!(
                    "{{\"path\": \"read-at --out\", \"scenario\": \"cleanup_failure_chmod_0555\", \"output_mode\": \"{mode}\", \"exit_code\": {ec}, \"target_deleted\": false, \"residual_bytes_possible\": true, \"cleanup_error_code\": 9, \"final_exists\": {final_exists}, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"existing_and_source_unchanged\": true}}"
                ));
                caught = true;
                break;
            }
            assert!(caught, "m_ra_ro ({mode}) failed to catch .tmp window");
        }

        // 11. read-at --out — cleanup_failure (mid-write parent move + chmod 0555)
        {
            let mut caught = false;
            for attempt in 0..8 {
                let orig = tmp.path().join(format!("m_ra_move_ro_orig_{mode}_{attempt}"));
                let moved = tmp.path().join(format!("m_ra_move_ro_dest_{mode}_{attempt}"));
                fs::create_dir_all(&orig).unwrap();
                let _g = ChmodRestoreGuard {
                    path: moved.clone(),
                    mode: 0o755,
                };
                let out_slice = orig.join("slice.bin");
                let mut args = vec!["read-at"];
                if json_flag {
                    args.push("--json");
                }
                args.extend([
                    "--passphrase-env",
                    "APATE_S04_PW",
                    "--object-id",
                    "1",
                    "--offset",
                    "0",
                    "--len",
                    "4194304",
                    "--out",
                    out_slice.to_str().unwrap(),
                    arch_16m.to_str().unwrap(),
                ]);
                let mut child = Command::new(&ev_bin)
                    .env("APATE_S04_PW", pw)
                    .args(&args)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                let dl = Instant::now() + Duration::from_secs(15);
                let mut saw = false;
                while Instant::now() < dl {
                    if has_tmp_file_fast(&orig) {
                        fs::rename(&orig, &moved).unwrap();
                        fs::set_permissions(&moved, fs::Permissions::from_mode(0o555)).unwrap();
                        fs::create_dir(&orig).unwrap();
                        fs::write(orig.join("slice.bin"), b"M_RA_MOVE_RO_SENTINEL").unwrap();
                        saw = true;
                        break;
                    }
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                    thread::sleep(Duration::from_micros(50));
                }
                let out = child.wait_with_output().unwrap();
                if !saw || out.status.success() {
                    continue;
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                let code = out.status.code().unwrap_or(-1);
                assert!(
                    code == 15 || code == 9,
                    "m_ra_move_ro ({mode}) unexpected code={code}: {stderr}"
                );
                let (ec, en) = if code == 15 {
                    (15u32, "INVALID_PATH")
                } else {
                    (9u32, "REAUTH_REQUIRED")
                };
                assert_release_cleanup_diag(
                    &stderr,
                    json_flag,
                    ec,
                    en,
                    false,
                    true,
                    Some((9, "REAUTH_REQUIRED")),
                    &[&tmp_root_str, "slice.bin", "big16.apate", pw],
                );
                let moved_final_exists = moved.join("slice.bin").exists();
                let (tc, tb) = dir_tmp_stats(&moved);
                assert_eq!(tc, 1);
                assert_eq!(tb, 4 * 1024 * 1024);
                assert_eq!(fs::read(orig.join("slice.bin")).unwrap(), b"M_RA_MOVE_RO_SENTINEL");
                assert_eq!(count_all_entries(&orig), 1);
                assert_eq!(sha256_bytes(&fs::read(&arch_16m).unwrap()), arch_16m_sha);
                matrix_entries.push(format!(
                    "{{\"path\": \"read-at --out\", \"scenario\": \"cleanup_failure_parent_move_chmod_0555\", \"output_mode\": \"{mode}\", \"exit_code\": {ec}, \"target_deleted\": false, \"residual_bytes_possible\": true, \"cleanup_error_code\": 9, \"final_exists\": {moved_final_exists}, \"tmp_residual_count\": {tc}, \"tmp_residual_bytes\": {tb}, \"sanitized\": true, \"replacement_and_source_unchanged\": true}}"
                ));
                caught = true;
                break;
            }
            assert!(caught, "m_ra_move_ro ({mode}) failed to catch .tmp window");
        }
    }

    let s04_json = format!(
        "{{\"root_symlink_export_code\": 15, \"root_symlink_dry_run_code\": 15, \"outside_dir_entries\": 0, \"pre_export_chmod_0555_code\": 9, \"pre_export_tmp_residual\": 0, \"mid_export_chmod_0555_cleanup_failure\": {{\"exit_code\": 9, \"target_deleted\": false, \"residual_bytes_possible\": true, \"final_file_exists\": false, \"tmp_residual_count\": {race_tmp_count}, \"tmp_residual_bytes\": {race_tmp_bytes}, \"preexisting_file_unchanged\": true}}, \"parent_dir_move_dirfd_zero_residue\": {{\"exit_code\": {}, \"target_deleted\": true, \"residual_bytes_possible\": false, \"replacement_dir_untouched\": true, \"moved_final_exists\": false, \"moved_tmp_residual_count\": {move_ok_tmp_count}, \"moved_tmp_residual_bytes\": {move_ok_tmp_bytes}}}, \"parent_dir_move_cleanup_failure\": {{\"exit_code\": {}, \"target_deleted\": false, \"residual_bytes_possible\": true, \"replacement_dir_untouched\": true, \"moved_final_exists\": false, \"moved_tmp_residual_count\": {move_tmp_count}, \"moved_tmp_residual_bytes\": {move_tmp_bytes}}}, \"signal_interrupt_and_restart\": [{}], \"read_at_out_guards\": {{\"existing_file_code\": 15, \"dangling_symlink_code\": 15, \"readonly_parent_code\": 9, \"readonly_parent_residual\": 0}}, \"three_path_text_and_json_cleanup_matrix\": [{}]}}",
        move_ok_out.status.code().unwrap_or(-1),
        move_out.status.code().unwrap_or(-1),
        sig_records.join(", "),
        matrix_entries.join(", ")
    );
    R3_EVIDENCE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .s04_json = Some(s04_json);
    maybe_flush_r3_evidence();
}

#[cfg(unix)]
#[test]
fn cli_carbon_blk01_symlink_ancestors_and_r2_s03_02_255b_rename() {
    let tmp = TempDir::new("r3_anc_255");
    let pw = "r3-anc-255-pass";

    // 1. Source symlink ancestors (`CARBON-BLK-01`): zero content read, exit 15.
    let real_dir = tmp.path().join("real_src_dir");
    let real_sub = real_dir.join("subdir");
    fs::create_dir_all(&real_sub).unwrap();
    let real_file = real_dir.join("src.bin");
    let inner_file = real_sub.join("inner.bin");
    fs::write(&real_file, vec![0x42u8; 1024]).unwrap();
    fs::write(&inner_file, vec![0x24u8; 512]).unwrap();
    let src_sha = sha256_bytes(&fs::read(&real_file).unwrap());
    let src_mtime = fs::metadata(&real_file).unwrap().modified().unwrap();

    let user_symlink = tmp.path().join("user_symlink");
    std::os::unix::fs::symlink(&real_dir, &user_symlink).unwrap();
    let dangling_symlink = tmp.path().join("dangling_symlink");
    std::os::unix::fs::symlink(tmp.path().join("missing_dir"), &dangling_symlink).unwrap();

    for (tag, input_path) in [
        ("sym_file", user_symlink.join("src.bin")),
        ("sym_dir", user_symlink.join("subdir")),
        ("dangling_file", dangling_symlink.join("src.bin")),
    ] {
        let out_arch = tmp.path().join(format!("{tag}.apate"));
        let res = Command::new(cli_bin())
            .env("APATE_R3_PW", pw)
            .args([
                "create",
                "--kdf-profile",
                "low-memory",
                "--max-manifest-bytes",
                "88",
                "--passphrase-env",
                "APATE_R3_PW",
                "--out",
                out_arch.to_str().unwrap(),
                input_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            res.status.code(),
            Some(15),
            "{tag} expected INVALID_PATH(15), stderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(!out_arch.exists());
    }
    assert_eq!(sha256_bytes(&fs::read(&real_file).unwrap()), src_sha);
    assert_eq!(
        fs::metadata(&real_file).unwrap().modified().unwrap(),
        src_mtime
    );

    // 2. 255-byte single-segment existing conflict rename (`R2-S03-02`):
    // preview & real export both obey <= 255 B budget and return full name_mappings in JSON.
    let name_255 = format!("{}.txt", "a".repeat(251));
    assert_eq!(name_255.len(), 255);
    let payload = b"payload-for-255b-conflict";
    let sources = vec![SourceInput {
        rel_path: name_255.clone(),
        kind: SourceInputKind::File {
            data: Arc::new(MemoryDataSource::new(payload.to_vec())),
            mime: Some("text/plain".to_owned()),
            mtime_unix_ms: None,
            capture_unix_ms: None,
            thumbnail: None,
        },
        entity_id: None,
    }];
    let budget = Budget::standard();
    let cancel = CancelToken::new();
    let opts = CreateOptions {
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
        &opts,
        &budget,
        &cancel,
    )
    .unwrap();
    let mut sink = MemoryArchiveSink::new(true);
    let mut noop = NoopProgress;
    with_kdf_lock(|| {
        create(
            &plan,
            &CreateCredentials {
                passphrase: Zeroizing::new(pw.as_bytes().to_vec()),
                kdf_profile: KdfProfile::LowMemory,
                enable_recovery_key: false,
            },
            &AppearanceSpec::StandaloneApate,
            &mut sink,
            &mut noop,
            &cancel,
        )
    })
    .unwrap();
    let arch_255 = tmp.path().join("long255.apate");
    fs::write(&arch_255, sink.data()).unwrap();

    let exp_255_dir = tmp.path().join("exp_255");
    fs::create_dir_all(&exp_255_dir).unwrap();
    fs::write(exp_255_dir.join(&name_255), b"KEEP_255B").unwrap();

    let dry_255 = Command::new(cli_bin())
        .env("APATE_R3_PW", pw)
        .args([
            "export",
            "--plan-only",
            "--json",
            "--target-fs",
            "linux",
            "--existing",
            "rename",
            "--out-dir",
            exp_255_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_R3_PW",
            arch_255.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        dry_255.status.success(),
        "dry 255 failed: {}",
        String::from_utf8_lossy(&dry_255.stderr)
    );
    let dry_json = String::from_utf8(dry_255.stdout).unwrap();
    let preview_mapped = extract_json_str(&dry_json, "resolved_rel_path");
    assert!(
        !preview_mapped.is_empty() && preview_mapped != name_255 && preview_mapped.len() <= 255,
        "invalid 255B preview mapping len={}: {preview_mapped}",
        preview_mapped.len()
    );

    let run_255 = Command::new(cli_bin())
        .env("APATE_R3_PW", pw)
        .args([
            "export",
            "--json",
            "--target-fs",
            "linux",
            "--existing",
            "rename",
            "--out-dir",
            exp_255_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_R3_PW",
            arch_255.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run_255.status.success(),
        "export 255 failed: {}",
        String::from_utf8_lossy(&run_255.stderr)
    );
    let run_json = String::from_utf8(run_255.stdout).unwrap();
    assert!(run_json.contains("\"name_mappings\":["), "missing name_mappings: {run_json}");
    let actual_mapped = extract_json_str(&run_json, "mapped_rel_path");
    assert_eq!(actual_mapped, preview_mapped);
    assert!(actual_mapped.len() <= 255);
    assert_eq!(fs::read(exp_255_dir.join(&name_255)).unwrap(), b"KEEP_255B");
    assert_eq!(fs::read(exp_255_dir.join(&actual_mapped)).unwrap(), payload);
}
