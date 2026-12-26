//! End-to-end tests for the standalone `apate-cli` binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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
        let path = std::env::temp_dir().join(format!("apate_cli_e2e_{prefix}_{hex}"));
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

#[test]
fn cli_full_roundtrip_dual_slot_rename_tamper_and_sanitization() {
    let tmp = TempDir::new("roundtrip");
    let src_dir = tmp.path().join("src_data");
    let nested_dir = src_dir.join("sub");
    let empty_dir = src_dir.join("empty_folder");
    fs::create_dir_all(&nested_dir).unwrap();
    fs::create_dir_all(&empty_dir).unwrap();

    let f1 = src_dir.join("hello.txt");
    let f2 = nested_dir.join("中文_file.bin");
    let f_empty = src_dir.join("empty.dat");
    fs::write(&f1, b"Hello from apate-cli E2E!").unwrap();
    let big_content: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(&f2, &big_content).unwrap();
    fs::write(&f_empty, b"").unwrap();

    // Symlink pointing outside (must be excluded, NEVER followed!)
    let outside = tmp.path().join("outside_secret.txt");
    fs::write(&outside, b"OUTSIDE_SECRET_DO_NOT_ARCHIVE").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, src_dir.join("escape_link")).unwrap();

    // Passphrase file with leading/trailing spaces (must NOT be trimmed!)
    let pw_file = tmp.path().join("pw.txt");
    let secret_pw = "  cli-pw-🔐  ";
    fs::write(&pw_file, secret_pw.as_bytes()).unwrap();

    // 1. gen-recovery-key --json
    let gen_out = Command::new(cli_bin())
        .args(["gen-recovery-key", "--json"])
        .output()
        .unwrap();
    assert!(gen_out.status.success());
    let gen_stdout = String::from_utf8(gen_out.stdout).unwrap();
    assert!(gen_stdout.contains("\"recovery_key\":\"APV2-"));

    // 2. create --with-recovery-key --kdf-profile low-memory --passphrase-file --json
    let archive_path = tmp.path().join("vault.apate");
    let create_out = Command::new(cli_bin())
        .args([
            "create",
            "--json",
            "--kdf-profile",
            "low-memory",
            "--with-recovery-key",
            "--passphrase-file",
            pw_file.to_str().unwrap(),
            "--out",
            archive_path.to_str().unwrap(),
            src_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        create_out.status.success(),
        "create failed: stderr={}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let create_json = String::from_utf8(create_out.stdout).unwrap();
    assert!(create_json.contains("\"verification_status\":\"VERIFIED_ALL\""));
    assert!(create_json.contains("\"kdf_warning\":\"LowMemory Argon2id profile"));
    #[cfg(unix)]
    assert!(create_json.contains("SYMLINK_NOT_SUPPORTED"));

    // Extract recovery key from JSON output
    let rk_marker = "\"recovery_key\":\"";
    let rk_start = create_json.find(rk_marker).unwrap() + rk_marker.len();
    let rk_end = create_json[rk_start..].find('"').unwrap() + rk_start;
    let recovery_key = create_json[rk_start..rk_end].to_owned();
    assert_eq!(recovery_key.len(), 74);

    // 3. External rename to neutral filename (.dat)
    let renamed_path = tmp.path().join("neutral_copy.dat");
    fs::copy(&archive_path, &renamed_path).unwrap();

    // 4. inspect --json
    let ins_out = Command::new(cli_bin())
        .args(["inspect", "--json", renamed_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ins_out.status.success());
    let ins_stdout = String::from_utf8(ins_out.stdout).unwrap();
    assert!(ins_stdout.contains("\"format\":\"SAFE_V2_STANDALONE\""));
    assert!(ins_stdout.contains("\"has_recovery_slot\":true"));

    // 5. ls --json via recovery key env var
    let ls_out = Command::new(cli_bin())
        .env("APATE_TEST_RK", &recovery_key)
        .args([
            "ls",
            "--json",
            "--recovery-key-env",
            "APATE_TEST_RK",
            renamed_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ls_out.status.success());
    let ls_stdout = String::from_utf8(ls_out.stdout).unwrap();
    assert!(ls_stdout.contains("hello.txt"));
    assert!(ls_stdout.contains("中文_file.bin"));
    assert!(ls_stdout.contains("empty.dat"));
    assert!(!ls_stdout.contains("escape_link"));

    // 6. verify --json via passphrase-env (exact raw bytes with spaces!)
    let ver_out = Command::new(cli_bin())
        .env("APATE_TEST_PW", secret_pw)
        .args([
            "verify",
            "--json",
            "--passphrase-env",
            "APATE_TEST_PW",
            renamed_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ver_out.status.success());
    let ver_stdout = String::from_utf8(ver_out.stdout).unwrap();
    assert!(ver_stdout.contains("\"status\":\"VERIFIED_ALL\""));

    // 7. export --dry-run --json
    let dry_out = Command::new(cli_bin())
        .env("APATE_TEST_RK", &recovery_key)
        .args([
            "export",
            "--dry-run",
            "--json",
            "--recovery-key-env",
            "APATE_TEST_RK",
            renamed_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    assert!(String::from_utf8(dry_out.stdout).unwrap().contains("\"dry_run\":true"));

    // 8. Full export via recovery key & byte-for-byte check
    let export_dir = tmp.path().join("exported");
    let exp_out = Command::new(cli_bin())
        .env("APATE_TEST_RK", &recovery_key)
        .args([
            "export",
            "--json",
            "--recovery-key-env",
            "APATE_TEST_RK",
            "--out-dir",
            export_dir.to_str().unwrap(),
            renamed_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp_out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    assert_eq!(
        fs::read(export_dir.join("src_data/hello.txt")).unwrap(),
        b"Hello from apate-cli E2E!"
    );
    assert_eq!(
        fs::read(export_dir.join("src_data/sub/中文_file.bin")).unwrap(),
        big_content
    );
    assert_eq!(
        fs::read(export_dir.join("src_data/empty.dat")).unwrap(),
        Vec::<u8>::new()
    );
    assert!(export_dir.join("src_data/empty_folder").is_dir());
    assert!(!export_dir.join("src_data/escape_link").exists());

    // Re-exporting to same directory MUST fail (refuses overwrite by default!)
    let exp_dup = Command::new(cli_bin())
        .env("APATE_TEST_RK", &recovery_key)
        .args([
            "export",
            "--recovery-key-env",
            "APATE_TEST_RK",
            "--out-dir",
            export_dir.to_str().unwrap(),
            renamed_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(exp_dup.status.code(), Some(15)); // INVALID_PATH(15)

    // 9. read-at to stdout (find object_id of hello.txt from ls output or use known deterministic order:
    // dirs sorted: 1=src_data, 2=src_data/empty_folder, 3=src_data/sub; files sorted: 4=empty.dat, 5=hello.txt, 6=中文_file.bin)
    let ra_out = Command::new(cli_bin())
        .env("APATE_TEST_RK", &recovery_key)
        .args([
            "read-at",
            "--recovery-key-env",
            "APATE_TEST_RK",
            "--object-id",
            "5",
            "--offset",
            "6",
            "--len",
            "4",
            renamed_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ra_out.status.success());
    assert_eq!(ra_out.stdout, b"from");

    // read-at to --out file
    let slice_file = tmp.path().join("slice.bin");
    let ra_file = Command::new(cli_bin())
        .env("APATE_TEST_RK", &recovery_key)
        .args([
            "read-at",
            "--json",
            "--recovery-key-env",
            "APATE_TEST_RK",
            "--object-id",
            "6",
            "--offset",
            "65500",
            "--len",
            "100",
            "--out",
            slice_file.to_str().unwrap(),
            renamed_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ra_file.status.success());
    assert_eq!(fs::read(&slice_file).unwrap(), big_content[65500..65600]);

    // 10. Tamper last byte of archive -> verify MUST return exit code 3 (AUTH_FAILED)
    let tampered_path = tmp.path().join("tampered.apate");
    let mut raw = fs::read(&renamed_path).unwrap();
    let last_idx = raw.len() - 1;
    raw[last_idx] ^= 0x01;
    fs::write(&tampered_path, &raw).unwrap();

    let ver_fail = Command::new(cli_bin())
        .env("APATE_TEST_RK", &recovery_key)
        .args([
            "verify",
            "--json",
            "--recovery-key-env",
            "APATE_TEST_RK",
            tampered_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ver_fail.status.code(), Some(3));
    let ver_fail_out = String::from_utf8(ver_fail.stdout).unwrap();
    assert!(ver_fail_out.contains("\"status\":\"FAILED\""));
    assert!(ver_fail_out.contains("\"error_code\":3"));

    // 11. Wrong passphrase -> exit code 3 AND stderr MUST NOT leak passphrase or file path!
    let wrong_pw = "TOP_SECRET_WRONG_PASSWORD_DO_NOT_LEAK";
    let bad_auth = Command::new(cli_bin())
        .env("APATE_WRONG_PW", wrong_pw)
        .args([
            "verify",
            "--json",
            "--passphrase-env",
            "APATE_WRONG_PW",
            renamed_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_auth.status.code(), Some(3));
    let stderr_str = String::from_utf8(bad_auth.stderr).unwrap();
    assert!(!stderr_str.contains(wrong_pw));
    assert!(!stderr_str.contains("neutral_copy.dat"));
    assert!(!stderr_str.contains(tmp.path().to_str().unwrap()));

    // 12. Same-source target protection on create -> exit code 14 (SAME_SOURCE_TARGET)
    let same_src_out = Command::new(cli_bin())
        .env("APATE_TEST_PW", secret_pw)
        .args([
            "create",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_TEST_PW",
            "--out",
            f1.to_str().unwrap(),
            f1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(same_src_out.status.code(), Some(14));
    assert_eq!(fs::read(&f1).unwrap(), b"Hello from apate-cli E2E!");

    // 13. Export rejects pre-existing directory symlink under --out-dir (never writes outside out-dir!)
    #[cfg(unix)]
    {
        let escape_target = tmp.path().join("outside_write_target");
        fs::create_dir_all(&escape_target).unwrap();
        let trapped_out = tmp.path().join("trapped_out");
        fs::create_dir_all(&trapped_out).unwrap();
        std::os::unix::fs::symlink(&escape_target, trapped_out.join("src_data")).unwrap();

        let symlink_exp = Command::new(cli_bin())
            .env("APATE_TEST_RK", &recovery_key)
            .args([
                "export",
                "--recovery-key-env",
                "APATE_TEST_RK",
                "--out-dir",
                trapped_out.to_str().unwrap(),
                renamed_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(symlink_exp.status.code(), Some(15)); // INVALID_PATH(15)
        assert!(
            fs::read_dir(&escape_target).unwrap().next().is_none(),
            "export must not write anything through an existing directory symlink!"
        );

        // Dangling symlink at create --out MUST be rejected with INVALID_PATH(15)
        let dangling_out = tmp.path().join("dangling.apate");
        std::os::unix::fs::symlink(tmp.path().join("does_not_exist"), &dangling_out).unwrap();
        let dangling_create = Command::new(cli_bin())
            .env("APATE_TEST_PW", secret_pw)
            .args([
                "create",
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_TEST_PW",
                "--out",
                dangling_out.to_str().unwrap(),
                f1.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(dangling_create.status.code(), Some(15));
    }
}

#[test]
fn cli_p106_s03_01_plan_only_existing_conflicts_s04_01_root_symlink_and_io_02_matrix() {
    let tmp = TempDir::new("r2_fixes");
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let f_hello = src_dir.join("hello.txt");
    let f_empty = src_dir.join("empty.bin");
    fs::write(&f_hello, b"Hello, Apate!").unwrap(); // exact 13 bytes!
    fs::write(&f_empty, b"").unwrap();

    let archive = tmp.path().join("r2.apate");
    let create_out = Command::new(cli_bin())
        .env("APATE_R2_PW", "r2-passphrase")
        .args([
            "create",
            "--json",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_R2_PW",
            "--out",
            archive.to_str().unwrap(),
            f_empty.to_str().unwrap(),
            f_hello.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        create_out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );

    // Deterministic object_ids: sorted by rel_path -> 1 = empty.bin, 2 = hello.txt (13 bytes)
    // 1. P1-06-IO-02: exact 4-case read-at priority matrix on 13-byte hello.txt (object_id = 2)
    for (offset, len, expected_code) in [
        ("13", "1", 0),
        ("14", "0", 4),
        ("14", "4194305", 4),
        ("0", "4194305", 6),
    ] {
        let out = Command::new(cli_bin())
            .env("APATE_R2_PW", "r2-passphrase")
            .args([
                "read-at",
                "--passphrase-env",
                "APATE_R2_PW",
                "--object-id",
                "2",
                "--offset",
                offset,
                "--len",
                len,
                archive.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected_code),
            "read-at matrix failed for offset={offset}, len={len}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. P1-06-S03-01: --plan-only with existing empty.bin across fail|skip|rename (ZERO writes!)
    let out_dir = tmp.path().join("existing_out");
    fs::create_dir_all(&out_dir).unwrap();
    let existing_empty = out_dir.join("empty.bin");
    fs::write(&existing_empty, b"ORIGINAL_SENTINEL_BYTES").unwrap();
    let mtime_before = fs::metadata(&existing_empty).unwrap().modified().unwrap();

    // --existing fail -> exit 15, reports blocking conflict
    let plan_fail = Command::new(cli_bin())
        .env("APATE_R2_PW", "r2-passphrase")
        .args([
            "export",
            "--plan-only",
            "--json",
            "--existing",
            "fail",
            "--item",
            "1",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_R2_PW",
            archive.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(plan_fail.status.code(), Some(15));
    let fail_json = String::from_utf8(plan_fail.stdout).unwrap();
    assert!(fail_json.contains("\"ok\":false"));
    assert!(fail_json.contains("\"has_blocking_conflicts\":true"));
    assert!(fail_json.contains("FAIL_EXISTING_CONFLICT"));
    assert!(fail_json.contains("\"conflicted_rel_path\":\"empty.bin\""));

    // --existing skip -> exit 0, reports SKIP_EXISTING
    let plan_skip = Command::new(cli_bin())
        .env("APATE_R2_PW", "r2-passphrase")
        .args([
            "export",
            "--plan-only",
            "--json",
            "--existing",
            "skip",
            "--item",
            "1",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_R2_PW",
            archive.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(plan_skip.status.success());
    let skip_json = String::from_utf8(plan_skip.stdout).unwrap();
    assert!(skip_json.contains("\"ok\":true"));
    assert!(skip_json.contains("SKIP_EXISTING"));
    assert!(skip_json.contains("\"conflicted_rel_path\":\"empty.bin\""));

    // --existing rename -> exit 0, reports RENAME_EXISTING and deterministic new filename in name_mappings
    let plan_rename = Command::new(cli_bin())
        .env("APATE_R2_PW", "r2-passphrase")
        .args([
            "export",
            "--plan-only",
            "--json",
            "--existing",
            "rename",
            "--item",
            "1",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_R2_PW",
            archive.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(plan_rename.status.success());
    let rename_json = String::from_utf8(plan_rename.stdout).unwrap();
    assert!(rename_json.contains("\"ok\":true"));
    assert!(rename_json.contains("RENAME_EXISTING"));
    assert!(rename_json.contains("empty (copy-1).bin"));
    assert!(rename_json.contains("EXISTING_TARGET_CONFLICT"));

    // Verify ZERO writes occurred during all 3 previews!
    assert_eq!(fs::read(&existing_empty).unwrap(), b"ORIGINAL_SENTINEL_BYTES");
    assert_eq!(
        fs::metadata(&existing_empty).unwrap().modified().unwrap(),
        mtime_before
    );
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 1);

    // Non-existent --out-dir during --plan-only MUST NOT create the directory!
    let nonexistent_out = tmp.path().join("must_not_be_created");
    let plan_new = Command::new(cli_bin())
        .env("APATE_R2_PW", "r2-passphrase")
        .args([
            "export",
            "--plan-only",
            "--json",
            "--out-dir",
            nonexistent_out.to_str().unwrap(),
            "--passphrase-env",
            "APATE_R2_PW",
            archive.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(plan_new.status.success());
    assert!(!nonexistent_out.exists());

    // Actual --existing rename export matches preview 1:1 and preserves existing empty.bin!
    let actual_rename = Command::new(cli_bin())
        .env("APATE_R2_PW", "r2-passphrase")
        .args([
            "export",
            "--existing",
            "rename",
            "--item",
            "1",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_R2_PW",
            archive.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(actual_rename.status.success());
    assert_eq!(fs::read(&existing_empty).unwrap(), b"ORIGINAL_SENTINEL_BYTES");
    assert_eq!(fs::read(out_dir.join("empty (copy-1).bin")).unwrap(), Vec::<u8>::new());

    // 3. P1-06-S04-01: export root symlink & nested symlink ancestor MUST be rejected!
    #[cfg(unix)]
    {
        let real_outside = tmp.path().join("real_outside");
        fs::create_dir_all(&real_outside).unwrap();
        let root_symlink = tmp.path().join("root_symlink");
        std::os::unix::fs::symlink(&real_outside, &root_symlink).unwrap();

        for target_dir in [root_symlink.clone(), root_symlink.join("nested_new")] {
            let out_sym = Command::new(cli_bin())
                .env("APATE_R2_PW", "r2-passphrase")
                .args([
                    "export",
                    "--out-dir",
                    target_dir.to_str().unwrap(),
                    "--passphrase-env",
                    "APATE_R2_PW",
                    archive.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert_eq!(out_sym.status.code(), Some(15));
            assert!(fs::read_dir(&real_outside).unwrap().next().is_none());
        }

        // read-at --out refuses dangling symlink and leaves 0 temp files behind
        let dangling_ra = tmp.path().join("dangling_ra.bin");
        std::os::unix::fs::symlink(tmp.path().join("no_such_target"), &dangling_ra).unwrap();
        let ra_dang = Command::new(cli_bin())
            .env("APATE_R2_PW", "r2-passphrase")
            .args([
                "read-at",
                "--passphrase-env",
                "APATE_R2_PW",
                "--object-id",
                "2",
                "--offset",
                "0",
                "--len",
                "5",
                "--out",
                dangling_ra.to_str().unwrap(),
                archive.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(ra_dang.status.code(), Some(15));
    }
}

#[cfg(unix)]
#[test]
fn cli_p106_sec04_synthetic_pty_tty_echo_and_stty_missing() {
    let tmp = TempDir::new("pty_sec04");
    let src_file = tmp.path().join("msg.txt");
    fs::write(&src_file, b"pty test content").unwrap();
    let archive = tmp.path().join("pty.apate");
    let secret_pw = "  pty-secret-pw-99  ";

    let create_out = Command::new(cli_bin())
        .env("APATE_PTY_PW", secret_pw)
        .args([
            "create",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_PTY_PW",
            "--out",
            archive.to_str().unwrap(),
            src_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(create_out.status.success());

    // Python synthetic PTY harness testing ALL 9 P1-06-SEC-04 scenarios:
    // 1. Default prompt, initial ECHO=ON + valid stty -> passphrase NOT echoed, succeeds, restores ECHO=ON
    // 2. Default prompt, initial ECHO=OFF + valid stty -> succeeds, preserves ECHO=OFF
    // 3. Default prompt, initial ECHO=ON + missing stty -> fails safely BEFORE prompting, keeps ECHO=ON
    // 4. Default prompt, initial ECHO=ON + immediate EOF -> fails cleanly (exit 5), restores ECHO=ON
    // 5. Default prompt, initial ECHO=ON + invalid UTF-8 bytes -> fails cleanly (exit 7), no echo, restores ECHO=ON
    // 6. --passphrase-stdin bound to PTY -> immediately refused (exit 17) BEFORE reading, 0 echo
    // 7. --passphrase-fd 0 bound to PTY -> immediately refused (exit 17) BEFORE reading, 0 echo
    // 8. --passphrase-file /dev/fd/0 bound to PTY -> immediately refused (exit 17) BEFORE reading, 0 echo
    // 9. --recovery-key-file /dev/fd/0 bound to PTY -> immediately refused (exit 17) BEFORE reading, 0 echo
    let py_script = r#"
import os, pty, select, subprocess, sys, termios, time

cli = sys.argv[1]
archive = sys.argv[2]
secret = sys.argv[3]

def run_pty(extra_args, initial_echo, env_override, send_bytes):
    master, slave = pty.openpty()
    attrs = termios.tcgetattr(slave)
    if initial_echo:
        attrs[3] |= termios.ECHO
    else:
        attrs[3] &= ~termios.ECHO
    termios.tcsetattr(slave, termios.TCSANOW, attrs)

    env = os.environ.copy()
    env.update(env_override)
    proc = subprocess.Popen(
        [cli, "verify", "--json"] + extra_args + [archive],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env=env,
        close_fds=True,
    )

    out = bytearray()
    sent = False
    deadline = time.time() + 15.0
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try:
                chunk = os.read(master, 4096)
                if chunk:
                    out.extend(chunk)
            except OSError:
                pass
        if not sent and (b"Enter passphrase:" in out or proc.poll() is not None):
            if send_bytes is not None and proc.poll() is None:
                os.write(master, send_bytes)
            elif send_bytes is None and proc.poll() is None:
                # Send EOF (Ctrl-D)
                os.write(master, b"\x04")
            sent = True
        if proc.poll() is not None:
            for _ in range(5):
                r, _, _ = select.select([master], [], [], 0.02)
                if not r:
                    break
                try:
                    chunk = os.read(master, 4096)
                    if not chunk:
                        break
                    out.extend(chunk)
                except OSError:
                    break
            break

    rc = proc.wait(timeout=5)
    after_attrs = termios.tcgetattr(slave)
    after_echo = bool(after_attrs[3] & termios.ECHO)
    os.close(master)
    os.close(slave)
    return rc, after_echo, out.decode("utf-8", errors="replace")

# Scenario 1: Initial ECHO=ON -> no echo of secret, succeeds, restores ECHO=ON
rc1, echo1, out1 = run_pty([], True, {}, (secret + "\n").encode("utf-8"))
assert rc1 == 0, f"scenario 1 failed: rc={rc1} out={out1!r}"
assert echo1 is True, f"scenario 1 did not restore ECHO=ON: {echo1}"
assert secret.strip() not in out1, f"scenario 1 echoed secret! out={out1!r}"
assert '"status":"VERIFIED_ALL"' in out1, f"scenario 1 missing VERIFIED_ALL: {out1!r}"

# Scenario 2: Initial ECHO=OFF -> succeeds AND keeps ECHO=OFF!
rc2, echo2, out2 = run_pty([], False, {}, (secret + "\n").encode("utf-8"))
assert rc2 == 0, f"scenario 2 failed: rc={rc2} out={out2!r}"
assert echo2 is False, f"scenario 2 wrongly enabled ECHO when initially OFF! {echo2}"
assert secret.strip() not in out2, f"scenario 2 echoed secret! out={out2!r}"

# Scenario 3: Missing stty -> MUST fail safely BEFORE prompting, keeping ECHO=ON
rc3, echo3, out3 = run_pty([], True, {"PATH": "/nonexistent_apate_test_dir"}, (secret + "\n").encode("utf-8"))
assert rc3 != 0, f"scenario 3 must fail when stty is missing! out={out3!r}"
assert echo3 is True, f"scenario 3 altered ECHO state: {echo3}"
assert "Enter passphrase:" not in out3, f"scenario 3 prompted despite missing stty! out={out3!r}"

# Scenario 4: Immediate EOF -> clean cancel exit (5), restores ECHO=ON
rc4, echo4, out4 = run_pty([], True, {}, None)
assert rc4 == 5, f"scenario 4 expected CANCELLED(5), got rc={rc4} out={out4!r}"
assert echo4 is True, f"scenario 4 did not restore ECHO=ON on EOF: {echo4}"

# Scenario 5: Invalid UTF-8 bytes -> exit 7, no echo, restores ECHO=ON
rc5, echo5, out5 = run_pty([], True, {}, b"\xff\xfe\x80\n")
assert rc5 == 7, f"scenario 5 expected IO(7), got rc={rc5} out={out5!r}"
assert echo5 is True, f"scenario 5 did not restore ECHO=ON: {echo5}"

# Scenarios 6..9: ALL 4 explicit raw-byte credential entries bound to TTY MUST refuse immediately (exit 17)!
for idx, flags in enumerate([
    ["--passphrase-stdin"],
    ["--passphrase-fd", "0"],
    ["--passphrase-file", "/dev/fd/0"],
    ["--recovery-key-file", "/dev/fd/0"],
], start=6):
    rc, echo_after, out_s = run_pty(flags, True, {}, (secret + "\n").encode("utf-8"))
    assert rc == 17, f"scenario {idx} ({flags}) expected INVALID_ARGUMENT(17), got rc={rc} out={out_s!r}"
    assert echo_after is True, f"scenario {idx} altered ECHO: {echo_after}"
    assert "Enter passphrase:" not in out_s, f"scenario {idx} unexpectedly prompted: {out_s!r}"
    assert secret.strip() not in out_s, f"scenario {idx} echoed secret: {out_s!r}"

print("PTY_ALL_9_PASS")
"#;

    let py_out = Command::new("python3")
        .args(["-c", py_script, cli_bin(), archive.to_str().unwrap(), secret_pw])
        .output()
        .expect("python3 required for synthetic PTY regression test");
    assert!(
        py_out.status.success(),
        "synthetic PTY test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&py_out.stdout),
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert!(String::from_utf8_lossy(&py_out.stdout).contains("PTY_ALL_9_PASS"));

    // Confirm regular pipe STILL works verbatim with leading/trailing spaces on --passphrase-stdin & --passphrase-fd 0!
    for flags in [vec!["--passphrase-stdin"], vec!["--passphrase-fd", "0"]] {
        let mut child = Command::new(cli_bin())
            .args(["verify", "--json"])
            .args(&flags)
            .arg(archive.to_str().unwrap())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(secret_pw.as_bytes())
                .unwrap();
        }
        let pipe_out = child.wait_with_output().unwrap();
        assert!(
            pipe_out.status.success(),
            "pipe {flags:?} failed: {}",
            String::from_utf8_lossy(&pipe_out.stderr)
        );
        assert!(String::from_utf8(pipe_out.stdout)
            .unwrap()
            .contains("\"VERIFIED_ALL\""));
    }
}

#[cfg(unix)]
#[test]
fn cli_p106_r2_carbon_blk01_and_blk02_trailing_slash_ancestors_and_dir_probe() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("carbon_blk");
    let src_dir = tmp.path().join("src_tree");
    let empty_dir = src_dir.join("empty_dir");
    fs::create_dir_all(&empty_dir).unwrap();
    let hello_file = src_dir.join("hello.txt");
    fs::write(&hello_file, b"hello carbon!").unwrap();

    let archive = tmp.path().join("carbon.apate");
    let create_out = Command::new(cli_bin())
        .env("APATE_CB_PW", "cb-passphrase")
        .args([
            "create",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_CB_PW",
            "--out",
            archive.to_str().unwrap(),
            empty_dir.to_str().unwrap(),
            hello_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        create_out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );

    // 1. P1-06-R2-CARBON-BLK-01: trailing `/`, `/.`, existing subdir under symlink, and nested new leaf
    let real_outside = tmp.path().join("real_outside");
    let existing_sub = real_outside.join("existing_sub");
    fs::create_dir_all(&existing_sub).unwrap();
    let root_symlink = tmp.path().join("root_symlink");
    symlink(&real_outside, &root_symlink).unwrap();

    let bad_export_roots = [
        format!("{}/", root_symlink.to_str().unwrap()),
        format!("{}/.", root_symlink.to_str().unwrap()),
        root_symlink.join("existing_sub").to_str().unwrap().to_owned(),
        format!("{}/", root_symlink.join("existing_sub").to_str().unwrap()),
        root_symlink
            .join("existing_sub")
            .join("new_leaf")
            .to_str()
            .unwrap()
            .to_owned(),
    ];

    for bad_root in &bad_export_roots {
        for plan_only in [true, false] {
            let mut args = vec!["export", "--json"];
            if plan_only {
                args.push("--plan-only");
            }
            args.extend([
                "--out-dir",
                bad_root.as_str(),
                "--passphrase-env",
                "APATE_CB_PW",
                archive.to_str().unwrap(),
            ]);
            let out = Command::new(cli_bin())
                .env("APATE_CB_PW", "cb-passphrase")
                .args(&args)
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(15),
                "expected exit 15 for bad_root={bad_root} plan_only={plan_only}, got {:?}, stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    assert!(!existing_sub.join("new_leaf").exists());
    assert!(fs::read_dir(&existing_sub).unwrap().next().is_none());

    // create --out beneath symlinked ancestor MUST also fail with 15 and write nothing outside!
    let bad_create_out = root_symlink.join("existing_sub").join("escape.apate");
    let c_sym = Command::new(cli_bin())
        .env("APATE_CB_PW", "cb-passphrase")
        .args([
            "create",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_CB_PW",
            "--out",
            bad_create_out.to_str().unwrap(),
            hello_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(c_sym.status.code(), Some(15));
    assert!(fs::read_dir(&existing_sub).unwrap().next().is_none());

    // read-at --out with trailing `/` on dangling symlink AND beneath symlinked ancestor MUST fail with 15!
    let dangling_file = tmp.path().join("dangling_out");
    symlink(tmp.path().join("missing_target"), &dangling_file).unwrap();
    let dangling_trailing = format!("{}/", dangling_file.to_str().unwrap());
    let bad_ra_ancestor = root_symlink
        .join("existing_sub")
        .join("ra.bin")
        .to_str()
        .unwrap()
        .to_owned();
    for bad_ra_out in [&dangling_trailing, &bad_ra_ancestor] {
        let ra = Command::new(cli_bin())
            .env("APATE_CB_PW", "cb-passphrase")
            .args([
                "read-at",
                "--passphrase-env",
                "APATE_CB_PW",
                "--object-id",
                "2",
                "--offset",
                "0",
                "--len",
                "5",
                "--out",
                bad_ra_out.as_str(),
                archive.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            ra.status.code(),
            Some(15),
            "read-at bad_ra_out={bad_ra_out} got {:?}",
            ra.status.code()
        );
    }
    assert!(fs::read_dir(&existing_sub).unwrap().next().is_none());

    // create with trailing-slash input directory symlink `<dir_symlink>/` MUST exclude it as
    // SYMLINK_NOT_SUPPORTED and MUST NOT archive external files!
    let external_secret_dir = tmp.path().join("external_secret_dir");
    fs::create_dir_all(&external_secret_dir).unwrap();
    fs::write(external_secret_dir.join("leaked.txt"), b"MUST_NOT_BE_PACKED").unwrap();
    let dir_symlink = tmp.path().join("dir_symlink");
    symlink(&external_secret_dir, &dir_symlink).unwrap();
    let dir_symlink_trailing = format!("{}/", dir_symlink.to_str().unwrap());
    let sym_in_archive = tmp.path().join("sym_in.apate");

    let c_in_sym = Command::new(cli_bin())
        .env("APATE_CB_PW", "cb-passphrase")
        .args([
            "create",
            "--json",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_CB_PW",
            "--out",
            sym_in_archive.to_str().unwrap(),
            dir_symlink_trailing.as_str(),
            hello_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        c_in_sym.status.success(),
        "create with trailing-slash dir symlink failed: {}",
        String::from_utf8_lossy(&c_in_sym.stderr)
    );
    let c_in_json = String::from_utf8(c_in_sym.stdout).unwrap();
    assert!(c_in_json.contains("\"SYMLINK_NOT_SUPPORTED\""));
    assert!(c_in_json.contains("\"file_count\":1"));
    assert!(c_in_json.contains("\"dir_count\":0"));
    assert!(!c_in_json.contains("leaked.txt"));

    // 2. P1-06-R2-CARBON-BLK-02: pre-populated symlink / dangling symlink / regular file at
    // empty_dir path MUST cause BOTH --plan-only and export to fail identically with exit 15
    // across fail, skip, and rename!
    let outside_trap = tmp.path().join("outside_trap");
    fs::create_dir_all(&outside_trap).unwrap();

    let out_dir_sym = tmp.path().join("out_empty_dir_is_symlink");
    fs::create_dir_all(&out_dir_sym).unwrap();
    symlink(&outside_trap, out_dir_sym.join("empty_dir")).unwrap();

    let out_dir_dangling = tmp.path().join("out_empty_dir_is_dangling");
    fs::create_dir_all(&out_dir_dangling).unwrap();
    symlink(
        tmp.path().join("no_such_dir_target"),
        out_dir_dangling.join("empty_dir"),
    )
    .unwrap();

    let out_dir_file = tmp.path().join("out_empty_dir_is_file");
    fs::create_dir_all(&out_dir_file).unwrap();
    fs::write(out_dir_file.join("empty_dir"), b"REGULAR_FILE_SENTINEL").unwrap();

    for target_out in [&out_dir_sym, &out_dir_dangling, &out_dir_file] {
        for policy in ["fail", "skip", "rename"] {
            for plan_only in [true, false] {
                let mut args = vec!["export", "--json", "--existing", policy];
                if plan_only {
                    args.push("--plan-only");
                }
                args.extend([
                    "--out-dir",
                    target_out.to_str().unwrap(),
                    "--passphrase-env",
                    "APATE_CB_PW",
                    archive.to_str().unwrap(),
                ]);
                let out = Command::new(cli_bin())
                    .env("APATE_CB_PW", "cb-passphrase")
                    .args(&args)
                    .output()
                    .unwrap();
                assert_eq!(
                    out.status.code(),
                    Some(15),
                    "dir probe mismatch target={target_out:?} policy={policy} plan_only={plan_only}, got {:?}, stdout={}, stderr={}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
    assert!(fs::read_dir(&outside_trap).unwrap().next().is_none());
    assert_eq!(
        fs::read(out_dir_file.join("empty_dir")).unwrap(),
        b"REGULAR_FILE_SENTINEL"
    );
    assert!(!out_dir_file.join("hello.txt").exists());
}

#[cfg(unix)]
#[test]
fn cli_p106_r3_source_symlink_ancestors_and_export_json_name_mappings() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("r3_src_anc");
    let real_src_root = tmp.path().join("real_src");
    let nested_dir = real_src_root.join("nested");
    fs::create_dir_all(&nested_dir).unwrap();
    let real_file = nested_dir.join("data.txt");
    fs::write(&real_file, b"source payload bytes").unwrap();

    // Symlink ancestor pointing to real_src_root, plus dangling symlink ancestor.
    let sym_anc = tmp.path().join("sym_anc");
    symlink(&real_src_root, &sym_anc).unwrap();
    let dang_anc = tmp.path().join("dang_anc");
    symlink(tmp.path().join("missing_target_dir"), &dang_anc).unwrap();

    let out_should_not_exist = tmp.path().join("must_not_create.apate");

    // 1. ALL source paths traversing a symlink ancestor MUST fail immediately with exit 15
    //    (INVALID_PATH) BEFORE budget/credential/same-file checks!
    let mut bad_sources = vec![
        sym_anc.join("nested").join("data.txt"),
        sym_anc.join("nested"),
        dang_anc.join("data.txt"),
    ];
    // Also test macOS `/Volumes/Macintosh HD` symlink ancestor if present on host (review §4.3!).
    let mac_vol_link = PathBuf::from("/Volumes/Macintosh HD");
    if mac_vol_link
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        if let Ok(stripped) = real_file.strip_prefix("/") {
            bad_sources.push(mac_vol_link.join(stripped));
        }
    }

    for bad_src in &bad_sources {
        let out = Command::new(cli_bin())
            .args([
                "create",
                "--json",
                "--max-manifest-bytes",
                "88",
                "--passphrase-env",
                "APATE_NONEXISTENT_MISSING_ENV_R3",
                "--out",
                out_should_not_exist.to_str().unwrap(),
                bad_src.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(15),
            "expected INVALID_PATH(15) for symlink ancestor source {bad_src:?}, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out_should_not_exist.exists());
    }

    // 2. Successful export --existing rename --json MUST include full `name_mappings` array
    //    and respect 255 B segment budget!
    let long_255_name = format!("{}.txt", "z".repeat(251));
    assert_eq!(long_255_name.len(), 255);
    let long_file = tmp.path().join(&long_255_name);
    fs::write(&long_file, b"long-255-payload").unwrap();
    let long_archive = tmp.path().join("long255.apate");
    let c_long = Command::new(cli_bin())
        .env("APATE_R3_PW", "r3-pw")
        .args([
            "create",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_R3_PW",
            "--out",
            long_archive.to_str().unwrap(),
            long_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(c_long.status.success());

    let exp_dir = tmp.path().join("exp_long255");
    fs::create_dir_all(&exp_dir).unwrap();
    fs::write(exp_dir.join(&long_255_name), b"KEEP_ME_ORIGINAL").unwrap();

    let exp_out = Command::new(cli_bin())
        .env("APATE_R3_PW", "r3-pw")
        .args([
            "export",
            "--json",
            "--target-fs",
            "linux",
            "--existing",
            "rename",
            "--out-dir",
            exp_dir.to_str().unwrap(),
            "--passphrase-env",
            "APATE_R3_PW",
            long_archive.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        exp_out.status.success(),
        "export long 255 failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let exp_json = String::from_utf8(exp_out.stdout).unwrap();
    let expected_copy = format!("{} (copy-1).txt", "z".repeat(242));
    assert_eq!(expected_copy.len(), 255);
    assert!(exp_json.contains("\"name_mappings\":["));
    assert!(exp_json.contains(&expected_copy));
    assert!(exp_json.contains("\"EXISTING_TARGET_CONFLICT\""));
    assert!(exp_json.contains("\"PATH_OR_SEGMENT_TRUNCATED\""));
    assert_eq!(
        fs::read(exp_dir.join(&long_255_name)).unwrap(),
        b"KEEP_ME_ORIGINAL"
    );
    assert_eq!(
        fs::read(exp_dir.join(&expected_copy)).unwrap(),
        b"long-255-payload"
    );
}

#[cfg(unix)]
#[test]
fn cli_p106_r4_s04_01_text_and_json_cleanup_reporting_and_dir_guards() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::thread;
    use std::time::{Duration, Instant};

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let mut s = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    fn has_tmp_entry(dir: &Path) -> bool {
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

    fn tmp_entry_stats(dir: &Path) -> (usize, u64) {
        let Ok(entries) = fs::read_dir(dir) else {
            return (0, 0);
        };
        let mut count = 0usize;
        let mut bytes = 0u64;
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().ends_with(".tmp") {
                count += 1;
                bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
        (count, bytes)
    }

    // Pause only the synthetic child while injecting the two-part failure.
    // Otherwise a fast unlink between rename and chmod is a successful cleanup
    // and this test never exercises the residual-file reporting contract.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    struct Paused(rustix::process::Pid);

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    impl Drop for Paused {
        fn drop(&mut self) {
            use rustix::process::{kill_process, Signal};
            let _ = kill_process(self.0, Signal::CONT);
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn pause_writer(child: &std::process::Child) -> Option<Paused> {
        use rustix::process::{kill_process, waitid, Pid, Signal, WaitId, WaitIdOptions as W};
        let pid = Pid::from_child(child);
        if let Err(e) = kill_process(pid, Signal::STOP) {
            assert_eq!(e, rustix::io::Errno::SRCH);
            return None;
        }
        let guard = Paused(pid);
        // Leave the exit status for Child::wait_with_output if the writer already exited.
        let status = rustix::io::retry_on_intr(|| {
            waitid(WaitId::Pid(pid), W::STOPPED | W::EXITED | W::NOWAIT)
        }).unwrap().unwrap();
        status.stopped().then_some(guard)
    }

    struct ChmodRestore(PathBuf);
    impl Drop for ChmodRestore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn assert_sanitized_cleanup_stderr(
        stderr: &str,
        json_flag: bool,
        expected_code: u32,
        expected_name: &str,
        target_deleted: bool,
        residual_possible: bool,
        expected_cleanup_err: Option<(u32, &str)>,
        forbidden_tokens: &[&str],
    ) {
        for tok in forbidden_tokens {
            assert!(
                !stderr.contains(tok),
                "stderr leaked forbidden token {tok:?}: {stderr}"
            );
        }
        assert!(
            !stderr
                .to_ascii_lowercase()
                .contains("committed target successfully"),
            "stderr falsely claimed unconditional commit success: {stderr}"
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
            if let Some((ce_code, ce_name)) = expected_cleanup_err {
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
            if let Some((ce_code, ce_name)) = expected_cleanup_err {
                assert!(
                    stderr.contains(&format!("cleanup_error={ce_name}({ce_code})")),
                    "stderr={stderr}"
                );
            }
        }
    }

    let tmp = TempDir::new("r6_s04_matrix");
    let tmp_root_str = tmp.path().to_str().unwrap().to_owned();
    let pw = "r6-s04-secret-pass";

    // Build an 8 MiB synthetic source & archive so all three paths (`create`, `export`,
    // `read-at --out` 4 MiB slice) exercise real streaming multi-chunk temp files.
    let src_8m = tmp.path().join("payload_8m.bin");
    let payload_8m: Vec<u8> = (0..(8 * 1024 * 1024usize))
        .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8)
        .collect();
    let src_8m_sha = sha256_hex(&payload_8m);
    fs::write(&src_8m, &payload_8m).unwrap();
    drop(payload_8m);

    let archive = tmp.path().join("sample_8m.apate");
    let c_ok = Command::new(cli_bin())
        .env("APATE_R6_PW", pw)
        .args([
            "create",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_R6_PW",
            "--out",
            archive.to_str().unwrap(),
            src_8m.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        c_ok.status.success(),
        "initial create failed: {}",
        String::from_utf8_lossy(&c_ok.stderr)
    );
    let archive_sha = sha256_hex(&fs::read(&archive).unwrap());

    // Tampered copy of the multi-chunk archive (flip final byte of last chunk so initial chunks
    // genuinely stream to `.tmp` on `export` before chunk auth fails with AUTH_FAILED(3)!).
    let mut tampered_bytes = fs::read(&archive).unwrap();
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 0x01;
    let tampered_arc = tmp.path().join("tampered_8m.apate");
    fs::write(&tampered_arc, &tampered_bytes).unwrap();
    let tampered_sha = sha256_hex(&tampered_bytes);
    drop(tampered_bytes);

    // =========================================================================
    // A. Pre-creation guards across all 3 paths (text + --json):
    //    readonly parent dir & existing target conflict.
    // =========================================================================
    let existing_slice = tmp.path().join("existing_slice.bin");
    fs::write(&existing_slice, b"DO_NOT_OVERWRITE_SLICE").unwrap();
    let existing_arc = tmp.path().join("existing_arc.apate");
    fs::write(&existing_arc, b"KEEP_EXISTING_ARCHIVE").unwrap();

    let ro_dir = tmp.path().join("ro_dir");
    fs::create_dir_all(&ro_dir).unwrap();
    let _ro_guard = ChmodRestore(ro_dir.clone());
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let ro_new_arc = ro_dir.join("new.apate");
    let ro_slice = ro_dir.join("slice.bin");

    for json_flag in [false, true] {
        // read-at --out existing conflict -> exit 15
        let mut ra_ex_args = vec!["read-at"];
        if json_flag {
            ra_ex_args.push("--json");
        }
        ra_ex_args.extend([
            "--passphrase-env",
            "APATE_R6_PW",
            "--object-id",
            "1",
            "--offset",
            "0",
            "--len",
            "64",
            "--out",
            existing_slice.to_str().unwrap(),
            archive.to_str().unwrap(),
        ]);
        let ra_ex = Command::new(cli_bin())
            .env("APATE_R6_PW", pw)
            .args(&ra_ex_args)
            .output()
            .unwrap();
        assert_eq!(ra_ex.status.code(), Some(15));
        let stderr = String::from_utf8_lossy(&ra_ex.stderr);
        assert!(!stderr.contains("existing_slice.bin"));
        assert!(!stderr.contains(pw));
        assert!(!stderr.contains(&tmp_root_str));
        assert_eq!(fs::read(&existing_slice).unwrap(), b"DO_NOT_OVERWRITE_SLICE");

        // create --out existing conflict -> exit 15
        let mut c_ex_args = vec!["create"];
        if json_flag {
            c_ex_args.push("--json");
        }
        c_ex_args.extend([
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_R6_PW",
            "--out",
            existing_arc.to_str().unwrap(),
            src_8m.to_str().unwrap(),
        ]);
        let c_ex = Command::new(cli_bin())
            .env("APATE_R6_PW", pw)
            .args(&c_ex_args)
            .output()
            .unwrap();
        assert_eq!(c_ex.status.code(), Some(15));
        let stderr = String::from_utf8_lossy(&c_ex.stderr);
        assert!(!stderr.contains("existing_arc.apate"));
        assert!(!stderr.contains(pw));
        assert!(!stderr.contains(&tmp_root_str));
        assert_eq!(fs::read(&existing_arc).unwrap(), b"KEEP_EXISTING_ARCHIVE");

        // Readonly parent across create / export / read-at --out -> exit 9
        for (tag, mut args) in [
            (
                "create_ro",
                vec![
                    "create",
                    "--kdf-profile",
                    "low-memory",
                    "--passphrase-env",
                    "APATE_R6_PW",
                    "--out",
                    ro_new_arc.to_str().unwrap(),
                    src_8m.to_str().unwrap(),
                ],
            ),
            (
                "export_ro",
                vec![
                    "export",
                    "--passphrase-env",
                    "APATE_R6_PW",
                    "--out-dir",
                    ro_dir.to_str().unwrap(),
                    archive.to_str().unwrap(),
                ],
            ),
            (
                "readat_ro",
                vec![
                    "read-at",
                    "--passphrase-env",
                    "APATE_R6_PW",
                    "--object-id",
                    "1",
                    "--offset",
                    "0",
                    "--len",
                    "64",
                    "--out",
                    ro_slice.to_str().unwrap(),
                    archive.to_str().unwrap(),
                ],
            ),
        ] {
            if json_flag {
                args.insert(1, "--json");
            }
            let out = Command::new(cli_bin())
                .env("APATE_R6_PW", pw)
                .args(&args)
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(9),
                "{tag} json={json_flag} stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let s = String::from_utf8_lossy(&out.stderr);
            assert!(!s.contains("ro_dir"));
            assert!(!s.contains(pw));
            assert!(!s.contains(&tmp_root_str));
            if json_flag {
                assert!(s.contains("\"error_code\":9"), "{tag}: {s}");
            } else {
                assert!(s.contains("REAUTH_REQUIRED(9)"), "{tag}: {s}");
            }
        }
    }
    drop(_ro_guard);
    assert!(fs::read_dir(&ro_dir).unwrap().next().is_none());

    // =========================================================================
    // B. FULL 3-PATH (`export`, `create`, `read-at --out`) x (CLEANUP SUCCESS +
    //    CLEANUP FAILURE) x (TEXT + --json) MATRIX!
    // =========================================================================
    for json_flag in [false, true] {
        let mode_tag = if json_flag { "json" } else { "text" };

        // ---------------------------------------------------------------------
        // B1. EXPORT — Cleanup SUCCESS (tampered multi-chunk archive -> exit 3)
        // ---------------------------------------------------------------------
        {
            let exp_dir = tmp.path().join(format!("b1_exp_tamper_{mode_tag}"));
            fs::create_dir_all(&exp_dir).unwrap();
            let keep = exp_dir.join("keep.txt");
            fs::write(&keep, b"KEEP_EXP_TAMPER").unwrap();
            let keep_sha = sha256_hex(b"KEEP_EXP_TAMPER");

            let mut args = vec!["export"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--passphrase-env",
                "APATE_R6_PW",
                "--out-dir",
                exp_dir.to_str().unwrap(),
                tampered_arc.to_str().unwrap(),
            ]);
            let out = Command::new(cli_bin())
                .env("APATE_R6_PW", pw)
                .args(&args)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(3));
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_sanitized_cleanup_stderr(
                &stderr,
                json_flag,
                3,
                "AUTH_FAILED",
                true,
                false,
                None,
                &[&tmp_root_str, "tampered_8m.apate", "payload_8m.bin", pw],
            );
            assert!(!exp_dir.join("payload_8m.bin").exists());
            assert_eq!(tmp_entry_stats(&exp_dir), (0, 0));
            assert_eq!(sha256_hex(&fs::read(&keep).unwrap()), keep_sha);
            assert_eq!(sha256_hex(&fs::read(&tampered_arc).unwrap()), tampered_sha);
        }

        // ---------------------------------------------------------------------
        // B2. EXPORT — Cleanup SUCCESS (mid-export writable parent-dir move -> exit 15)
        // ---------------------------------------------------------------------
        {
            let orig_dir = tmp.path().join(format!("b2_exp_move_ok_orig_{mode_tag}"));
            let moved_dir = tmp.path().join(format!("b2_exp_move_ok_dest_{mode_tag}"));
            fs::create_dir_all(&orig_dir).unwrap();
            let mut args = vec!["export"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--passphrase-env",
                "APATE_R6_PW",
                "--out-dir",
                orig_dir.to_str().unwrap(),
                archive.to_str().unwrap(),
            ]);
            let mut child = Command::new(cli_bin())
                .env("APATE_R6_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut saw_tmp = false;
            while Instant::now() < deadline {
                if has_tmp_entry(&orig_dir) {
                    fs::rename(&orig_dir, &moved_dir).unwrap();
                    fs::create_dir(&orig_dir).unwrap();
                    fs::write(orig_dir.join("payload_8m.bin"), b"EXP_REPLACEMENT_SENTINEL")
                        .unwrap();
                    saw_tmp = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw_tmp, "export move_ok ({mode_tag}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(15), "stderr={stderr}");
            assert_sanitized_cleanup_stderr(
                &stderr,
                json_flag,
                15,
                "INVALID_PATH",
                true,
                false,
                None,
                &[&tmp_root_str, "payload_8m.bin", "sample_8m.apate", pw],
            );
            assert!(!moved_dir.join("payload_8m.bin").exists());
            assert_eq!(tmp_entry_stats(&moved_dir), (0, 0));
            assert!(fs::read_dir(&moved_dir).unwrap().next().is_none());
            assert_eq!(
                fs::read(orig_dir.join("payload_8m.bin")).unwrap(),
                b"EXP_REPLACEMENT_SENTINEL"
            );
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
            assert_eq!(sha256_hex(&fs::read(&archive).unwrap()), archive_sha);
        }

        // ---------------------------------------------------------------------
        // B3. EXPORT — Cleanup FAILURE (mid-export chmod 0555 -> exit 9)
        // ---------------------------------------------------------------------
        {
            let race_dir = tmp.path().join(format!("b3_exp_ro_{mode_tag}"));
            fs::create_dir_all(&race_dir).unwrap();
            let _guard = ChmodRestore(race_dir.clone());
            let keep = race_dir.join("keep.txt");
            fs::write(&keep, b"KEEP_EXP_RO").unwrap();
            let keep_sha = sha256_hex(b"KEEP_EXP_RO");

            let mut args = vec!["export"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--passphrase-env",
                "APATE_R6_PW",
                "--out-dir",
                race_dir.to_str().unwrap(),
                archive.to_str().unwrap(),
            ]);
            let mut child = Command::new(cli_bin())
                .env("APATE_R6_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut saw_tmp = false;
            while Instant::now() < deadline {
                if has_tmp_entry(&race_dir) {
                    fs::set_permissions(&race_dir, fs::Permissions::from_mode(0o555)).unwrap();
                    saw_tmp = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw_tmp, "export chmod 0555 ({mode_tag}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(9), "stderr={stderr}");
            assert_sanitized_cleanup_stderr(
                &stderr,
                json_flag,
                9,
                "REAUTH_REQUIRED",
                false,
                true,
                Some((9, "REAUTH_REQUIRED")),
                &[&tmp_root_str, "payload_8m.bin", "sample_8m.apate", pw],
            );
            assert!(!race_dir.join("payload_8m.bin").exists());
            let (tmp_cnt, tmp_bytes) = tmp_entry_stats(&race_dir);
            assert_eq!(tmp_cnt, 1);
            assert_eq!(tmp_bytes, 8 * 1024 * 1024);
            assert_eq!(sha256_hex(&fs::read(&keep).unwrap()), keep_sha);
            assert_eq!(sha256_hex(&fs::read(&archive).unwrap()), archive_sha);
        }

        // ---------------------------------------------------------------------
        // B4. EXPORT — Cleanup FAILURE (mid-export move + chmod 0555 -> exit 15)
        // ---------------------------------------------------------------------
        {
            let orig_dir = tmp.path().join(format!("b4_exp_move_ro_orig_{mode_tag}"));
            let moved_dir = tmp.path().join(format!("b4_exp_move_ro_dest_{mode_tag}"));
            fs::create_dir_all(&orig_dir).unwrap();
            let _guard = ChmodRestore(moved_dir.clone());

            let mut args = vec!["export"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--passphrase-env",
                "APATE_R6_PW",
                "--out-dir",
                orig_dir.to_str().unwrap(),
                archive.to_str().unwrap(),
            ]);
            let mut child = Command::new(cli_bin())
                .env("APATE_R6_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut saw_tmp = false;
            while Instant::now() < deadline {
                if has_tmp_entry(&orig_dir) {
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    let Some(_paused) = pause_writer(&child) else { break };
                    if !has_tmp_entry(&orig_dir) {
                        break;
                    }
                    fs::rename(&orig_dir, &moved_dir).unwrap();
                    fs::set_permissions(&moved_dir, fs::Permissions::from_mode(0o555)).unwrap();
                    fs::create_dir(&orig_dir).unwrap();
                    fs::write(orig_dir.join("payload_8m.bin"), b"EXP_MOVE_RO_SENTINEL").unwrap();
                    saw_tmp = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw_tmp, "export move+ro ({mode_tag}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(15), "stderr={stderr}");
            assert_sanitized_cleanup_stderr(
                &stderr,
                json_flag,
                15,
                "INVALID_PATH",
                false,
                true,
                Some((9, "REAUTH_REQUIRED")),
                &[&tmp_root_str, "payload_8m.bin", "sample_8m.apate", pw],
            );
            assert!(!moved_dir.join("payload_8m.bin").exists());
            let (tmp_cnt, tmp_bytes) = tmp_entry_stats(&moved_dir);
            assert_eq!(tmp_cnt, 1);
            assert_eq!(tmp_bytes, 8 * 1024 * 1024);
            assert_eq!(
                fs::read(orig_dir.join("payload_8m.bin")).unwrap(),
                b"EXP_MOVE_RO_SENTINEL"
            );
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
            assert_eq!(sha256_hex(&fs::read(&archive).unwrap()), archive_sha);
        }

        // ---------------------------------------------------------------------
        // B5. CREATE — Cleanup SUCCESS (mid-create SOURCE_CHANGED -> exit 12)
        // ---------------------------------------------------------------------
        {
            let c_dir = tmp.path().join(format!("b5_create_srcchg_{mode_tag}"));
            fs::create_dir_all(&c_dir).unwrap();
            let keep = c_dir.join("keep.txt");
            fs::write(&keep, b"KEEP_CREATE_SRCCHG").unwrap();
            let keep_sha = sha256_hex(b"KEEP_CREATE_SRCCHG");
            let mut_src = tmp.path().join(format!("b5_mut_src_{mode_tag}.bin"));
            fs::write(&mut_src, vec![0x33u8; 65_536]).unwrap();
            let out_arc = c_dir.join("out.apate");

            let mut args = vec!["create"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_R6_PW",
                "--out",
                out_arc.to_str().unwrap(),
                mut_src.to_str().unwrap(),
            ]);
            let mut child = Command::new(cli_bin())
                .env("APATE_R6_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut saw_tmp = false;
            while Instant::now() < deadline {
                if has_tmp_entry(&c_dir) {
                    // `.tmp` is created right before KDF & Pass 2; mutate source now!
                    fs::write(&mut_src, b"MUTATED_DURING_PASS2").unwrap();
                    saw_tmp = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw_tmp, "create source_changed ({mode_tag}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(12), "stderr={stderr}");
            assert_sanitized_cleanup_stderr(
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
            assert_eq!(tmp_entry_stats(&c_dir), (0, 0));
            assert_eq!(sha256_hex(&fs::read(&keep).unwrap()), keep_sha);
        }

        // ---------------------------------------------------------------------
        // B6. CREATE — Cleanup SUCCESS (mid-create writable parent move -> exit 15)
        // ---------------------------------------------------------------------
        {
            let orig_dir = tmp.path().join(format!("b6_create_move_ok_orig_{mode_tag}"));
            let moved_dir = tmp.path().join(format!("b6_create_move_ok_dest_{mode_tag}"));
            fs::create_dir_all(&orig_dir).unwrap();
            let out_arc = orig_dir.join("out.apate");

            let mut args = vec!["create"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_R6_PW",
                "--out",
                out_arc.to_str().unwrap(),
                src_8m.to_str().unwrap(),
            ]);
            let mut child = Command::new(cli_bin())
                .env("APATE_R6_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut saw_tmp = false;
            while Instant::now() < deadline {
                if has_tmp_entry(&orig_dir) {
                    fs::rename(&orig_dir, &moved_dir).unwrap();
                    fs::create_dir(&orig_dir).unwrap();
                    fs::write(orig_dir.join("out.apate"), b"CREATE_REPLACEMENT_SENTINEL").unwrap();
                    saw_tmp = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw_tmp, "create move_ok ({mode_tag}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(15), "stderr={stderr}");
            assert_sanitized_cleanup_stderr(
                &stderr,
                json_flag,
                15,
                "INVALID_PATH",
                true,
                false,
                None,
                &[&tmp_root_str, "out.apate", "payload_8m.bin", pw],
            );
            assert!(!moved_dir.join("out.apate").exists());
            assert_eq!(tmp_entry_stats(&moved_dir), (0, 0));
            assert!(fs::read_dir(&moved_dir).unwrap().next().is_none());
            assert_eq!(
                fs::read(orig_dir.join("out.apate")).unwrap(),
                b"CREATE_REPLACEMENT_SENTINEL"
            );
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
            assert_eq!(sha256_hex(&fs::read(&src_8m).unwrap()), src_8m_sha);
        }

        // ---------------------------------------------------------------------
        // B7. CREATE — Cleanup FAILURE (mid-create chmod 0555 -> exit 9)
        // ---------------------------------------------------------------------
        {
            let c_dir = tmp.path().join(format!("b7_create_ro_{mode_tag}"));
            fs::create_dir_all(&c_dir).unwrap();
            let _guard = ChmodRestore(c_dir.clone());
            let keep = c_dir.join("keep.txt");
            fs::write(&keep, b"KEEP_CREATE_RO").unwrap();
            let keep_sha = sha256_hex(b"KEEP_CREATE_RO");
            let out_arc = c_dir.join("out.apate");

            let mut args = vec!["create"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_R6_PW",
                "--out",
                out_arc.to_str().unwrap(),
                src_8m.to_str().unwrap(),
            ]);
            let mut child = Command::new(cli_bin())
                .env("APATE_R6_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut saw_tmp = false;
            while Instant::now() < deadline {
                if has_tmp_entry(&c_dir) {
                    fs::set_permissions(&c_dir, fs::Permissions::from_mode(0o555)).unwrap();
                    saw_tmp = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw_tmp, "create chmod 0555 ({mode_tag}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(9), "stderr={stderr}");
            assert_sanitized_cleanup_stderr(
                &stderr,
                json_flag,
                9,
                "REAUTH_REQUIRED",
                false,
                true,
                Some((9, "REAUTH_REQUIRED")),
                &[&tmp_root_str, "out.apate", "payload_8m.bin", pw],
            );
            assert!(!out_arc.exists());
            let (tmp_cnt, tmp_bytes) = tmp_entry_stats(&c_dir);
            assert_eq!(tmp_cnt, 1);
            assert!(tmp_bytes > 8 * 1024 * 1024);
            assert_eq!(sha256_hex(&fs::read(&keep).unwrap()), keep_sha);
            assert_eq!(sha256_hex(&fs::read(&src_8m).unwrap()), src_8m_sha);
        }

        // ---------------------------------------------------------------------
        // B8. CREATE — Cleanup FAILURE (mid-create move + chmod 0555 -> exit 15)
        // ---------------------------------------------------------------------
        {
            let orig_dir = tmp.path().join(format!("b8_create_move_ro_orig_{mode_tag}"));
            let moved_dir = tmp.path().join(format!("b8_create_move_ro_dest_{mode_tag}"));
            fs::create_dir_all(&orig_dir).unwrap();
            let _guard = ChmodRestore(moved_dir.clone());
            let out_arc = orig_dir.join("out.apate");

            let mut args = vec!["create"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--kdf-profile",
                "low-memory",
                "--passphrase-env",
                "APATE_R6_PW",
                "--out",
                out_arc.to_str().unwrap(),
                src_8m.to_str().unwrap(),
            ]);
            let mut child = Command::new(cli_bin())
                .env("APATE_R6_PW", pw)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut saw_tmp = false;
            while Instant::now() < deadline {
                if has_tmp_entry(&orig_dir) {
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    let Some(_paused) = pause_writer(&child) else { break };
                    if !has_tmp_entry(&orig_dir) {
                        break;
                    }
                    fs::rename(&orig_dir, &moved_dir).unwrap();
                    fs::set_permissions(&moved_dir, fs::Permissions::from_mode(0o555)).unwrap();
                    fs::create_dir(&orig_dir).unwrap();
                    fs::write(orig_dir.join("out.apate"), b"CREATE_MOVE_RO_SENTINEL").unwrap();
                    saw_tmp = true;
                    break;
                }
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_micros(100));
            }
            assert!(saw_tmp, "create move+ro ({mode_tag}) did not observe .tmp");
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(15), "stderr={stderr}");
            assert_sanitized_cleanup_stderr(
                &stderr,
                json_flag,
                15,
                "INVALID_PATH",
                false,
                true,
                Some((9, "REAUTH_REQUIRED")),
                &[&tmp_root_str, "out.apate", "payload_8m.bin", pw],
            );
            assert!(!moved_dir.join("out.apate").exists());
            let (tmp_cnt, tmp_bytes) = tmp_entry_stats(&moved_dir);
            assert_eq!(tmp_cnt, 1);
            assert!(tmp_bytes > 8 * 1024 * 1024);
            assert_eq!(
                fs::read(orig_dir.join("out.apate")).unwrap(),
                b"CREATE_MOVE_RO_SENTINEL"
            );
            assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
            assert_eq!(sha256_hex(&fs::read(&src_8m).unwrap()), src_8m_sha);
        }

        // ---------------------------------------------------------------------
        // B9. READ-AT --out — Tampered chunk abort (exit 3, 0 files written)
        // ---------------------------------------------------------------------
        {
            let ra_dir = tmp.path().join(format!("b9_ra_tamper_{mode_tag}"));
            fs::create_dir_all(&ra_dir).unwrap();
            let keep = ra_dir.join("keep.txt");
            fs::write(&keep, b"KEEP_RA_TAMPER").unwrap();
            let keep_sha = sha256_hex(b"KEEP_RA_TAMPER");
            let out_slice = ra_dir.join("slice.bin");

            let mut args = vec!["read-at"];
            if json_flag {
                args.push("--json");
            }
            args.extend([
                "--passphrase-env",
                "APATE_R6_PW",
                "--object-id",
                "1",
                "--offset",
                "8323072", // final 64 KiB chunk (tampered!)
                "--len",
                "65536",
                "--out",
                out_slice.to_str().unwrap(),
                tampered_arc.to_str().unwrap(),
            ]);
            let out = Command::new(cli_bin())
                .env("APATE_R6_PW", pw)
                .args(&args)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(3));
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!stderr.contains(&tmp_root_str));
            assert!(!stderr.contains("slice.bin"));
            assert!(!stderr.contains(pw));
            if json_flag {
                assert!(stderr.contains("\"error_code\":3"), "stderr={stderr}");
            } else {
                assert!(stderr.contains("AUTH_FAILED(3)"), "stderr={stderr}");
            }
            assert!(!out_slice.exists());
            assert_eq!(tmp_entry_stats(&ra_dir), (0, 0));
            assert_eq!(sha256_hex(&fs::read(&keep).unwrap()), keep_sha);
            assert_eq!(sha256_hex(&fs::read(&tampered_arc).unwrap()), tampered_sha);
        }

        // ---------------------------------------------------------------------
        // B10. READ-AT --out — Cleanup SUCCESS (mid-write writable parent move -> exit 15)
        // ---------------------------------------------------------------------
        {
            let mut caught = false;
            for attempt in 0..8 {
                let orig_dir = tmp
                    .path()
                    .join(format!("b10_ra_move_ok_orig_{mode_tag}_{attempt}"));
                let moved_dir = tmp
                    .path()
                    .join(format!("b10_ra_move_ok_dest_{mode_tag}_{attempt}"));
                fs::create_dir_all(&orig_dir).unwrap();
                let out_slice = orig_dir.join("slice.bin");

                let mut args = vec!["read-at"];
                if json_flag {
                    args.push("--json");
                }
                args.extend([
                    "--passphrase-env",
                    "APATE_R6_PW",
                    "--object-id",
                    "1",
                    "--offset",
                    "0",
                    "--len",
                    "4194304",
                    "--out",
                    out_slice.to_str().unwrap(),
                    archive.to_str().unwrap(),
                ]);
                let mut child = Command::new(cli_bin())
                    .env("APATE_R6_PW", pw)
                    .args(&args)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                let deadline = Instant::now() + Duration::from_secs(15);
                let mut saw_tmp = false;
                while Instant::now() < deadline {
                    if has_tmp_entry(&orig_dir) {
                        fs::rename(&orig_dir, &moved_dir).unwrap();
                        fs::create_dir(&orig_dir).unwrap();
                        fs::write(orig_dir.join("slice.bin"), b"RA_REPLACEMENT_SENTINEL").unwrap();
                        saw_tmp = true;
                        break;
                    }
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                    thread::sleep(Duration::from_micros(50));
                }
                let out = child.wait_with_output().unwrap();
                if !saw_tmp || out.status.success() {
                    continue;
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.status.code(), Some(15), "stderr={stderr}");
                assert_sanitized_cleanup_stderr(
                    &stderr,
                    json_flag,
                    15,
                    "INVALID_PATH",
                    true,
                    false,
                    None,
                    &[&tmp_root_str, "slice.bin", "sample_8m.apate", pw],
                );
                assert!(!moved_dir.join("slice.bin").exists());
                assert_eq!(tmp_entry_stats(&moved_dir), (0, 0));
                assert!(fs::read_dir(&moved_dir).unwrap().next().is_none());
                assert_eq!(
                    fs::read(orig_dir.join("slice.bin")).unwrap(),
                    b"RA_REPLACEMENT_SENTINEL"
                );
                assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
                assert_eq!(sha256_hex(&fs::read(&archive).unwrap()), archive_sha);
                caught = true;
                break;
            }
            assert!(
                caught,
                "read-at --out move_ok ({mode_tag}) failed to catch .tmp window within retries"
            );
        }

        // ---------------------------------------------------------------------
        // B11. READ-AT --out — Cleanup FAILURE (mid-write chmod 0555 -> exit 9)
        // ---------------------------------------------------------------------
        {
            let mut caught = false;
            for attempt in 0..8 {
                let ra_dir = tmp.path().join(format!("b11_ra_ro_{mode_tag}_{attempt}"));
                fs::create_dir_all(&ra_dir).unwrap();
                let _guard = ChmodRestore(ra_dir.clone());
                let keep = ra_dir.join("keep.txt");
                fs::write(&keep, b"KEEP_RA_RO").unwrap();
                let keep_sha = sha256_hex(b"KEEP_RA_RO");
                let out_slice = ra_dir.join("slice.bin");

                let mut args = vec!["read-at"];
                if json_flag {
                    args.push("--json");
                }
                args.extend([
                    "--passphrase-env",
                    "APATE_R6_PW",
                    "--object-id",
                    "1",
                    "--offset",
                    "0",
                    "--len",
                    "4194304",
                    "--out",
                    out_slice.to_str().unwrap(),
                    archive.to_str().unwrap(),
                ]);
                let mut child = Command::new(cli_bin())
                    .env("APATE_R6_PW", pw)
                    .args(&args)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                let deadline = Instant::now() + Duration::from_secs(15);
                let mut saw_tmp = false;
                while Instant::now() < deadline {
                    if has_tmp_entry(&ra_dir) {
                        fs::set_permissions(&ra_dir, fs::Permissions::from_mode(0o555)).unwrap();
                        saw_tmp = true;
                        break;
                    }
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                    thread::sleep(Duration::from_micros(50));
                }
                let out = child.wait_with_output().unwrap();
                if !saw_tmp || out.status.success() {
                    continue;
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                let code = out.status.code().unwrap_or(-1);
                assert!(
                    code == 9 || code == 7,
                    "expected REAUTH_REQUIRED(9) or post-link IO(7), got {code}: {stderr}"
                );
                let (exp_code, exp_name) = if code == 9 {
                    (9u32, "REAUTH_REQUIRED")
                } else {
                    (7u32, "IO")
                };
                assert_sanitized_cleanup_stderr(
                    &stderr,
                    json_flag,
                    exp_code,
                    exp_name,
                    false,
                    true,
                    Some((9, "REAUTH_REQUIRED")),
                    &[&tmp_root_str, "slice.bin", "sample_8m.apate", pw],
                );
                if code == 9 {
                    assert!(!out_slice.exists());
                }
                let (tmp_cnt, tmp_bytes) = tmp_entry_stats(&ra_dir);
                assert_eq!(tmp_cnt, 1);
                assert_eq!(tmp_bytes, 4 * 1024 * 1024);
                assert_eq!(sha256_hex(&fs::read(&keep).unwrap()), keep_sha);
                assert_eq!(sha256_hex(&fs::read(&archive).unwrap()), archive_sha);
                caught = true;
                break;
            }
            assert!(
                caught,
                "read-at --out chmod 0555 ({mode_tag}) failed to catch .tmp window within retries"
            );
        }

        // ---------------------------------------------------------------------
        // B12. READ-AT --out — Cleanup FAILURE (mid-write move + chmod 0555 -> exit 15)
        // ---------------------------------------------------------------------
        {
            let mut caught = false;
            for attempt in 0..8 {
                let orig_dir = tmp
                    .path()
                    .join(format!("b12_ra_move_ro_orig_{mode_tag}_{attempt}"));
                let moved_dir = tmp
                    .path()
                    .join(format!("b12_ra_move_ro_dest_{mode_tag}_{attempt}"));
                fs::create_dir_all(&orig_dir).unwrap();
                let _guard = ChmodRestore(moved_dir.clone());
                let out_slice = orig_dir.join("slice.bin");

                let mut args = vec!["read-at"];
                if json_flag {
                    args.push("--json");
                }
                args.extend([
                    "--passphrase-env",
                    "APATE_R6_PW",
                    "--object-id",
                    "1",
                    "--offset",
                    "0",
                    "--len",
                    "4194304",
                    "--out",
                    out_slice.to_str().unwrap(),
                    archive.to_str().unwrap(),
                ]);
                let mut child = Command::new(cli_bin())
                    .env("APATE_R6_PW", pw)
                    .args(&args)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                let deadline = Instant::now() + Duration::from_secs(15);
                let mut saw_tmp = false;
                while Instant::now() < deadline {
                    if has_tmp_entry(&orig_dir) {
                        #[cfg(any(target_os = "macos", target_os = "linux"))]
                        let Some(_paused) = pause_writer(&child) else { break };
                        if !has_tmp_entry(&orig_dir) {
                            break;
                        }
                        fs::rename(&orig_dir, &moved_dir).unwrap();
                        fs::set_permissions(&moved_dir, fs::Permissions::from_mode(0o555)).unwrap();
                        fs::create_dir(&orig_dir).unwrap();
                        fs::write(orig_dir.join("slice.bin"), b"RA_MOVE_RO_SENTINEL").unwrap();
                        saw_tmp = true;
                        break;
                    }
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                    thread::sleep(Duration::from_micros(50));
                }
                let out = child.wait_with_output().unwrap();
                if !saw_tmp || out.status.success() {
                    continue;
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                let code = out.status.code().unwrap_or(-1);
                assert!(
                    code == 15 || code == 9,
                    "expected INVALID_PATH(15) or REAUTH_REQUIRED(9), got {code}: {stderr}"
                );
                let (exp_code, exp_name) = if code == 15 {
                    (15u32, "INVALID_PATH")
                } else {
                    (9u32, "REAUTH_REQUIRED")
                };
                assert_sanitized_cleanup_stderr(
                    &stderr,
                    json_flag,
                    exp_code,
                    exp_name,
                    false,
                    true,
                    Some((9, "REAUTH_REQUIRED")),
                    &[&tmp_root_str, "slice.bin", "sample_8m.apate", pw],
                );
                let (tmp_cnt, tmp_bytes) = tmp_entry_stats(&moved_dir);
                assert_eq!(tmp_cnt, 1);
                assert_eq!(tmp_bytes, 4 * 1024 * 1024);
                assert_eq!(
                    fs::read(orig_dir.join("slice.bin")).unwrap(),
                    b"RA_MOVE_RO_SENTINEL"
                );
                assert_eq!(fs::read_dir(&orig_dir).unwrap().count(), 1);
                assert_eq!(sha256_hex(&fs::read(&archive).unwrap()), archive_sha);
                caught = true;
                break;
            }
            assert!(
                caught,
                "read-at --out move+ro ({mode_tag}) failed to catch .tmp window within retries"
            );
        }
    }
}
