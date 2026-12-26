#![cfg(all(feature = "covers", not(feature = "lf-lab")))]
//! Production seven-cover CLI: `wrap` plus transparent list/verify/inspect/read-at/export.
//! The PNG case exercises the covered-payload path; other covers share the same opener.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
        let path = std::env::temp_dir().join(format!("apate_covers_cli_{prefix}_{hex}"));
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

/// Valid 1x1 transparent PNG (IHDR/IDAT/IEND, correct CRCs).
const PNG_1X1: [u8; 67] = [
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0, 0, 1, 0, 0, 0, 1,
    8, 6, 0, 0, 0, 31, 21, 196, 137, 0, 0, 0, 10, b'I', b'D', b'A', b'T', 120, 156, 99, 0, 1, 0,
    0, 5, 0, 1, 13, 10, 45, 180, 0, 0, 0, 0, b'I', b'E', b'N', b'D', 174, 66, 96, 130,
];

fn run_stdin(args: &[&str], stdin_bytes: &[u8]) -> std::process::Output {
    let mut child = Command::new(cli_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_bytes)
        .unwrap();
    child.wait_with_output().unwrap()
}

fn object_id_before(json: &str, needle: &str) -> String {
    let pos = json.find(needle).expect("entry in list json");
    let marker = "\"object_id\":";
    let start = json[..pos]
        .rfind(marker)
        .expect("object_id before entry")
        + marker.len();
    let end = json[start..]
        .find(|c: char| !c.is_ascii_digit())
        .map(|i| start + i)
        .unwrap_or(json.len());
    json[start..end].to_owned()
}

#[test]
fn wrap_help_and_parse_errors() {
    let tmp = TempDir::new("help");
    let help = Command::new(cli_bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let usage = String::from_utf8_lossy(&help.stdout);
    assert!(usage.contains("wrap --input"), "help: {usage}");
    assert!(!usage.contains("lf-wrap"), "synthetic commands stay lab-only");
    assert!(!usage.contains("--mp4-cover"));
    assert!(!usage.contains("rewrap-mp4"));

    let out = tmp.path().join("never.png");
    let missing = Command::new(cli_bin())
        .args([
            "wrap",
            "--input",
            "absent.apate",
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing_cover"));
    assert!(!out.exists());

    let lf = Command::new(cli_bin())
        .args(["lf-wrap", "a", "b", "c"])
        .output()
        .unwrap();
    assert_eq!(lf.status.code(), Some(apate_core::ApateErrorCode::InvalidArgument.as_u32() as i32));
    assert!(String::from_utf8_lossy(&lf.stderr).contains("unknown_subcommand"));
}

#[test]
fn png_wrap_then_transparent_read_commands() {
    let tmp = TempDir::new("png");
    let src = tmp.path().join("hello.txt");
    fs::write(&src, b"covered hello").unwrap();
    let cover = tmp.path().join("cover.png");
    fs::write(&cover, PNG_1X1).unwrap();
    let archive = tmp.path().join("trip.apate");
    let pw = "cover-secret-pw";

    let create = Command::new(cli_bin())
        .env("APATE_COVER_PW", pw)
        .args([
            "create",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_COVER_PW",
            "--out",
            archive.to_str().unwrap(),
            src.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        create.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    // Wrong credential: wrap must fail authentication and leave no output.
    let bad_out = tmp.path().join("bad.png");
    let bad = run_stdin(
        &[
            "wrap",
            "--json",
            "--input",
            archive.to_str().unwrap(),
            "--cover",
            cover.to_str().unwrap(),
            "--out",
            bad_out.to_str().unwrap(),
            "--passphrase-stdin",
        ],
        b"wrong-passphrase",
    );
    assert!(!bad.status.success(), "wrong credential must fail wrap");
    assert!(!bad_out.exists());

    // Correct credential via stdin (exact bytes, no trailing newline).
    let wrapped = tmp.path().join("trip.png");
    let wrap = run_stdin(
        &[
            "wrap",
            "--json",
            "--input",
            archive.to_str().unwrap(),
            "--cover",
            cover.to_str().unwrap(),
            "--out",
            wrapped.to_str().unwrap(),
            "--passphrase-stdin",
        ],
        pw.as_bytes(),
    );
    assert!(
        wrap.status.success(),
        "wrap failed: {}",
        String::from_utf8_lossy(&wrap.stderr)
    );
    let wrap_json = String::from_utf8(wrap.stdout).unwrap();
    assert!(wrap_json.contains("\"container_type\":\"png\""), "{wrap_json}");
    assert!(wrap_json.contains("\"status\":\"VERIFIED_ALL\""), "{wrap_json}");
    let wrapped_bytes = fs::read(&wrapped).unwrap();

    // No overwrite: second wrap to the same target fails and bytes are unchanged.
    let again = Command::new(cli_bin())
        .env("APATE_COVER_PW", pw)
        .args([
            "wrap",
            "--input",
            archive.to_str().unwrap(),
            "--cover",
            cover.to_str().unwrap(),
            "--out",
            wrapped.to_str().unwrap(),
            "--passphrase-env",
            "APATE_COVER_PW",
        ])
        .output()
        .unwrap();
    assert!(!again.status.success());
    assert_eq!(fs::read(&wrapped).unwrap(), wrapped_bytes);

    // Transparent ordinary commands on the covered file.
    let ins = Command::new(cli_bin())
        .args(["inspect", "--json", wrapped.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ins.status.success(), "{}", String::from_utf8_lossy(&ins.stderr));
    let ins_json = String::from_utf8(ins.stdout).unwrap();
    assert!(ins_json.contains("\"format\":\"SAFE_V2_COVERED\""), "{ins_json}");
    assert!(ins_json.contains("\"container_type\":\"png\""), "{ins_json}");

    let ls = Command::new(cli_bin())
        .env("APATE_COVER_PW", pw)
        .args([
            "ls",
            "--json",
            "--passphrase-env",
            "APATE_COVER_PW",
            wrapped.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ls.status.success(), "{}", String::from_utf8_lossy(&ls.stderr));
    let ls_json = String::from_utf8(ls.stdout).unwrap();
    assert!(ls_json.contains("hello.txt"), "{ls_json}");
    let object_id = object_id_before(&ls_json, "hello.txt");

    let ver = Command::new(cli_bin())
        .env("APATE_COVER_PW", pw)
        .args([
            "verify",
            "--json",
            "--passphrase-env",
            "APATE_COVER_PW",
            wrapped.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ver.status.success(), "{}", String::from_utf8_lossy(&ver.stderr));
    let ver_json = String::from_utf8(ver.stdout).unwrap();
    assert!(ver_json.contains("\"container_type\":\"png\""), "{ver_json}");
    assert!(ver_json.contains("\"status\":\"VERIFIED_ALL\""), "{ver_json}");

    let ra = Command::new(cli_bin())
        .env("APATE_COVER_PW", pw)
        .args([
            "read-at",
            "--passphrase-env",
            "APATE_COVER_PW",
            "--object-id",
            &object_id,
            "--offset",
            "0",
            "--len",
            "7",
            wrapped.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ra.status.success(), "{}", String::from_utf8_lossy(&ra.stderr));
    assert_eq!(ra.stdout, b"covered");

    let export_dir = tmp.path().join("exported");
    let exp = Command::new(cli_bin())
        .env("APATE_COVER_PW", pw)
        .args([
            "export",
            "--passphrase-env",
            "APATE_COVER_PW",
            "--out-dir",
            export_dir.to_str().unwrap(),
            wrapped.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp.status.success(), "{}", String::from_utf8_lossy(&exp.stderr));
    assert_eq!(fs::read(export_dir.join("hello.txt")).unwrap(), b"covered hello");
}
