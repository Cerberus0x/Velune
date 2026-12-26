#![cfg(feature = "mp4-lab")]
//! End-to-end CLI integration tests for MP4 appearance wrapping (`P1-07`, `TV-M01-*`,
//! `rewrap-mp4`, `extract-apate`, and `SameSourceTarget` / `NO_APATE_PAYLOAD` / `CORRUPT` /
//! `RESOURCE_LIMIT` / `AUTH_FAILED` exit codes).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use apate_mp4::APATE_V2_CANDIDATE_UUID;

const XMP_UUID: [u8; 16] = [
    0xbe, 0x7a, 0xcf, 0xcb, 0x97, 0xa9, 0x42, 0xe8, 0x9c, 0x71, 0x99, 0x94, 0x91, 0xe3, 0xaf, 0xac,
];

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
        let path = std::env::temp_dir().join(format!("apate_mp4_cli_e2e_{prefix}_{hex}"));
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

fn make_box(box_type: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let size = (8 + body.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(box_type);
    out.extend_from_slice(body);
    out
}

fn make_uuid_box(uuid: &[u8; 16], payload: &[u8], force_largesize: bool) -> Vec<u8> {
    if !force_largesize {
        let size = (24 + payload.len()) as u32;
        let mut out = Vec::with_capacity(size as usize);
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(b"uuid");
        out.extend_from_slice(uuid);
        out.extend_from_slice(payload);
        out
    } else {
        let largesize = (32 + payload.len()) as u64;
        let mut out = Vec::with_capacity(largesize as usize);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(b"uuid");
        out.extend_from_slice(&largesize.to_be_bytes());
        out.extend_from_slice(uuid);
        out.extend_from_slice(payload);
        out
    }
}

fn make_mp4_moov_after_mdat() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&make_box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2mp41"));
    out.extend_from_slice(&make_box(b"mdat", &[0x55; 1024]));
    out.extend_from_slice(&make_box(b"moov", &[0x66; 128]));
    out
}

fn make_mp4_faststart_with_xmp() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&make_box(b"ftyp", b"isom\x00\x00\x02\x00isommp41"));
    out.extend_from_slice(&make_box(b"moov", &[0x77; 160]));
    out.extend_from_slice(&make_box(b"mdat", &[0x88; 2048]));
    out.extend_from_slice(&make_uuid_box(&XMP_UUID, b"<x:xmpmeta>public</x:xmpmeta>", false));
    out
}

#[test]
fn cli_mp4_full_lifecycle_create_inspect_ls_readat_export_verify_rename_rewrap_extract() {
    let tmp = TempDir::new("lifecycle");
    let src_dir = tmp.path().join("vault");
    fs::create_dir_all(src_dir.join("sub")).unwrap();
    let payload_text = b"Hello MP4 Safe V2 world!";
    let big_bin: Vec<u8> = (0..140_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(src_dir.join("hello.txt"), payload_text).unwrap();
    fs::write(src_dir.join("sub/data.bin"), &big_bin).unwrap();
    fs::write(src_dir.join("empty.dat"), b"").unwrap();

    let cover1 = tmp.path().join("cover1.mp4");
    let cover2 = tmp.path().join("cover2_faststart_xmp.mp4");
    let cover1_bytes = make_mp4_moov_after_mdat();
    let cover2_bytes = make_mp4_faststart_with_xmp();
    fs::write(&cover1, &cover1_bytes).unwrap();
    fs::write(&cover2, &cover2_bytes).unwrap();

    let wrapped1 = tmp.path().join("public_video.mp4");
    let pw = "mp4-cli-secret-🔐";

    // 1. create --mp4-cover --with-recovery-key --kdf-profile low-memory --json
    let create_out = Command::new(cli_bin())
        .env("APATE_MP4_PW", pw)
        .args([
            "create",
            "--json",
            "--kdf-profile",
            "low-memory",
            "--with-recovery-key",
            "--passphrase-env",
            "APATE_MP4_PW",
            "--mp4-cover",
            cover1.to_str().unwrap(),
            "--out",
            wrapped1.to_str().unwrap(),
            src_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        create_out.status.success(),
        "create --mp4-cover failed: stderr={}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let create_json = String::from_utf8(create_out.stdout).unwrap();
    assert!(create_json.contains("\"container_type\":\"mp4_uuid\""));
    assert!(create_json.contains("\"verification_status\":\"VERIFIED_ALL\""));
    assert!(create_json.contains("\"used_largesize\":false"));
    assert!(create_json.contains("\"mp4_box_count\":4"));
    assert!(create_json.contains("\"public_media_not_cryptographically_authenticated\":true"));

    // Extract one-time recovery key
    let rk_marker = "\"recovery_key\":\"";
    let rk_start = create_json.find(rk_marker).unwrap() + rk_marker.len();
    let rk_end = create_json[rk_start..].find('"').unwrap() + rk_start;
    let recovery_key = create_json[rk_start..rk_end].to_owned();
    assert_eq!(recovery_key.len(), 74);

    // Verify cover prefix bytes are preserved verbatim!
    let wrapped1_bytes = fs::read(&wrapped1).unwrap();
    assert_eq!(&wrapped1_bytes[..cover1_bytes.len()], cover1_bytes.as_slice());

    // 2. Rename & copy to neutral extension (.mov / .dat) — external name must not matter!
    let renamed = tmp.path().join("renamed_clip.dat");
    fs::copy(&wrapped1, &renamed).unwrap();

    // 3. inspect --json on renamed MP4-wrapped file
    let ins_out = Command::new(cli_bin())
        .args(["inspect", "--json", renamed.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ins_out.status.success());
    let ins_json = String::from_utf8(ins_out.stdout).unwrap();
    assert!(ins_json.contains("\"format\":\"SAFE_V2_MP4_WRAPPED\""));
    assert!(ins_json.contains("\"container_type\":\"mp4_uuid\""));
    assert!(ins_json.contains("\"mp4_box_count\":4"));
    assert!(ins_json.contains("\"used_largesize\":false"));
    assert!(ins_json.contains("\"public_media_not_cryptographically_authenticated\":true"));

    // 4. ls --json via recovery key
    let ls_out = Command::new(cli_bin())
        .env("APATE_MP4_RK", &recovery_key)
        .args([
            "ls",
            "--json",
            "--recovery-key-env",
            "APATE_MP4_RK",
            renamed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ls_out.status.success());
    let ls_json = String::from_utf8(ls_out.stdout).unwrap();
    assert!(ls_json.contains("hello.txt"));
    assert!(ls_json.contains("data.bin"));
    assert!(ls_json.contains("empty.dat"));

    // 5. verify --json via passphrase
    let ver_out = Command::new(cli_bin())
        .env("APATE_MP4_PW", pw)
        .args([
            "verify",
            "--json",
            "--passphrase-env",
            "APATE_MP4_PW",
            renamed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ver_out.status.success());
    let ver_json = String::from_utf8(ver_out.stdout).unwrap();
    assert!(ver_json.contains("\"status\":\"VERIFIED_ALL\""));
    assert!(ver_json.contains("\"container_type\":\"mp4_uuid\""));
    assert!(ver_json.contains("\"mp4_box_count\":4"));
    assert!(ver_json.contains("\"used_largesize\":false"));
    assert!(ver_json.contains("\"public_media_not_cryptographically_authenticated\":true"));

    // 6. read-at on hello.txt (dirs: 1=vault, 2=vault/sub; files: 3=empty.dat, 4=hello.txt, 5=data.bin)
    let ra_out = Command::new(cli_bin())
        .env("APATE_MP4_RK", &recovery_key)
        .args([
            "read-at",
            "--recovery-key-env",
            "APATE_MP4_RK",
            "--object-id",
            "4",
            "--offset",
            "6",
            "--len",
            "3",
            renamed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ra_out.status.success());
    assert_eq!(ra_out.stdout, b"MP4");

    // 7. Full export from MP4-wrapped file & byte-for-byte comparison
    let export_dir = tmp.path().join("exported");
    let exp_out = Command::new(cli_bin())
        .env("APATE_MP4_PW", pw)
        .args([
            "export",
            "--json",
            "--passphrase-env",
            "APATE_MP4_PW",
            "--out-dir",
            export_dir.to_str().unwrap(),
            renamed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp_out.status.success());
    assert_eq!(
        fs::read(export_dir.join("vault/hello.txt")).unwrap(),
        payload_text
    );
    assert_eq!(fs::read(export_dir.join("vault/sub/data.bin")).unwrap(), big_bin);
    assert_eq!(
        fs::read(export_dir.join("vault/empty.dat")).unwrap(),
        Vec::<u8>::new()
    );

    // 8. extract-apate (without credential -> REOPEN_BYTE_VERIFIED)
    let extracted = tmp.path().join("fallback.apate");
    let ex_out = Command::new(cli_bin())
        .args([
            "extract-apate",
            "--json",
            "--in",
            wrapped1.to_str().unwrap(),
            "--out",
            extracted.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ex_out.status.success(),
        "extract-apate failed: {}",
        String::from_utf8_lossy(&ex_out.stderr)
    );
    let ex_json = String::from_utf8(ex_out.stdout).unwrap();
    assert!(ex_json.contains("\"container_type\":\"standalone\""));
    assert!(ex_json.contains("\"verification_status\":\"REOPEN_BYTE_VERIFIED\""));
    let extracted_bytes = fs::read(&extracted).unwrap();
    assert_eq!(
        extracted_bytes.as_slice(),
        &wrapped1_bytes[cover1_bytes.len() + 24..]
    );

    // Verify extracted standalone .apate!
    let ver_ex = Command::new(cli_bin())
        .env("APATE_MP4_PW", pw)
        .args([
            "verify",
            "--json",
            "--passphrase-env",
            "APATE_MP4_PW",
            extracted.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ver_ex.status.success());
    let ver_ex_json = String::from_utf8(ver_ex.stdout).unwrap();
    assert!(ver_ex_json.contains("\"container_type\":\"standalone\""));
    assert!(ver_ex_json.contains("\"status\":\"VERIFIED_ALL\""));

    // 9. rewrap-mp4 onto cover2 (faststart + XMP UUID + --mp4-force-largesize + recovery-key full verify!)
    let rewrapped = tmp.path().join("rewrapped_largesize.mp4");
    let rw_out = Command::new(cli_bin())
        .env("APATE_MP4_RK", &recovery_key)
        .args([
            "rewrap-mp4",
            "--json",
            "--in",
            wrapped1.to_str().unwrap(),
            "--mp4-cover",
            cover2.to_str().unwrap(),
            "--mp4-force-largesize",
            "--recovery-key-env",
            "APATE_MP4_RK",
            "--out",
            rewrapped.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        rw_out.status.success(),
        "rewrap-mp4 failed: {}",
        String::from_utf8_lossy(&rw_out.stderr)
    );
    let rw_json = String::from_utf8(rw_out.stdout).unwrap();
    assert!(rw_json.contains("\"container_type\":\"mp4_uuid\""));
    assert!(rw_json.contains("\"used_largesize\":true"));
    assert!(rw_json.contains("\"mp4_box_count\":5"));
    assert!(rw_json.contains("\"verification_status\":\"VERIFIED_ALL\""));
    assert!(rw_json.contains("\"public_media_not_cryptographically_authenticated\":true"));

    // Confirm exact byte-for-byte preservation of inner `.apate` across rewrap!
    let rewrapped_bytes = fs::read(&rewrapped).unwrap();
    assert_eq!(&rewrapped_bytes[..cover2_bytes.len()], cover2_bytes.as_slice());
    assert_eq!(
        &rewrapped_bytes[cover2_bytes.len() + 32..],
        extracted_bytes.as_slice()
    );

    // Also test rewrap-mp4 from standalone `.apate` input!
    let wrapped_from_standalone = tmp.path().join("from_standalone.mp4");
    let rw2_out = Command::new(cli_bin())
        .args([
            "rewrap-mp4",
            "--json",
            "--in",
            extracted.to_str().unwrap(),
            "--mp4-cover",
            cover2.to_str().unwrap(),
            "--out",
            wrapped_from_standalone.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rw2_out.status.success());
    assert!(String::from_utf8(rw2_out.stdout)
        .unwrap()
        .contains("\"source_was_mp4_wrapped\":false"));
}

#[test]
fn cli_mp4_negative_matrix_no_payload_corrupt_unsupported_resource_limit_same_source_auth_failed() {
    let tmp = TempDir::new("negatives");
    let src_file = tmp.path().join("msg.txt");
    fs::write(&src_file, b"sensitive message").unwrap();
    let pw = "neg-matrix-pw";

    let plain_mp4 = tmp.path().join("plain.mp4");
    let plain_bytes = make_mp4_moov_after_mdat();
    fs::write(&plain_mp4, &plain_bytes).unwrap();

    // 1. Plain MP4 (TV-M01-05a / TV-M01-07 stripped) -> exit code 13 (NO_APATE_PAYLOAD)!
    for args in [
        vec!["inspect", "--json", plain_mp4.to_str().unwrap()],
        vec![
            "inspect",
            "--mode",
            "safe-v2-only",
            "--json",
            plain_mp4.to_str().unwrap(),
        ],
    ] {
        let out = Command::new(cli_bin()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(13), "expected exit 13 for {args:?}");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(combined.contains("NO_APATE_PAYLOAD"));
    }
    let ver_plain = Command::new(cli_bin())
        .env("APATE_NEG_PW", pw)
        .args([
            "verify",
            "--json",
            "--passphrase-env",
            "APATE_NEG_PW",
            plain_mp4.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ver_plain.status.code(), Some(13));

    // 2. Non-Apate size == 0 cover rejected on create --mp4-cover with UNSUPPORTED(1),
    //    and target file MUST NOT be created (never silently fall back to standalone .apate)!
    let mut sz0_cover_bytes = Vec::new();
    sz0_cover_bytes.extend_from_slice(&make_box(b"ftyp", b"isom\x00\x00\x02\x00isommp41"));
    sz0_cover_bytes.extend_from_slice(&0u32.to_be_bytes());
    sz0_cover_bytes.extend_from_slice(b"mdat");
    sz0_cover_bytes.extend_from_slice(&[0x11; 64]);
    let sz0_cover = tmp.path().join("size0_cover.mp4");
    fs::write(&sz0_cover, &sz0_cover_bytes).unwrap();
    let rejected_out = tmp.path().join("must_not_exist.mp4");
    let bad_cover_res = Command::new(cli_bin())
        .env("APATE_NEG_PW", pw)
        .args([
            "create",
            "--json",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_NEG_PW",
            "--mp4-cover",
            sz0_cover.to_str().unwrap(),
            "--out",
            rejected_out.to_str().unwrap(),
            src_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_cover_res.status.code(), Some(1)); // UNSUPPORTED(1)
    assert!(!rejected_out.exists());

    // 3. SameSourceTarget(14) when --out == --mp4-cover (cover stays untouched!)
    let same_cover_res = Command::new(cli_bin())
        .env("APATE_NEG_PW", pw)
        .args([
            "create",
            "--json",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_NEG_PW",
            "--mp4-cover",
            plain_mp4.to_str().unwrap(),
            "--out",
            plain_mp4.to_str().unwrap(),
            src_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(same_cover_res.status.code(), Some(14)); // SAME_SOURCE_TARGET(14)
    assert_eq!(fs::read(&plain_mp4).unwrap(), plain_bytes);

    // Create a valid wrapped MP4 for tamper/duplicate/truncation/rewrap/extract negative tests
    let good_mp4 = tmp.path().join("good_wrapped.mp4");
    let ok_create = Command::new(cli_bin())
        .env("APATE_NEG_PW", pw)
        .args([
            "create",
            "--kdf-profile",
            "low-memory",
            "--passphrase-env",
            "APATE_NEG_PW",
            "--mp4-cover",
            plain_mp4.to_str().unwrap(),
            "--out",
            good_mp4.to_str().unwrap(),
            src_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ok_create.status.success());
    let good_bytes = fs::read(&good_mp4).unwrap();

    // 4. SameSourceTarget(14) on rewrap-mp4 and extract-apate!
    let rw_same_in = Command::new(cli_bin())
        .args([
            "rewrap-mp4",
            "--in",
            good_mp4.to_str().unwrap(),
            "--mp4-cover",
            plain_mp4.to_str().unwrap(),
            "--out",
            good_mp4.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(rw_same_in.status.code(), Some(14));
    let rw_same_cover = Command::new(cli_bin())
        .args([
            "rewrap-mp4",
            "--in",
            good_mp4.to_str().unwrap(),
            "--mp4-cover",
            plain_mp4.to_str().unwrap(),
            "--out",
            plain_mp4.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(rw_same_cover.status.code(), Some(14));
    let ex_same = Command::new(cli_bin())
        .args([
            "extract-apate",
            "--in",
            good_mp4.to_str().unwrap(),
            "--out",
            good_mp4.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(ex_same.status.code(), Some(14));
    assert_eq!(fs::read(&good_mp4).unwrap(), good_bytes);

    // 5. Duplicate Apate UUID (TV-M01-06a) -> CORRUPT(2)
    let mut dup_bytes = good_bytes.clone();
    dup_bytes.extend_from_slice(&good_bytes[plain_bytes.len()..]);
    let dup_mp4 = tmp.path().join("dup_uuid.mp4");
    fs::write(&dup_mp4, &dup_bytes).unwrap();
    let dup_ins = Command::new(cli_bin())
        .args(["inspect", "--json", dup_mp4.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(dup_ins.status.code(), Some(2));

    // 6. Truncated 5-byte trailing box after valid Apate UUID (TV-M01-06f) -> CORRUPT(2)
    let mut tail5_bytes = good_bytes.clone();
    tail5_bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x10, 0x66]);
    let tail5_mp4 = tmp.path().join("tail5.mp4");
    fs::write(&tail5_mp4, &tail5_bytes).unwrap();
    let tail5_ins = Command::new(cli_bin())
        .args(["inspect", "--json", tail5_mp4.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(tail5_ins.status.code(), Some(2));

    // 7. Payload tamper inside MP4 -> verify exits with AUTH_FAILED(3)!
    let mut tampered_bytes = good_bytes.clone();
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 0x01;
    let tampered_mp4 = tmp.path().join("tampered.mp4");
    fs::write(&tampered_mp4, &tampered_bytes).unwrap();
    let tam_ver = Command::new(cli_bin())
        .env("APATE_NEG_PW", pw)
        .args([
            "verify",
            "--json",
            "--passphrase-env",
            "APATE_NEG_PW",
            tampered_mp4.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(tam_ver.status.code(), Some(3)); // AUTH_FAILED(3)

    // 8. Box count exceeding --max-mp4-top-level-boxes -> RESOURCE_LIMIT(6)!
    let lim_ins = Command::new(cli_bin())
        .args([
            "inspect",
            "--json",
            "--max-mp4-top-level-boxes",
            "3",
            good_mp4.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(lim_ins.status.code(), Some(6)); // RESOURCE_LIMIT(6)

    // 9. Apate UUID box with size == 0 (TV-M01-06c) -> CORRUPT(2)!
    let mut apate_sz0 = plain_bytes.clone();
    apate_sz0.extend_from_slice(&0u32.to_be_bytes());
    apate_sz0.extend_from_slice(b"uuid");
    apate_sz0.extend_from_slice(&APATE_V2_CANDIDATE_UUID);
    apate_sz0.extend_from_slice(&good_bytes[plain_bytes.len() + 24..]);
    let sz0_apate = tmp.path().join("apate_sz0.mp4");
    fs::write(&sz0_apate, &apate_sz0).unwrap();
    let sz0_ins = Command::new(cli_bin())
        .args(["inspect", "--json", sz0_apate.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(sz0_ins.status.code(), Some(2));
}
