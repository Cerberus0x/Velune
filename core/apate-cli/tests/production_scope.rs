#![cfg(not(feature = "mp4-lab"))]
use std::process::Command;

#[test]
fn mp4_creation_rejected_before_accessing_input_or_secret() {
    let cli = env!("CARGO_BIN_EXE_apate-cli");
    for args in [
        vec![
            "rewrap-mp4",
            "--in",
            "absent",
            "--out",
            "never",
            "--mp4-cover",
            "none",
        ],
        vec!["create", "--out", "never", "--mp4-cover", "none", "absent"],
    ] {
        let r = Command::new(cli).args(args).output().unwrap();
        assert_eq!(r.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&r.stderr).contains("mp4_write_disabled"));
    }
    let help = Command::new(cli).arg("--help").output().unwrap();
    let usage = String::from_utf8_lossy(&help.stdout);
    assert!(!usage.contains("--mp4-cover"));
    assert!(!usage.contains("rewrap-mp4"));
    assert!(usage.contains("extract-velune"));
    assert!(usage.contains("extract-apate"));
    assert!(usage.contains("Velune.velune"));
}

#[test]
fn flag_after_delimiter_is_only_a_filename() {
    let r = Command::new(env!("CARGO_BIN_EXE_apate-cli"))
        .args(["create", "--out", "unused", "--", "--mp4-cover"])
        .output()
        .unwrap();
    assert_ne!(r.status.code(), Some(1));
    assert!(!r.status.success());
    assert!(!String::from_utf8_lossy(&r.stderr).contains("mp4_write_disabled"));
}
