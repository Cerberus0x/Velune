use std::process::Command;

const BINS: [&str; 2] = [
    env!("CARGO_BIN_EXE_velune"),
    env!("CARGO_BIN_EXE_apate-cli"),
];

#[test]
fn branded_tools_share_help_and_version() {
    for args in [["--help"], ["--help-zh"], ["--version"]] {
        let outputs = BINS.map(|bin| Command::new(bin).args(args).output().unwrap());
        assert_eq!(outputs[0].stdout, outputs[1].stdout);
        assert!(outputs[0].stdout.starts_with(b"Velune "));
        for output in outputs {
            assert!(output.status.success() && output.stderr.is_empty());
        }
    }
}

#[test]
fn human_guidance_stays_out_of_machine_errors() {
    let mut baseline = None;
    for bin in BINS {
        let text = Command::new(bin).arg("unknown").output().unwrap();
        assert!(String::from_utf8_lossy(&text.stderr).contains("velune --help"));
        let json = Command::new(bin)
            .args(["--json", "unknown"])
            .output()
            .unwrap();
        assert_eq!(text.status.code(), Some(17));
        assert_eq!(text.status, json.status);
        assert!(json.stdout.is_empty());
        assert_eq!(json.stderr.first(), Some(&b'{'));
        assert!(!String::from_utf8_lossy(&json.stderr).contains("velune --help"));
        assert_eq!(baseline.get_or_insert(json.stderr.clone()), &json.stderr);
    }
}
