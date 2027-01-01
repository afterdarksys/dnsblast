use std::process::Command;

fn preview(args: &[&str]) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_dnsblast"))
        .args(["--dry-run", "--config", "examples/lab.yaml"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn profile_and_overrides() {
    let base = preview(&[]);
    assert_eq!(base["duration_ms"], 15000);
    assert_eq!(base["record_types"], serde_json::json!(["A", "AAAA"]));
    let changed = preview(&[
        "--requests",
        "3",
        "--server",
        "other=127.0.0.1",
        "--type",
        "DNSKEY",
        "--dnssec",
        "--transport",
        "tcp",
        "--experimental-tcp-nodelay",
        "--rate",
        "12",
    ]);
    assert!(changed["duration_ms"].is_null());
    assert_eq!(changed["requests"], 3);
    assert_eq!(changed["targets"].as_array().unwrap().len(), 1);
    assert_eq!(changed["targets"][0]["label"], "other");
    assert_eq!(changed["record_types"], serde_json::json!(["DNSKEY"]));
    assert_eq!(changed["dnssec"], true);
    assert_eq!(changed["experimental_tcp_nodelay"], true);
    assert_eq!(changed["rate"], 12);
    assert_eq!(changed["names"], base["names"]);
}

#[test]
fn minimal_profile_and_validation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run.yaml");
    let run = |extra: &str| {
        std::fs::write(
            &path,
            format!("servers: [lab=127.0.0.1]\nnames: [example.test]\ndnssec: true\n{extra}"),
        )
        .unwrap();
        Command::new(env!("CARGO_BIN_EXE_dnsblast"))
            .args(["--dry-run", "--dnssec=false", "--config"])
            .arg(&path)
            .output()
            .unwrap()
    };
    let out = run("");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let config: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(config["dnssec"], false);
    assert_eq!(config["requests"], 1000);
    assert_eq!(config["record_types"], serde_json::json!(["A"]));
    for invalid in [
        "typo: true",
        "experimental_tcp_nodelay: true",
        "rate: 0",
        "requests: 3\nduration: 1s",
    ] {
        assert!(!run(invalid).status.success(), "{invalid}");
    }
}

#[test]
fn matrix_selection_and_validation() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dnsblast"))
            .args(["--dry-run", "--config", "examples/matrix.yaml"])
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["--case", "keys", "--dnssec=false", "--type", "TXT:3,A:1"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["cases"].as_array().unwrap().len(), 1);
    let case = &doc["cases"][0];
    assert_eq!(case["name"], "keys");
    assert_eq!(case["run"]["dnssec"], false);
    assert_eq!(case["run"]["weights"], serde_json::json!([3, 1]));
    for args in [
        ["--case", "bad"],
        ["--type", "A:0"],
        ["--type", "A:1,TYPE1:2"],
        ["--type", "ALL:2"],
        ["--type", "A:65535,MX:1"],
        ["--max-error-percent", "101"],
        ["--min-qps", "NaN"],
        ["--edns", "false"],
    ] {
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn transport_threads_accept_scalar_list_and_overrides() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dnsblast"))
            .args(["--dry-run", "--config", "examples/mixed.yaml"])
            .args(args)
            .output()
            .unwrap()
    };
    let base = run(&[]);
    assert!(
        base.status.success(),
        "{}",
        String::from_utf8_lossy(&base.stderr)
    );
    let cfg: serde_json::Value = serde_json::from_slice(&base.stdout).unwrap();
    assert_eq!(cfg["workers"], 3);
    assert_eq!(
        cfg["worker_transports"],
        serde_json::json!(["udp", "tcp", "both"])
    );
    let changed = run(&["--transport", "tcp,udp"]);
    let cfg: serde_json::Value = serde_json::from_slice(&changed.stdout).unwrap();
    assert_eq!(cfg["workers"], 2);
    assert_eq!(cfg["worker_transports"], serde_json::json!(["tcp", "udp"]));
    let scalar = preview(&["--transport", "both", "--workers", "4"]);
    assert_eq!(scalar["workers"], 4);
    assert_eq!(scalar["transport"], "both");
    for args in [
        ["--workers", "2"],
        ["--concurrency", "2"],
        ["--transport", "tcp,invalid"],
    ] {
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn encrypted_endpoint_defaults_and_verification_options() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dnsblast"))
            .args(["--dry-run", "--config", "examples/encrypted.yaml"])
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cfg: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cfg["transport"], "mixed");
    assert_eq!(
        cfg["secure"]["ports"]["fixture"],
        serde_json::json!({"dot":853,"doh":443,"doq":853,"doh3":443})
    );
    let out = run(&[
        "--server",
        "v6=[::1]:9999",
        "--doh3-port",
        "4443",
        "--tls-server-name",
        "custom.test",
        "--doh-method",
        "get",
    ]);
    let cfg: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        cfg["secure"]["ports"]["v6"],
        serde_json::json!({"dot":9999,"doh":9999,"doq":9999,"doh3":4443})
    );
    assert_eq!(cfg["secure"]["tls"]["server_name"], "custom.test");
    assert_eq!(cfg["secure"]["doh"]["method"], "GET");
    for args in [
        ["--doh-path", "https://bad.test/"],
        ["--dot-port", "0"],
        ["--tls-server-name", "invalid name"],
        ["--tls-ca-file", "does-not-exist.pem"],
    ] {
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.yaml");
    std::fs::write(&path,"servers: [lab=127.0.0.1]\nnames: [example.test]\ntransport: doq\ntls: {verify_certificate: false}").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_dnsblast"))
        .args(["--dry-run", "--config"])
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("verification cannot be disabled"));
}
