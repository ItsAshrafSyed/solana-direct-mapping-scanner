//! End-to-end tests: run the real binary against the fixtures.

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn fixture(name: &str) -> String {
    root()
        .join("fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}
fn dm(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_dm-scan"))
        .args(args)
        .output()
        .expect("run dm-scan");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into(),
        String::from_utf8_lossy(&out.stderr).into(),
    )
}
fn rule_ids(json: &str) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(json).expect("valid json");
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn vulnerable_native_fails_ci_with_expected_rules() {
    let (code, out, _) = dm(&["scan", &fixture("vulnerable-native"), "--format", "json"]);
    assert_eq!(code, 1, "high findings must exit 1");
    let ids = rule_ids(&out);
    for r in [
        "DM001", "DM002", "DM004", "DM005", "DM006", "DM007", "DM008", "DM012", "DM013",
    ] {
        assert!(ids.iter().any(|i| i == r), "missing {r} in {ids:?}");
    }
}

#[test]
fn vulnerable_anchor_rules() {
    let (code, out, _) = dm(&["scan", &fixture("vulnerable-anchor"), "--format", "json"]);
    assert_eq!(code, 1);
    let ids = rule_ids(&out);
    for r in ["DM003", "DM009", "DM010"] {
        assert!(ids.iter().any(|i| i == r), "missing {r} in {ids:?}");
    }
}

#[test]
fn vulnerable_pinocchio_rules() {
    let (code, out, _) = dm(&[
        "scan",
        &fixture("vulnerable-pinocchio"),
        "--format",
        "json",
        "--fail-on",
        "medium",
    ]);
    assert_eq!(code, 1);
    assert!(rule_ids(&out).iter().any(|i| i == "DM011"));
}

#[test]
fn clean_fixtures_pass() {
    for f in ["clean-native", "clean-anchor"] {
        let (code, out, _) = dm(&["scan", &fixture(f), "--format", "json", "--fail-on", "low"]);
        assert_eq!(code, 0, "{f}: {out}");
        assert!(rule_ids(&out).is_empty(), "{f}: {out}");
    }
}

#[test]
fn version_override_clears_anchor_findings() {
    let (code, out, _) = dm(&[
        "scan",
        &fixture("vulnerable-anchor"),
        "--format",
        "json",
        "--anchor-version",
        "1.2.2",
    ]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn regex_fallback_reported() {
    let (_, out, _) = dm(&["scan", &fixture("regex-fallback"), "--format", "json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["regex_fallback_files"].as_array().unwrap().len(), 1);
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["engine"] == "regex"));
}

#[test]
fn sarif_is_valid_shape() {
    let (_, out, _) = dm(&["scan", &fixture("vulnerable-native"), "--format", "sarif"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["version"], "2.1.0");
    let run = &v["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "dm-scan");
    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for r in results {
        assert!(
            r["locations"][0]["physicalLocation"]["region"]["startLine"]
                .as_u64()
                .unwrap()
                >= 1
        );
        let idx = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(run["tool"]["driver"]["rules"][idx]["id"], r["ruleId"]);
    }
}

#[test]
fn fail_on_none_always_zero() {
    let (code, _, _) = dm(&["scan", &fixture("vulnerable-native"), "--fail-on", "none"]);
    assert_eq!(code, 0);
}

#[test]
fn missing_path_is_exit_2() {
    let (code, _, err) = dm(&["scan", "/definitely/not/here"]);
    assert_eq!(code, 2);
    assert!(err.contains("does not exist"));
}

#[test]
fn rules_and_explain() {
    let (code, out, _) = dm(&["rules"]);
    assert_eq!(code, 0);
    assert!(out.contains("DM004") && out.contains("7VgiehxNxu53KdxgLspGQY8myE6f7UokaWa4jsGcaSz"));
    let (code, out, _) = dm(&["explain", "dm001"]);
    assert_eq!(code, 0);
    assert!(out.contains("resize"));
    let (code, _, _) = dm(&["explain", "nope"]);
    assert_eq!(code, 2);
}

#[test]
fn local_elf_analysis() {
    // Synthetic sBPFv0 ELF header (e_flags = 0) -> DMP001.
    let mut b = vec![0u8; 64];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[18..20].copy_from_slice(&247u16.to_le_bytes());
    let dir = std::env::temp_dir().join(format!("dm-scan-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("v0.so");
    std::fs::write(&p, &b).unwrap();
    let (code, out, _) = dm(&[
        "program",
        "--elf",
        p.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "medium",
    ]);
    assert_eq!(code, 1, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["elf"]["sbpf_version"], "v0");
    assert_eq!(v["findings"][0]["rule_id"], "DMP001");

    b[48..52].copy_from_slice(&3u32.to_le_bytes());
    std::fs::write(&p, &b).unwrap();
    let (code, out, _) = dm(&[
        "program",
        "--elf",
        p.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "medium",
    ]);
    assert_eq!(code, 0, "{out}");
}
