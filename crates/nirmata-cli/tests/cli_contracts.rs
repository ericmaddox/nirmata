//! CLI JSON output contract tests guaranteeing stable v1.0 machine-readable schemas.

use std::process::Command;

#[test]
fn cli_eval_json_output_matches_v1_contract() {
    let bin = env!("CARGO_BIN_EXE_nirmata-cli");
    let out = Command::new(bin)
        .args(["eval", "--json"])
        .output()
        .expect("run nirmata-cli eval --json");

    assert!(
        out.status.success(),
        "expected exit 0 from eval --json, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("eval --json must emit valid JSON");

    assert!(
        report["runtime_version"].is_string(),
        "report.runtime_version must be a string"
    );
    assert!(
        report["host_os"].is_string(),
        "report.host_os must be a string"
    );
    let passed = report["passed"]
        .as_u64()
        .expect("report.passed must be a number");
    let failed = report["failed"]
        .as_u64()
        .expect("report.failed must be a number");
    let total = report["total"]
        .as_u64()
        .expect("report.total must be a number");
    let results = report["results"]
        .as_array()
        .expect("report.results must be an array");

    assert_eq!(failed, 0, "all eval fixtures must pass");
    assert_eq!(passed, total);
    assert!(total >= 32, "expected at least 32 fixtures, got {total}");
    assert_eq!(results.len() as u64, total);

    for fixture in results {
        assert!(fixture["id"].is_string(), "fixture.id must be string");
        assert!(
            fixture["category"].is_string(),
            "fixture.category must be string"
        );
        assert!(fixture["name"].is_string(), "fixture.name must be string");
        assert!(
            fixture["passed"].is_boolean(),
            "fixture.passed must be boolean"
        );
    }
}
