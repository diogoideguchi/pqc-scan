use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::tempdir;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqc-scan"))
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn run_cmd(args: &[&str]) -> Output {
    bin()
        .args(args)
        .output()
        .expect("failed to execute pqc-scan")
}

#[test]
fn detects_all_expected_fixture_categories_and_inline_suppression() {
    let out = run_cmd(&[
        "scan",
        fixtures_dir().to_str().unwrap(),
        "--format",
        "json",
        "--no-gitignore",
    ]);
    assert_eq!(out.status.code(), Some(0));

    let stdout = String::from_utf8(out.stdout).unwrap();
    let json: Value = serde_json::from_str(&stdout).expect("stdout must be clean JSON");
    let findings = json["findings"].as_array().unwrap();

    let has_rule = |id: &str| findings.iter().any(|f| f["rule_id"] == id);

    // Source code: RSA, ECDSA, JWT RS256, KMS RSAES_OAEP_SHA_256
    assert!(has_rule("PQC-ASYM-001"), "missing RSA finding");
    assert!(has_rule("PQC-ASYM-002"), "missing ECDSA finding");
    assert!(has_rule("PQC-ASYM-005"), "missing JWT RS256 finding");
    assert!(
        has_rule("PQC-ASYM-006"),
        "missing KMS RSAES_OAEP_SHA_256 finding"
    );

    // Symmetric & Hash: AES-128, MD5, SHA-1
    assert!(has_rule("PQC-SYM-001"), "missing AES-128 finding");
    assert!(has_rule("PQC-HASH-001"), "missing MD5 finding");
    assert!(has_rule("PQC-HASH-002"), "missing SHA-1 finding");

    // TLS / Nginx
    assert!(
        has_rule("PQC-TLS-001"),
        "missing nginx ssl_protocols finding"
    );
    assert!(
        has_rule("PQC-TLS-002"),
        "missing nginx ssl_ecdh_curve finding"
    );

    // SQL migration
    assert!(has_rule("PQC-SQL-001"), "missing SQL VARCHAR(512) finding");

    // Dependencies / Dockerfile / go.mod
    assert!(has_rule("PQC-DEP-001"), "missing OpenSSL < 3.5 finding");
    assert!(has_rule("PQC-DEP-002"), "missing Go < 1.24 finding");
    assert!(has_rule("PQC-DEP-007"), "missing Alpine base finding");

    // Certificate RSA-2048 PEM (pure Rust parser)
    let cert_finding = findings
        .iter()
        .find(|f| f["rule_id"] == "PQC-CERT-001")
        .expect("missing RSA-2048 PEM certificate finding");
    assert_eq!(cert_finding["cert_details"]["key_bits"], 2048);

    // Inline suppression: line 15 (`_ = "RSA-OAEP"`) in src/auth.go must NOT be reported
    let suppressed_line_hit = findings.iter().any(|f| {
        f["file_path"] == "src/auth.go"
            && f["rule_id"] == "PQC-ASYM-001"
            && f["snippet"].as_str().unwrap_or("").contains("RSA-OAEP")
    });
    assert!(
        !suppressed_line_hit,
        "inline pqc-scan:ignore should have suppressed RSA-OAEP line"
    );
}

#[test]
fn sarif_output_matches_schema_and_keeps_stdout_clean() {
    let dir = tempdir().unwrap();
    copy_dir_recursive(&fixtures_dir(), dir.path());
    // Add a corrupted .pem file so stderr gets a warning while stdout remains pure SARIF JSON
    fs::write(dir.path().join("certs/broken.pem"), "not a valid cert").unwrap();

    let out = run_cmd(&[
        "scan",
        dir.path().to_str().unwrap(),
        "--format",
        "sarif",
        "--no-gitignore",
    ]);
    assert_eq!(out.status.code(), Some(0));

    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("PQC-CERT-005"),
        "expected invalid cert warning on stderr, got: {stderr}"
    );

    let stdout = String::from_utf8(out.stdout).unwrap();
    let sarif: Value = serde_json::from_str(&stdout).expect("SARIF stdout must be valid JSON");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );

    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "pqc-scan");
    assert!(!run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .is_empty());

    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for res in results {
        let start_line = res["locations"][0]["physicalLocation"]["region"]["startLine"]
            .as_u64()
            .unwrap();
        assert!(start_line >= 1);
        let fp = res["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .unwrap();
        assert_eq!(fp.len(), 64);
    }
}

#[test]
fn cbom_output_matches_cyclonedx_1_6() {
    let out = run_cmd(&[
        "scan",
        fixtures_dir().to_str().unwrap(),
        "--format",
        "cbom",
        "--no-gitignore",
    ]);
    assert_eq!(out.status.code(), Some(0));

    let stdout = String::from_utf8(out.stdout).unwrap();
    let cbom: Value = serde_json::from_str(&stdout).expect("CBOM stdout must be valid JSON");
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.6");
    assert!(cbom["serialNumber"]
        .as_str()
        .unwrap()
        .starts_with("urn:uuid:"));
    assert!(cbom["metadata"]["timestamp"].is_string());

    let components = cbom["components"].as_array().unwrap();
    assert!(!components.is_empty());
    assert!(components
        .iter()
        .all(|c| c["type"] == "cryptographic-asset" && c["cryptoProperties"].is_object()));

    let cert_comp = components
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "certificate")
        .expect("expected certificate component in CBOM");
    assert!(cert_comp["cryptoProperties"]["certificateProperties"]["subjectName"].is_string());
}

#[test]
fn parallel_output_flags_write_all_formats() {
    let out_dir = tempdir().unwrap();
    let sarif_path = out_dir.path().join("out.sarif");
    let cbom_path = out_dir.path().join("out.cbom.json");
    let json_path = out_dir.path().join("out.json");

    let out = run_cmd(&[
        "scan",
        fixtures_dir().to_str().unwrap(),
        "--format",
        "table",
        "--color",
        "never",
        "--sarif-out",
        sarif_path.to_str().unwrap(),
        "--cbom-out",
        cbom_path.to_str().unwrap(),
        "--json-out",
        json_path.to_str().unwrap(),
        "--no-gitignore",
    ]);
    assert_eq!(out.status.code(), Some(0));

    let table_stdout = String::from_utf8(out.stdout).unwrap();
    assert!(table_stdout.contains("SEVERITY"));
    assert!(table_stdout.contains("Summary:"));

    let sarif: Value = serde_json::from_str(&fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");

    let cbom: Value = serde_json::from_str(&fs::read_to_string(&cbom_path).unwrap()).unwrap();
    assert_eq!(cbom["bomFormat"], "CycloneDX");

    let native: Value = serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
    assert!(native["findings"].is_array());
}

#[test]
fn baseline_suppresses_known_findings_and_fails_on_new_high() {
    let work = tempdir().unwrap();
    copy_dir_recursive(&fixtures_dir(), work.path());
    let baseline_path = work.path().join(".pqc-baseline.json");

    // 1. Generate baseline
    let gen = run_cmd(&[
        "baseline",
        "generate",
        work.path().to_str().unwrap(),
        "--out",
        baseline_path.to_str().unwrap(),
        "--no-gitignore",
    ]);
    assert_eq!(gen.status.code(), Some(0));
    assert!(baseline_path.is_file());

    // 2. Scan with baseline & --fail-on high => exit 0, 0 active findings
    let scan_ok = run_cmd(&[
        "scan",
        work.path().to_str().unwrap(),
        "--baseline",
        baseline_path.to_str().unwrap(),
        "--fail-on",
        "high",
        "--format",
        "json",
        "--no-gitignore",
    ]);
    assert_eq!(scan_ok.status.code(), Some(0));
    let report_ok: Value = serde_json::from_slice(&scan_ok.stdout).unwrap();
    assert_eq!(report_ok["findings"].as_array().unwrap().len(), 0);
    assert!(
        report_ok["stats"]["suppressed_by_baseline"]
            .as_u64()
            .unwrap()
            > 0
    );

    // 3. Introduce a brand-new HIGH finding => exit 1
    fs::write(
        work.path().join("src/new_crypto.py"),
        "import hashlib\nd = hashlib.md5(b'new').hexdigest()\n",
    )
    .unwrap();

    let scan_fail = run_cmd(&[
        "scan",
        work.path().to_str().unwrap(),
        "--baseline",
        baseline_path.to_str().unwrap(),
        "--fail-on",
        "high",
        "--format",
        "json",
        "--no-gitignore",
    ]);
    assert_eq!(scan_fail.status.code(), Some(1));
    let report_fail: Value = serde_json::from_slice(&scan_fail.stdout).unwrap();
    let new_findings = report_fail["findings"].as_array().unwrap();
    assert!(!new_findings.is_empty());
    assert!(new_findings.iter().any(|f| f["rule_id"] == "PQC-HASH-001"));
}

#[test]
fn rules_export_validate_list_and_exit_code_2_on_errors() {
    let dir = tempdir().unwrap();
    let exported = dir.path().join("exported-rules");

    // rules export
    let exp = run_cmd(&["rules", "export", "--out", exported.to_str().unwrap()]);
    assert_eq!(exp.status.code(), Some(0));
    assert!(exported.join("metadata.yaml").is_file());

    // rules validate on exported rules
    let val = run_cmd(&["rules", "validate", exported.to_str().unwrap()]);
    assert_eq!(val.status.code(), Some(0));

    // rules list
    let list = run_cmd(&["rules", "list"]);
    assert_eq!(list.status.code(), Some(0));
    assert!(String::from_utf8(list.stdout)
        .unwrap()
        .contains("PQC-ASYM-001"));

    // version
    let ver = run_cmd(&["version"]);
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8(ver.stdout).unwrap().contains("pqc-scan"));

    // exit code 2 on nonexistent target path
    let missing = run_cmd(&["scan", "/nonexistent/path/for/pqc-scan-test"]);
    assert_eq!(missing.status.code(), Some(2));
}

#[cfg(feature = "ast")]
#[test]
fn ast_scanner_runs_when_feature_enabled_and_respects_no_ast() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("keygen.go"),
        "package main\nfunc k() { rsa.GenerateKey(rand.Reader, 1024) }\n",
    )
    .unwrap();

    let with_ast = run_cmd(&[
        "scan",
        dir.path().to_str().unwrap(),
        "--format",
        "json",
        "--no-gitignore",
    ]);
    assert_eq!(with_ast.status.code(), Some(0));
    let json_ast: Value = serde_json::from_slice(&with_ast.stdout).unwrap();
    let findings = json_ast["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["rule_id"] == "PQC-AST-001"),
        "expected PQC-AST-001 finding when compiled with --features ast"
    );

    let without_ast = run_cmd(&[
        "scan",
        dir.path().to_str().unwrap(),
        "--format",
        "json",
        "--no-gitignore",
        "--no-ast",
    ]);
    assert_eq!(without_ast.status.code(), Some(0));
    let json_no_ast: Value = serde_json::from_slice(&without_ast.stdout).unwrap();
    let findings_no_ast = json_no_ast["findings"].as_array().unwrap();
    assert!(
        !findings_no_ast
            .iter()
            .any(|f| f["rule_id"] == "PQC-AST-001"),
        "--no-ast should disable AstScanner at runtime"
    );
}
