//! Integration checks for Godot PCK release auditing.
//!
//! Uses the committed first-party synthetic fixture in `fixtures/godot-demo/`
//! (no Godot runtime required) plus temporary corrupt PCK archives generated
//! in the system temp directory.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn nrea_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nrea"))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "nrea-godot-it-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture_release() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("godot-demo")
        .join("release")
}

fn run(args: &[&str]) -> Output {
    Command::new(nrea_bin())
        .args(args)
        .output()
        .expect("run nrea")
}

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn findings(report: &Value) -> Vec<&Value> {
    report["findings"].as_array().unwrap().iter().collect()
}

fn has_finding(report: &Value, rule_id: &str, path: &str) -> bool {
    findings(report)
        .into_iter()
        .any(|f| f["rule_id"] == rule_id && f["path"] == path)
}

fn strings<'a>(report: &'a Value, key: &str) -> Vec<&'a str> {
    report["completeness"][key]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default()
}

fn limitations(report: &Value) -> Vec<&str> {
    report["limitations"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default()
}

fn pck_capability_detail(report: &Value) -> String {
    report["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "godot-pck-auditing")
        .expect("godot-pck-auditing capability missing")["detail"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn godot_fixture_scan_reports_pck_and_loose_exposures() {
    let tmp = TempDir::new("scan");
    let release = fixture_release();
    assert!(
        release.join("game.pck").is_file(),
        "committed fixture release/game.pck is missing: {}",
        release.display()
    );
    let json_out = tmp.path.join("scan.json");
    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "high findings should fail the standard gate. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report = load_json(&json_out);

    // Loose release-tree exposures.
    assert!(has_finding(
        &report,
        "NREA-SRC-001",
        "scripts/legacy_export_tool.py"
    ));
    assert!(has_finding(&report, "NREA-CFG-001", "config/dev.json"));
    assert!(has_finding(&report, "NREA-DOC-001", "docs/design-notes.md"));

    // PCK-internal exposures.
    assert!(has_finding(
        &report,
        "NREA-PCK-001",
        "game.pck!scripts/PricingEngine.gd"
    ));
    assert!(has_finding(
        &report,
        "NREA-PCK-002",
        "game.pck!project.godot"
    ));
    assert!(has_finding(
        &report,
        "NREA-PCK-002",
        "game.pck!config/application-dev.cfg"
    ));
    assert!(has_finding(
        &report,
        "NREA-PCK-002",
        "game.pck!debug/game.pdb"
    ));
    assert!(has_finding(
        &report,
        "NREA-PCK-002",
        "game.pck!debug/source.map"
    ));
    assert!(has_finding(
        &report,
        "NREA-PCK-003",
        "game.pck!docs/design-notes.md"
    ));
    assert!(has_finding(
        &report,
        "NREA-PCK-004",
        "game.pck!config/application-dev.cfg"
    ));

    // Severity/category checks for the combined debug/dev rule.
    let source = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-PCK-001")
        .unwrap();
    assert_eq!(source["severity"], "high");
    assert_eq!(source["category"], "source-exposure");
    let dev_cfg = findings(&report)
        .into_iter()
        .find(|f| {
            f["rule_id"] == "NREA-PCK-002" && f["path"] == "game.pck!config/application-dev.cfg"
        })
        .unwrap();
    assert_eq!(dev_cfg["severity"], "high");
    assert_eq!(dev_cfg["category"], "config-exposure");
    let debug_pdb = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-PCK-002" && f["path"] == "game.pck!debug/game.pdb")
        .unwrap();
    assert_eq!(debug_pdb["severity"], "medium");
    assert_eq!(debug_pdb["category"], "debug-symbol-exposure");
    let internal_doc = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-PCK-003")
        .unwrap();
    assert_eq!(internal_doc["severity"], "medium");

    // Secret evidence is redacted and the synthetic marker never appears raw.
    let secret = findings(&report)
        .into_iter()
        .find(|f| f["rule_id"] == "NREA-PCK-004")
        .unwrap();
    assert_eq!(secret["severity"], "high");
    let evidence = secret["evidence"].as_str().unwrap();
    assert!(evidence.contains("[redacted"), "{evidence}");
    let raw_report = serde_json::to_string(&report).unwrap();
    assert!(
        !raw_report.contains("DEMO_ONLY_NOT_A_REAL_SECRET_0000"),
        "synthetic secret marker leaked into report"
    );

    // Runtime PCK entries must not be flagged.
    for f in findings(&report) {
        let path = f["path"].as_str().unwrap();
        assert!(
            !(path.contains("project.binary")
                || path.contains("data/catalog.json")
                || path.contains("data/level_01.scn")
                || path.contains("assets/icon.svg")),
            "runtime entry flagged: {path}"
        );
        assert!(!path.starts_with('/'), "absolute finding path: {path}");
        assert!(!path.contains('\\'), "backslash finding path: {path}");
        assert!(!path.contains("Users/"), "personal-looking path: {path}");
    }

    // Totals: 3 loose + 7 PCK findings + 1 missing-manifest advisory.
    assert_eq!(
        report["summary"]["total"], 11,
        "summary: {}",
        report["summary"]
    );
    assert_eq!(
        report["summary"]["high"], 6,
        "summary: {}",
        report["summary"]
    );
    assert_eq!(
        report["summary"]["medium"], 4,
        "summary: {}",
        report["summary"]
    );
    assert_eq!(
        report["summary"]["low"], 1,
        "summary: {}",
        report["summary"]
    );

    // Asset inventory still includes the PCK.
    let assets = report["assets"].as_array().unwrap();
    let pck_asset = assets
        .iter()
        .find(|a| a["path"] == "game.pck")
        .expect("game.pck missing from asset inventory");
    assert!(pck_asset["size"].as_u64().unwrap() > 0);
    assert_eq!(
        pck_asset["sha256"].as_str().unwrap().len(),
        64,
        "PCK sha256 should be present"
    );

    // Capability is reported honestly.
    let caps = report["capabilities"].as_array().unwrap();
    let pck_cap = caps
        .iter()
        .find(|c| c["id"] == "godot-pck-auditing")
        .expect("godot-pck-auditing capability missing");
    assert_eq!(pck_cap["status"], "supported");
    let detail = pck_capability_detail(&report);
    assert!(
        detail.contains("Audited 1 Godot PCK archive(s)"),
        "{detail}"
    );
    assert!(detail.contains("10 entries"), "{detail}");
    assert!(
        detail.contains("0 archive(s) could not be opened"),
        "{detail}"
    );

    assert_eq!(report["completeness"]["complete"], true);
    let notes = strings(&report, "notes");
    assert!(
        !notes.iter().any(|n| n.contains("could not be inspected")),
        "notes: {notes:?}"
    );
    let limits = limitations(&report);
    assert!(
        limits
            .iter()
            .any(|l| l.contains("Godot PCK (.pck) auditing is read-only and bounded")),
        "limitations: {limits:?}"
    );
    assert!(
        !limits.iter().any(|l| l.contains("could not be inspected")),
        "limitations: {limits:?}"
    );
}

#[test]
fn godot_fixture_protect_removes_loose_exposures_but_reports_pck_findings_honestly() {
    let tmp = TempDir::new("protect");
    let release = fixture_release();
    let original_pck = fs::read(release.join("game.pck")).unwrap();
    let output = tmp.path.join("protected");
    let protect_json = tmp.path.join("protect.json");
    let scan_protected = tmp.path.join("scan-protected.json");
    let verify_json = tmp.path.join("verify.json");

    let out = run(&[
        "protect",
        release.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--json",
        protect_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "staged output still has high PCK findings, so the policy gate should stay red. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let protect = load_json(&protect_json);

    // Loose exposures removed; runtime PCK copied byte-for-byte.
    assert!(!output.join("scripts/legacy_export_tool.py").exists());
    assert!(!output.join("config/dev.json").exists());
    assert!(!output.join("docs/design-notes.md").exists());
    assert_eq_bytes(&fs::read(output.join("game.pck")).unwrap(), &original_pck);
    assert!(output.join("nrea-manifest.json").is_file());
    assert!(output.join("nrea-actions.json").is_file());

    let actions = protect["actions"].as_array().unwrap();
    for removed in [
        "scripts/legacy_export_tool.py",
        "config/dev.json",
        "docs/design-notes.md",
    ] {
        assert!(
            actions
                .iter()
                .any(|a| a["kind"] == "remove" && a["path"] == removed && a["status"] == "applied"),
            "expected applied remove action for {removed}"
        );
    }

    let after = &protect["after_findings"];
    assert_eq!(after["total"], 7, "after_findings: {after}");
    assert_eq!(after["high"], 4, "after_findings: {after}");
    assert_eq!(after["medium"], 3, "after_findings: {after}");
    assert_eq!(after["low"], 0, "after_findings: {after}");

    // Protected output scan: only PCK-internal findings remain, honestly.
    let out = run(&[
        "scan",
        output.to_str().unwrap(),
        "--json",
        scan_protected.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report = load_json(&scan_protected);
    assert_eq!(report["completeness"]["complete"], true);
    for f in findings(&report) {
        let rule = f["rule_id"].as_str().unwrap();
        assert!(
            rule.starts_with("NREA-PCK-"),
            "unexpected finding after protect: {rule} at {}",
            f["path"]
        );
    }
    assert!(has_finding(
        &report,
        "NREA-PCK-001",
        "game.pck!scripts/PricingEngine.gd"
    ));
    assert!(has_finding(
        &report,
        "NREA-PCK-004",
        "game.pck!config/application-dev.cfg"
    ));
    assert!(!has_finding(
        &report,
        "NREA-SRC-001",
        "scripts/legacy_export_tool.py"
    ));
    assert!(!has_finding(&report, "NREA-CFG-001", "config/dev.json"));
    assert!(!has_finding(
        &report,
        "NREA-DOC-001",
        "docs/design-notes.md"
    ));

    // Integrity manifest verifies.
    let out = run(&[
        "verify",
        output.to_str().unwrap(),
        "--json",
        verify_json.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let verify = load_json(&verify_json);
    assert_eq!(verify["ok"], true);
    assert!(verify["files_verified"].as_u64().unwrap() >= 1);

    // Original fixture is never modified.
    assert_eq!(
        fs::read(release.join("game.pck")).unwrap(),
        original_pck,
        "protect must not modify the original fixture PCK"
    );
}

#[test]
fn corrupt_temp_pck_marks_scan_incomplete_and_explains_why() {
    let tmp = TempDir::new("corrupt");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    fs::write(
        release.join("bad.pck"),
        b"this is not a Godot PCK archive at all",
    )
    .unwrap();
    let json_out = tmp.path.join("scan.json");

    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "no high finding exists; corrupt PCK should be reported through completeness, not a crash/error. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("WARNING: scan was incomplete"),
        "stdout: {stdout}"
    );

    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], false);

    let notes = strings(&report, "notes");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("bad.pck") && n.contains("could not be inspected")),
        "notes: {notes:?}"
    );

    let limits = limitations(&report);
    assert!(
        limits
            .iter()
            .any(|l| l.contains("Godot PCK archive(s) could not be inspected")),
        "limitations: {limits:?}"
    );

    let detail = pck_capability_detail(&report);
    assert!(
        detail.contains("Audited 0 Godot PCK archive(s)"),
        "{detail}"
    );
    assert!(
        detail.contains("1 archive(s) could not be opened"),
        "{detail}"
    );

    for f in findings(&report) {
        let rule = f["rule_id"].as_str().unwrap();
        assert!(
            !rule.starts_with("NREA-PCK-"),
            "unreadable PCK must not invent archive findings: {rule}"
        );
    }
}

#[test]
fn empty_truncated_and_unsupported_pcks_are_reported_not_silently_skipped() {
    let tmp = TempDir::new("emptytrunc");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    fs::write(release.join("empty.pck"), b"").unwrap();
    let original = fs::read(fixture_release().join("game.pck")).unwrap();
    // Truncated inside the fixed header, so the archive cannot be parsed at all.
    fs::write(release.join("truncated.pck"), &original[..40]).unwrap();
    let mut unsupported = original.clone();
    // Pack format version is the second little-endian u32 (bytes 4..8).
    unsupported[4..8].copy_from_slice(&9u32.to_le_bytes());
    fs::write(release.join("future.pck"), &unsupported).unwrap();
    let json_out = tmp.path.join("scan.json");

    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], false);
    let notes = strings(&report, "notes");
    for name in ["empty.pck", "truncated.pck", "future.pck"] {
        assert!(
            notes
                .iter()
                .any(|n| n.contains(name) && n.contains("could not be inspected")),
            "missing note for {name}: {notes:?}"
        );
    }
    let detail = pck_capability_detail(&report);
    assert!(
        detail.contains("3 archive(s) could not be opened"),
        "{detail}"
    );
    assert!(
        findings(&report)
            .iter()
            .all(|f| !f["rule_id"].as_str().unwrap().starts_with("NREA-PCK-")),
        "unreadable PCKs must not emit PCK findings"
    );
}

#[test]
fn corrupt_pck_next_to_valid_pck_is_incomplete_but_valid_findings_survive() {
    let tmp = TempDir::new("mixed");
    let release = tmp.path.join("release");
    fs::create_dir_all(&release).unwrap();
    fs::write(
        release.join("game.pck"),
        fs::read(fixture_release().join("game.pck")).unwrap(),
    )
    .unwrap();
    fs::write(release.join("bad.pck"), b"GDPC broken bytes").unwrap();
    let json_out = tmp.path.join("scan.json");

    let out = run(&[
        "scan",
        release.to_str().unwrap(),
        "--json",
        json_out.to_str().unwrap(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "valid PCK still has high findings. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report = load_json(&json_out);
    assert_eq!(report["completeness"]["complete"], false);
    let notes = strings(&report, "notes");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("bad.pck") && n.contains("could not be inspected")),
        "notes: {notes:?}"
    );
    let detail = pck_capability_detail(&report);
    assert!(
        detail.contains("Audited 1 Godot PCK archive(s)"),
        "{detail}"
    );
    assert!(
        detail.contains("1 archive(s) could not be opened"),
        "{detail}"
    );

    assert!(has_finding(
        &report,
        "NREA-PCK-001",
        "game.pck!scripts/PricingEngine.gd"
    ));
    assert!(has_finding(
        &report,
        "NREA-PCK-004",
        "game.pck!config/application-dev.cfg"
    ));
}

fn assert_eq_bytes(actual: &[u8], expected: &[u8]) {
    assert_eq!(actual.len(), expected.len(), "byte length mismatch");
    assert_eq!(actual, expected, "byte content mismatch");
}

#[test]
fn mixed_pack_updates_require_matching_manifest_and_signature() {
    use nrea_core::policy::Policy;
    use nrea_core::METADATA_PREFIX;
    use nrea_integrity::manifest::default_walk_opts;
    use nrea_integrity::{
        build_manifest, generate_keypair, load_signing_key, save_private_key, sign_manifest,
        verify_directory, write_manifest, write_signature,
    };
    use nrea_scan::godot::scan_pck_file;

    let temp = TempDir::new("pack-update");
    let work = temp.path.canonicalize().unwrap();
    let release = work.join("release");
    fs::create_dir(&release).unwrap();
    let key_path = work.join("signing.json");
    let pair = generate_keypair();
    save_private_key(&key_path, &pair).unwrap();
    let signing = load_signing_key(&key_path).unwrap();
    fs::remove_file(key_path).unwrap();
    let pin = Some(pair.public_key.as_str());
    let options = default_walk_opts();
    let packs = [
        fixture_release().join("game.pck"),
        fixture_release().with_file_name("format4").join("game.pck"),
    ];
    let target = release.join("game.pck");
    let inventories = packs.each_ref().map(|pack| {
        fs::copy(pack, &target).unwrap();
        let audit = scan_pck_file("game.pck", &target, &Policy::default()).unwrap();
        assert!(!audit.incomplete && !audit.truncated);
        assert_eq!((audit.entries, audit.inspected_entries), (10, 6));
        let manifest = build_manifest(&release, METADATA_PREFIX, &options).unwrap();
        let signature = sign_manifest(&manifest, &signing).unwrap();
        (manifest, signature)
    });
    for (payload, pack) in packs.iter().enumerate() {
        fs::copy(pack, &target).unwrap();
        for (inventory, (manifest, _)) in inventories.iter().enumerate() {
            write_manifest(&release, manifest).unwrap();
            for (envelope, (_, signature)) in inventories.iter().enumerate() {
                write_signature(&release, signature).unwrap();
                let report =
                    verify_directory(&release, METADATA_PREFIX, pin, true, &options).unwrap();
                let intact = payload == inventory;
                let signed = inventory == envelope;
                assert!(report.manifest_ok);
                assert_eq!(report.files_verified, usize::from(intact));
                assert_eq!(report.files_modified, usize::from(!intact));
                assert_eq!(report.signature_ok, Some(signed));
                assert_eq!(report.signature_trusted == Some(true), signed);
                let case = format!("{payload}/{inventory}/{envelope}");
                assert_eq!(report.ok, intact && signed, "{case}");
            }
        }
    }
}
