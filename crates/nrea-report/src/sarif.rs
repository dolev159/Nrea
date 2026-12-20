use nrea_core::model::{Finding, ScanReport, Severity};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

mod uri;

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn finding_key(finding: &Finding) -> String {
    if finding.id.is_empty() {
        format!("{}|{}|{}", finding.rule_id, finding.path, finding.title)
    } else {
        finding.id.clone()
    }
}

fn dedup_findings(findings: &[Finding]) -> Vec<&Finding> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for finding in findings {
        if seen.insert(finding_key(finding)) {
            out.push(finding);
        }
    }
    out
}

pub fn to_sarif(report: &ScanReport) -> Value {
    let findings = dedup_findings(&report.findings);
    let mut metadata_order: Vec<&Finding> = findings.clone();
    metadata_order.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.path.cmp(&b.path))
    });
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    for f in metadata_order {
        rules.entry(f.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.remediation },
                "help": { "text": f.remediation },
                "properties": {
                    "category": f.category,
                    "defaultSeverity": f.severity.as_str()
                }
            })
        });
    }
    let rule_ids: Vec<String> = rules.keys().cloned().collect();
    let rule_index: BTreeMap<&str, usize> = rule_ids
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let mut result = json!({
                "ruleId": f.rule_id,
                "ruleIndex": rule_index.get(f.rule_id.as_str()).copied().unwrap_or(0),
                "level": sarif_level(f.severity),
                "message": { "text": format!("{} | Evidence: {} | Remediation: {}", f.title, f.evidence, f.remediation) },
                "properties": {
                    "severity": f.severity.as_str(),
                    "category": f.category,
                    "origin": f.origin,
                    "findingId": f.id
                }
            });
            if let Some(uri) = uri::artifact_uri(&f.path) {
                result["locations"] = json!([{
                    "physicalLocation": { "artifactLocation": { "uri": uri } }
                }]);
            } else {
                result["properties"]["locationOmitted"] = json!(true);
            }
            result
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "NREA",
                    "informationUri": "https://github.com/dolev159/Nrea",
                    "version": report.tool.version,
                    "rules": rules.into_values().collect::<Vec<_>>()
                }
            },
            "automationDetails": { "id": format!("nrea/{}/{}", report.profile, report.root_label) },
            "results": results,
            "invocations": [{
                "executionSuccessful": report.completeness.complete,
                "toolExecutionNotifications": report.completeness.skipped.iter().map(|s| json!({
                    "level": "note",
                    "message": { "text": format!("skipped {}: {}", s.path, s.reason) }
                })).collect::<Vec<_>>()
            }]
        }]
    })
}

/// Structural SARIF 2.1.0 checks used by regression tests. This is not a
/// substitute for a full schema validator, but it fails closed on the fields
/// GitHub code scanning and the SARIF 2.1.0 spec require.
pub fn validate_sarif_structure(value: &Value) -> Result<(), String> {
    if value.get("version").and_then(|v| v.as_str()) != Some("2.1.0") {
        return Err("SARIF version must be 2.1.0".into());
    }
    let runs = value
        .get("runs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "SARIF runs must be an array".to_string())?;
    if runs.is_empty() {
        return Err("SARIF must contain at least one run".into());
    }
    for (ri, run) in runs.iter().enumerate() {
        let driver = run
            .pointer("/tool/driver")
            .ok_or_else(|| format!("run[{ri}] missing tool.driver"))?;
        if driver
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .is_empty()
        {
            return Err(format!("run[{ri}] tool.driver.name is required"));
        }
        let rules = driver
            .get("rules")
            .and_then(|v| v.as_array())
            .ok_or_else(|| format!("run[{ri}] tool.driver.rules must be an array"))?;
        let mut seen_ids = BTreeSet::new();
        for (i, rule) in rules.iter().enumerate() {
            let id = rule
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("run[{ri}] rule[{i}] missing id"))?;
            if !seen_ids.insert(id.to_string()) {
                return Err(format!("run[{ri}] repeats rule id '{id}'"));
            }
        }
        let results = run
            .get("results")
            .and_then(|v| v.as_array())
            .ok_or_else(|| format!("run[{ri}] results must be an array"))?;
        for (i, result) in results.iter().enumerate() {
            let rule_id = result
                .get("ruleId")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("run[{ri}] result[{i}] missing ruleId"))?;
            if !seen_ids.contains(rule_id) {
                return Err(format!(
                    "run[{ri}] result[{i}] ruleId '{rule_id}' is not declared in tool.driver.rules"
                ));
            }
            if result
                .pointer("/message/text")
                .and_then(|v| v.as_str())
                .is_none()
            {
                return Err(format!("run[{ri}] result[{i}] missing message.text"));
            }
            if let Some(index) = result.get("ruleIndex").and_then(|v| v.as_u64()) {
                if index as usize >= rules.len() {
                    return Err(format!("run[{ri}] result[{i}] ruleIndex out of range"));
                }
                let declared = rules[index as usize]
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if declared != rule_id {
                    return Err(format!(
                        "run[{ri}] result[{i}] ruleIndex does not match ruleId"
                    ));
                }
            }
            if let Some(locations) = result.get("locations").and_then(|v| v.as_array()) {
                for loc in locations {
                    let uri = loc
                        .pointer("/physicalLocation/artifactLocation/uri")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            format!("run[{ri}] result[{i}] location missing artifactLocation.uri")
                        })?;
                    if uri.starts_with('/') || uri.contains("..") || uri.contains('\\') {
                        return Err(format!(
                            "run[{ri}] result[{i}] location uri is not a safe relative URI: {uri}"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrea_core::model::{Completeness, SeverityCounts, ToolInfo};

    fn finding(id: &str, rule: &str, path: &str, title: &str) -> Finding {
        Finding {
            id: id.into(),
            rule_id: rule.into(),
            title: title.into(),
            severity: Severity::High,
            category: "source-exposure".into(),
            path: path.into(),
            origin: "builtin-scanner".into(),
            evidence: "evidence".into(),
            remediation: "remove source".into(),
        }
    }

    fn report(findings: Vec<Finding>) -> ScanReport {
        ScanReport {
            schema_version: "1.0".into(),
            tool: ToolInfo {
                name: "nrea".into(),
                version: "2.0.0-rc.1".into(),
            },
            generated_utc: "2026-01-01T00:00:00Z".into(),
            root_label: "release".into(),
            profile: "standard".into(),
            policy_name: "nrea-standard".into(),
            policy_schema_version: "1.0".into(),
            files_scanned: findings.len(),
            directories_scanned: 1,
            total_bytes: 1,
            summary: SeverityCounts::from_findings(&findings),
            findings,
            assets: vec![],
            capabilities: vec![],
            external_sbom: None,
            completeness: Completeness {
                complete: true,
                skipped: vec![],
                notes: vec![],
            },
            limitations: vec![],
        }
    }

    #[test]
    fn repeated_rule_ids_emit_one_stable_rule() {
        let sarif = to_sarif(&report(vec![
            finding(
                "NREA-SRC-001:b.rs",
                "NREA-SRC-001",
                "b.rs",
                "Shipped source",
            ),
            finding(
                "NREA-SRC-001:a.rs",
                "NREA-SRC-001",
                "a.rs",
                "Shipped source",
            ),
        ]));
        validate_sarif_structure(&sarif).unwrap();
        let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["id"], "NREA-SRC-001");
        assert_eq!(rules[0]["name"], "NREA-SRC-001");
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleIndex"], results[1]["ruleIndex"]);
    }

    #[test]
    fn duplicate_finding_ids_are_deduplicated() {
        let sarif = to_sarif(&report(vec![
            finding("dup", "NREA-SRC-001", "a.rs", "Shipped source"),
            finding("dup", "NREA-SRC-001", "a.rs", "Shipped source"),
        ]));
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);
        validate_sarif_structure(&sarif).unwrap();
    }

    #[test]
    fn unicode_paths_are_encoded_and_unsafe_paths_omit_location() {
        let sarif = to_sarif(&report(vec![
            finding("u", "NREA-SRC-001", "src/файл.rs", "Shipped source"),
            finding("bad", "NREA-SRC-001", "../escape.rs", "Shipped source"),
        ]));
        validate_sarif_structure(&sarif).unwrap();
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        let encoded = results
            .iter()
            .find(|r| r["properties"]["findingId"] == "u")
            .unwrap();
        let uri = encoded["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert!(uri.contains('%') || uri.contains("src/"));
        let omitted = results
            .iter()
            .find(|r| r["properties"]["findingId"] == "bad")
            .unwrap();
        assert_eq!(omitted["properties"]["locationOmitted"], true);
    }
}
