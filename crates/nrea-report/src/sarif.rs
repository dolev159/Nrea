use nrea_core::model::{ScanReport, Severity};
use serde_json::{json, Value};
use std::collections::BTreeMap;

mod uri;

pub fn to_sarif(report: &ScanReport) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    for f in &report.findings {
        rules.entry(f.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.remediation },
                "properties": {
                    "category": f.category,
                    "defaultSeverity": f.severity.as_str()
                }
            })
        });
    }
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low | Severity::Info => "note",
            };
            let mut result = json!({
                "ruleId": f.rule_id,
                "level": level,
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
