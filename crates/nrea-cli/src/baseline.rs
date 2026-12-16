//! Incremental scan baselines: suppress findings already recorded in a previous
//! `nrea scan` JSON report.
//!
//! Matching is by each finding's stable `id` (typically `<rule-id>:<path>`).
//! Duplicate ids in the baseline are counted so one historical entry can never
//! suppress more than one current finding. The report summary is recomputed
//! from the remaining findings; assets, completeness and capability metadata are
//! preserved.

use nrea_core::model::{Finding, ScanReport, SeverityCounts};
use std::collections::BTreeMap;

/// Remove findings whose id appears in `baseline`, consuming one baseline
/// occurrence per suppressed finding. Returns the number of suppressed findings.
pub fn filter_findings(findings: &mut Vec<Finding>, baseline: &ScanReport) -> usize {
    let mut remaining: BTreeMap<&str, usize> = BTreeMap::new();
    for finding in &baseline.findings {
        *remaining.entry(finding.id.as_str()).or_insert(0) += 1;
    }
    let mut suppressed = 0usize;
    findings.retain(|finding| {
        if let Some(count) = remaining.get_mut(finding.id.as_str()) {
            if *count > 0 {
                *count -= 1;
                suppressed += 1;
                return false;
            }
        }
        true
    });
    suppressed
}

/// Apply a baseline to a scan report, recomputing its summary and updating
/// capability details that report finding counts. Returns the number of
/// suppressed findings.
pub fn apply_baseline(report: &mut ScanReport, baseline: &ScanReport) -> usize {
    let pre_total = report.findings.len();
    let suppressed = filter_findings(&mut report.findings, baseline);
    report.summary = SeverityCounts::from_findings(&report.findings);
    if suppressed > 0 {
        let post_total = report.findings.len();
        for capability in &mut report.capabilities {
            if capability.id == "exposure-scan" {
                let old = format!("with {pre_total} findings.");
                let new =
                    format!("with {post_total} findings ({suppressed} suppressed by baseline).");
                if capability.detail.contains(&old) {
                    capability.detail = capability.detail.replacen(&old, &new, 1);
                } else {
                    capability.detail.push_str(&format!(
                        " Baseline suppressed {suppressed} finding(s); {post_total} remain."
                    ));
                }
            } else if capability.detail.to_ascii_lowercase().contains("finding") {
                capability.detail.push_str(&format!(
                    " Baseline suppressed {suppressed} finding(s); {post_total} total findings remain."
                ));
            }
        }
    }
    suppressed
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrea_core::model::{Finding, Severity};

    fn report_with(ids: &[(&str, Severity)]) -> ScanReport {
        let findings: Vec<Finding> = ids
            .iter()
            .map(|(id, severity)| Finding {
                id: (*id).into(),
                rule_id: id.split(':').next().unwrap_or("rule").into(),
                title: "test".into(),
                severity: *severity,
                category: "test".into(),
                path: id.split_once(':').map(|(_, p)| p).unwrap_or("").into(),
                origin: "test".into(),
                evidence: "test".into(),
                remediation: "test".into(),
            })
            .collect();
        let summary = SeverityCounts::from_findings(&findings);
        ScanReport {
            schema_version: nrea_core::REPORT_SCHEMA_VERSION.into(),
            tool: nrea_core::model::ToolInfo {
                name: nrea_core::TOOL_NAME.into(),
                version: nrea_core::TOOL_VERSION.into(),
            },
            generated_utc: "2026-01-01T00:00:00Z".into(),
            root_label: "fixture".into(),
            profile: "standard".into(),
            policy_name: "nrea-standard".into(),
            policy_schema_version: nrea_core::POLICY_SCHEMA_VERSION.into(),
            files_scanned: 1,
            directories_scanned: 1,
            total_bytes: 1,
            findings,
            summary,
            assets: Vec::new(),
            capabilities: Vec::new(),
            completeness: nrea_core::model::Completeness {
                complete: true,
                skipped: Vec::new(),
                notes: Vec::new(),
            },
            limitations: Vec::new(),
        }
    }

    #[test]
    fn suppresses_only_ids_present_in_baseline_and_recomputes_summary() {
        let mut current = report_with(&[
            ("NREA-SRC-001:a.ts", Severity::High),
            ("NREA-SEC-004:b.json", Severity::High),
            ("NREA-DOC-001:c.md", Severity::Medium),
        ]);
        current
            .capabilities
            .push(nrea_core::model::CapabilityStatus {
                id: "exposure-scan".into(),
                name: "Built-in IP exposure scanner".into(),
                status: "supported".into(),
                detail: "Scanned 2 files (96 bytes) with 3 findings.".into(),
            });
        current
            .capabilities
            .push(nrea_core::model::CapabilityStatus {
                id: "native-binary-metadata".into(),
                name: "Native binary metadata".into(),
                status: "supported".into(),
                detail: "Inspected 2 native binary/binaries with 2 native metadata finding(s)."
                    .into(),
            });
        current
            .capabilities
            .push(nrea_core::model::CapabilityStatus {
                id: "external-gitleaks".into(),
                name: "gitleaks".into(),
                status: "supported".into(),
                detail: "Executed (gitleaks): 1 finding(s) reported (exit code 1 = leaks found)."
                    .into(),
            });
        let baseline = report_with(&[
            ("NREA-SRC-001:a.ts", Severity::High),
            ("NREA-DOC-001:c.md", Severity::Medium),
        ]);
        let suppressed = apply_baseline(&mut current, &baseline);
        assert_eq!(suppressed, 2);
        assert_eq!(current.findings.len(), 1);
        assert_eq!(current.findings[0].id, "NREA-SEC-004:b.json");
        assert_eq!(current.summary.total, 1);
        assert_eq!(current.summary.high, 1);
        assert_eq!(current.summary.medium, 0);
        assert_eq!(
            current.capabilities[0].detail,
            "Scanned 2 files (96 bytes) with 1 findings (2 suppressed by baseline)."
        );
        assert!(
            current.capabilities[1]
                .detail
                .ends_with("Baseline suppressed 2 finding(s); 1 total findings remain."),
            "{}",
            current.capabilities[1].detail
        );
        assert!(
            current.capabilities[2]
                .detail
                .ends_with("Baseline suppressed 2 finding(s); 1 total findings remain."),
            "{}",
            current.capabilities[2].detail
        );
    }

    #[test]
    fn duplicate_baseline_entries_are_consumed_one_for_one() {
        let mut current = report_with(&[
            ("NREA-SEC-004:a.json", Severity::High),
            ("NREA-SEC-004:a.json", Severity::High),
        ]);
        let baseline = report_with(&[("NREA-SEC-004:a.json", Severity::High)]);
        let suppressed = apply_baseline(&mut current, &baseline);
        assert_eq!(suppressed, 1);
        assert_eq!(current.findings.len(), 1);
        assert_eq!(current.summary.total, 1);
        assert_eq!(current.summary.high, 1);
    }

    #[test]
    fn empty_baseline_keeps_all_findings() {
        let mut current = report_with(&[("NREA-SRC-001:a.ts", Severity::High)]);
        let baseline = report_with(&[]);
        assert_eq!(apply_baseline(&mut current, &baseline), 0);
        assert_eq!(current.findings.len(), 1);
        assert_eq!(current.summary.high, 1);
    }
}
