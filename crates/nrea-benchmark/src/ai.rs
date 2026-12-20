//! Deterministic exposure oracle used by `nrea ai scan`.
//!
//! This module classifies reconstruction *exposure* from files and markers.
//! It does not call an LLM. Real model reconstruction is measured only by
//! `scripts/run-ai-benchmark.py` with an explicit spend confirmation.

use crate::bench::aggregate_sha256;
use nrea_core::fsutil::{path_label, read_text_bounded, sha256_bytes, utc_now, walk, WalkOptions};
use nrea_core::glob::{any_glob, path_has_extension};
use nrea_core::model::{Finding, Severity, SeverityCounts};
use nrea_core::policy::Policy;
use nrea_core::{REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION};
use nrea_scan::scan::is_text_like;
use nrea_scan::scan_directory;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiTask {
    pub id: String,
    pub description: String,
    /// marker | source_extension | file_glob | constant
    #[serde(rename = "type")]
    pub task_type: String,
    #[serde(default)]
    pub marker: Option<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub globs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskFile {
    pub schema_version: String,
    pub name: String,
    pub description: String,
    pub tasks: Vec<AiTask>,
}

pub fn load_tasks(path: &Path) -> Result<TaskFile, String> {
    use std::io::Read;
    const MAX_TASKS_FILE_BYTES: u64 = 2 * 1024 * 1024;
    const MAX_TASKS: usize = 1000;
    let file = fs::File::open(path).map_err(|e| format!("read tasks {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_TASKS_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read tasks {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_TASKS_FILE_BYTES {
        return Err(format!(
            "tasks file exceeds size limit ({MAX_TASKS_FILE_BYTES} bytes): {}",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("tasks file {} is not valid UTF-8", path.display()))?;
    let value = nrea_core::json::parse_unique_json(&text)
        .map_err(|e| format!("parse tasks {}: {e}", path.display()))?;
    let tf: TaskFile = serde_json::from_value(value)
        .map_err(|e| format!("parse tasks {}: {e}", path.display()))?;
    if tf.schema_version != "1.0" {
        return Err(format!(
            "unsupported task file schema_version {}",
            tf.schema_version
        ));
    }
    if tf.tasks.len() > MAX_TASKS {
        return Err(format!(
            "tasks file contains {} tasks (limit {MAX_TASKS})",
            tf.tasks.len()
        ));
    }
    Ok(tf)
}

fn task_eval(root: &Path, task: &AiTask, policy: &Policy) -> (bool, String) {
    let opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: false,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let walked = match walk(root, &opts) {
        Ok(w) => w,
        Err(e) => return (true, format!("walk error: {e}")),
    };
    if walked.is_partial() {
        return (
            true,
            "incomplete walk: policy limits or unreadable entries prevented a complete exposure check"
                .into(),
        );
    }
    let files: Vec<_> = walked
        .files
        .into_iter()
        .filter(|f| !(!f.rel.contains('/') && f.rel.starts_with(&policy.protect.metadata_prefix)))
        .collect();
    match task.task_type.as_str() {
        "source_extension" => {
            let hits: Vec<String> = files
                .iter()
                .filter(|f| path_has_extension(&f.rel, &task.extensions))
                .map(|f| f.rel.clone())
                .collect();
            if hits.is_empty() {
                (false, "no matching source files present".into())
            } else {
                (true, format!("source file(s) present: {}", hits.join(", ")))
            }
        }
        "file_glob" => {
            let hits: Vec<String> = files
                .iter()
                .filter(|f| any_glob(&task.globs, &f.rel))
                .map(|f| f.rel.clone())
                .collect();
            if hits.is_empty() {
                (false, "no matching files present".into())
            } else {
                (
                    true,
                    format!("matching file(s) present: {}", hits.join(", ")),
                )
            }
        }
        "marker" | "constant" => {
            let marker = task.marker.clone().unwrap_or_default();
            if marker.is_empty() {
                return (false, "task has empty marker".into());
            }
            let mut hits = Vec::new();
            for f in &files {
                if !is_text_like(&f.rel) {
                    continue;
                }
                if f.size > policy.limits.max_file_read_bytes {
                    return (
                        true,
                        format!(
                            "incomplete marker check: '{}' exceeds max_file_read_bytes {}",
                            f.rel, policy.limits.max_file_read_bytes
                        ),
                    );
                }
                match read_text_bounded(&f.abs, policy.limits.max_file_read_bytes) {
                    Ok(text) => {
                        if text.contains(&marker) {
                            hits.push(f.rel.clone());
                        }
                    }
                    Err(e) => {
                        return (true, format!("incomplete marker check: {e}"));
                    }
                }
            }
            if hits.is_empty() {
                (false, "marker not found in release files".to_string())
            } else {
                (true, format!("marker found in: {}", hits.join(", ")))
            }
        }
        other => (false, format!("unsupported task type: {other}")),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskEval {
    pub exposed: bool,
    pub evidence: String,
    pub measurement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiTaskComparison {
    pub id: String,
    pub description: String,
    pub task_type: String,
    pub task_sha256: String,
    pub baseline: TaskEval,
    pub protected: Option<TaskEval>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiSummary {
    pub total_tasks: usize,
    pub baseline_exposed: usize,
    pub protected_exposed: Option<usize>,
    pub baseline_success_rate: f64,
    pub protected_success_rate: Option<f64>,
    pub exposure_reduction_tasks: Option<i64>,
    /// MEASURED (deterministic oracle) | MODELED | NOT MEASURED (LLM runs)
    pub measurement: String,
    pub model_runs: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiBenchmark {
    pub schema_version: String,
    pub tool: nrea_core::model::ToolInfo,
    pub generated_utc: String,
    pub suite_name: String,
    pub tasks_file_sha256: String,
    pub baseline_label: String,
    pub baseline_artifact_sha256: String,
    pub protected_label: Option<String>,
    pub protected_artifact_sha256: Option<String>,
    pub tasks: Vec<AiTaskComparison>,
    pub summary: AiSummary,
    pub notes: Vec<String>,
}

pub fn ai_benchmark(
    baseline: &Path,
    protected: Option<&Path>,
    tasks_path: &Path,
    policy: &Policy,
) -> Result<AiBenchmark, String> {
    let tf = load_tasks(tasks_path)?;
    let tasks_bytes = {
        use std::io::Read;
        const MAX_TASKS_BYTES: u64 = 2 * 1024 * 1024;
        let file = fs::File::open(tasks_path).map_err(|e| format!("read tasks: {e}"))?;
        let mut bytes = Vec::new();
        file.take(MAX_TASKS_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read tasks: {e}"))?;
        if bytes.len() as u64 > MAX_TASKS_BYTES {
            return Err("tasks file exceeds size limit".into());
        }
        bytes
    };
    let tasks_file_sha256 = sha256_bytes(&tasks_bytes);
    let (_, _, base_sha) = aggregate_sha256(baseline, policy)?;
    let prot_sha = match protected {
        Some(p) => Some(aggregate_sha256(p, policy)?.2),
        None => None,
    };
    let mut comparisons = Vec::new();
    let mut baseline_exposed = 0usize;
    let mut protected_exposed = 0usize;
    for task in &tf.tasks {
        let task_json = serde_json::to_string(task).map_err(|e| e.to_string())?;
        let task_sha256 = sha256_bytes(task_json.as_bytes());
        let (b_exp, b_ev) = task_eval(baseline, task, policy);
        if b_exp {
            baseline_exposed += 1;
        }
        let p_eval = protected.map(|p| {
            let (e, ev) = task_eval(p, task, policy);
            if e {
                protected_exposed += 1;
            }
            TaskEval {
                exposed: e,
                evidence: ev,
                measurement: "MEASURED".into(),
            }
        });
        comparisons.push(AiTaskComparison {
            id: task.id.clone(),
            description: task.description.clone(),
            task_type: task.task_type.clone(),
            task_sha256,
            baseline: TaskEval {
                exposed: b_exp,
                evidence: b_ev,
                measurement: "MEASURED".into(),
            },
            protected: p_eval,
        });
    }
    let total = tf.tasks.len();
    let base_rate = if total == 0 {
        0.0
    } else {
        baseline_exposed as f64 / total as f64
    };
    let (prot_rate, reduction) = match protected {
        Some(_) => (
            Some(if total == 0 {
                0.0
            } else {
                protected_exposed as f64 / total as f64
            }),
            Some(baseline_exposed as i64 - protected_exposed as i64),
        ),
        None => (None, None),
    };
    let mut notes = vec![
        "This evaluation uses a deterministic information-exposure oracle over first-party synthetic fixtures: it measures whether known proprietary information (source files, markers, constants, metadata) is recoverable from the release artifact.".into(),
        "The oracle is MEASURED, but it is not an LLM task-success measurement. LLM/human reconstruction runs must be executed with the separate harness (scripts/run-ai-benchmark.py) using an authorized model and recorded raw results; until then model_runs is NOT MEASURED.".into(),
        "NREA never uses prompt injection, misleading instructions, or analyzer disruption. Tasks are identical for baseline and protected artifacts.".into(),
        "Results apply to this synthetic fixture and this policy; they are not a guarantee about arbitrary software.".into(),
    ];
    if let Some(p) = protected {
        notes.push(format!(
            "Protected artifact '{}' was compared with identical tasks and zero model spend.",
            path_label(p)
        ));
    } else {
        notes.push("No --protected artifact supplied; only baseline exposure was measured.".into());
    }
    Ok(AiBenchmark {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        tool: nrea_core::model::ToolInfo {
            name: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
        },
        generated_utc: utc_now(),
        suite_name: tf.name,
        tasks_file_sha256,
        baseline_label: path_label(baseline),
        baseline_artifact_sha256: base_sha,
        protected_label: protected.map(path_label),
        protected_artifact_sha256: prot_sha,
        tasks: comparisons,
        summary: AiSummary {
            total_tasks: total,
            baseline_exposed,
            protected_exposed: protected.map(|_| protected_exposed),
            baseline_success_rate: base_rate,
            protected_success_rate: prot_rate,
            exposure_reduction_tasks: reduction,
            measurement: "MEASURED (deterministic information-exposure oracle)".into(),
            model_runs: "NOT MEASURED".into(),
        },
        notes,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiShieldScan {
    pub schema_version: String,
    pub tool: nrea_core::model::ToolInfo,
    pub generated_utc: String,
    pub root_label: String,
    pub summary: serde_json::Value,
    pub findings: Vec<Finding>,
    pub recommendations: Vec<String>,
    pub limitations: Vec<String>,
}

/// Build the AI Shield scan summary from a finding list and task marker counts.
pub fn ai_scan_summary(
    findings: &[Finding],
    marker_total: usize,
    marker_exposed: usize,
) -> serde_json::Value {
    let count_rule = |rule: &str| findings.iter().filter(|f| f.rule_id == rule).count();
    let counts = SeverityCounts::from_findings(findings);
    json!({
        "findings_total": counts.total,
        "critical": counts.critical,
        "high": counts.high,
        "medium": counts.medium,
        "low": counts.low,
        "shipped_source_files": count_rule("NREA-SRC-001"),
        "debug_symbols": count_rule("NREA-DBG-001"),
        "source_maps": count_rule("NREA-MAP-001"),
        "dev_configs": count_rule("NREA-CFG-001"),
        "internal_docs": count_rule("NREA-DOC-001"),
        "embedded_secret_findings": count_rule("NREA-SEC-001") + count_rule("NREA-SEC-002") + count_rule("NREA-SEC-003") + count_rule("NREA-SEC-004") + count_rule("NREA-SEC-005"),
        "sensitive_assets": count_rule("NREA-ASSET-001"),
        "architecture_advisories": count_rule("NREA-ARCH-001"),
        "logic_markers_total": marker_total,
        "logic_markers_exposed": marker_exposed,
        "measurement": "MEASURED"
    })
}

/// Build policy-aware recommendations from a finding list and task marker counts.
pub fn ai_scan_recommendations(
    findings: &[Finding],
    policy: &Policy,
    marker_exposed: usize,
    marker_total: usize,
) -> Vec<String> {
    let count_rule = |rule: &str| findings.iter().filter(|f| f.rule_id == rule).count();
    let mut recommendations: Vec<String> = Vec::new();
    if count_rule("NREA-SRC-001") > 0 {
        recommendations.push("Remove source files from the public release and run `nrea protect` with the standard or hardened profile.".into());
    }
    if count_rule("NREA-DBG-001") + count_rule("NREA-MAP-001") > 0 {
        recommendations.push("Archive debug symbols and source maps in a private symbol store; do not ship them publicly.".into());
    }
    if count_rule("NREA-CFG-001")
        + count_rule("NREA-SEC-001")
        + count_rule("NREA-SEC-002")
        + count_rule("NREA-SEC-003")
        + count_rule("NREA-SEC-004")
        + count_rule("NREA-SEC-005")
        > 0
    {
        recommendations.push("Remove credentials/dev configuration from the artifact, rotate any real secrets, and keep authoritative secrets server-side.".into());
    }
    if count_rule("NREA-ASSET-001") > 0 {
        recommendations.push("Deliver sensitive assets through authenticated access control instead of shipping them publicly.".into());
    }
    if count_rule("NREA-ARCH-001") > 0 {
        recommendations.push(policy.architecture.recommendation.clone());
    }
    if recommendations.is_empty() {
        if marker_exposed > 0 {
            recommendations.push(format!(
                "No policy finding matched, but {marker_exposed}/{marker_total} logic marker(s) remain exposed in the artifact; review runtime logic and move authoritative decisions server-side."
            ));
        } else {
            recommendations.push("No AI-oriented exposure matched the policy. Re-run after each release build and keep a signed manifest for integrity.".into());
        }
    }
    recommendations
}

pub fn ai_scan(
    root: &Path,
    policy: &Policy,
    tasks_path: Option<&Path>,
) -> Result<AiShieldScan, String> {
    let scan = scan_directory(root, policy)?;
    let mut marker_exposed = 0usize;
    let mut marker_total = 0usize;
    if let Some(tp) = tasks_path {
        if tp.is_file() {
            let tf = load_tasks(tp)?;
            for t in &tf.tasks {
                marker_total += 1;
                let (e, _) = task_eval(root, t, policy);
                if e {
                    marker_exposed += 1;
                }
            }
        }
    }
    let summary = ai_scan_summary(&scan.findings, marker_total, marker_exposed);
    let recommendations =
        ai_scan_recommendations(&scan.findings, policy, marker_exposed, marker_total);
    Ok(AiShieldScan {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        tool: nrea_core::model::ToolInfo {
            name: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
        },
        generated_utc: utc_now(),
        root_label: path_label(root),
        summary,
        findings: scan.findings,
        recommendations,
        limitations: scan.limitations,
    })
}

#[allow(dead_code)]
fn _sev(_s: Severity) {}
