use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn all() -> [Severity; 5] {
        [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ]
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            other => Err(format!("unknown severity: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub category: String,
    /// Path relative to the scanned release root, forward slashes.
    pub path: String,
    pub origin: String,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub total: usize,
}

impl SeverityCounts {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut c = SeverityCounts::default();
        for f in findings {
            c.total += 1;
            match f.severity {
                Severity::Critical => c.critical += 1,
                Severity::High => c.high += 1,
                Severity::Medium => c.medium += 1,
                Severity::Low => c.low += 1,
                Severity::Info => c.info += 1,
            }
        }
        c
    }

    pub fn at_or_above(&self, threshold: Severity) -> usize {
        let mut n = 0;
        for s in Severity::all() {
            if s >= threshold {
                n += match s {
                    Severity::Critical => self.critical,
                    Severity::High => self.high,
                    Severity::Medium => self.medium,
                    Severity::Low => self.low,
                    Severity::Info => self.info,
                };
            }
        }
        n
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityStatus {
    pub id: String,
    pub name: String,
    /// supported | experimental | planned | unsupported | skipped | unknown
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkippedItem {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetRecord {
    pub path: String,
    /// public | internal | sensitive | proprietary | unknown
    pub sensitivity: String,
    pub size: u64,
    pub sha256: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Completeness {
    pub complete: bool,
    pub skipped: Vec<SkippedItem>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalSbomSummary {
    pub tool: String,
    pub spec_version: String,
    pub component_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub generated_utc: String,
    /// Basename of the scanned root only; never an absolute personal path.
    pub root_label: String,
    pub profile: String,
    pub policy_name: String,
    pub policy_schema_version: String,
    pub files_scanned: usize,
    pub directories_scanned: usize,
    pub total_bytes: u64,
    pub findings: Vec<Finding>,
    pub summary: SeverityCounts,
    pub assets: Vec<AssetRecord>,
    pub capabilities: Vec<CapabilityStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_sbom: Option<ExternalSbomSummary>,
    pub completeness: Completeness,
    /// Human-readable limitation notes. NREA never promises absolute protection.
    pub limitations: Vec<String>,
}

impl ScanReport {
    pub fn findings_at_or_above(&self, threshold: Severity) -> usize {
        self.summary.at_or_above(threshold)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileRecord {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub schema_version: String,
    pub algorithm: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub files: Vec<FileRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignatureEnvelope {
    pub schema_version: String,
    pub algorithm: String,
    pub public_key: String,
    pub manifest_sha256: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerificationIssue {
    /// missing | modified | unexpected | manifest_invalid | signature_invalid | unsigned
    pub kind: String,
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerificationReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub generated_utc: String,
    pub root_label: String,
    pub manifest_present: bool,
    pub manifest_ok: bool,
    pub signature_present: bool,
    pub signature_ok: Option<bool>,
    pub signature_trusted: Option<bool>,
    pub files_expected: usize,
    pub files_verified: usize,
    pub files_missing: usize,
    pub files_modified: usize,
    pub files_unexpected: usize,
    pub ok: bool,
    pub issues: Vec<VerificationIssue>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectionAction {
    pub id: String,
    /// remove | archive | write_manifest | sign_manifest | copy
    pub kind: String,
    pub path: String,
    /// planned | applied | skipped | failed
    pub status: String,
    pub purpose: String,
    pub reversible: bool,
    pub destination: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub generated_utc: String,
    pub source_label: String,
    pub output_label: String,
    pub profile: String,
    pub dry_run: bool,
    pub actions: Vec<ProtectionAction>,
    pub files_copied: usize,
    pub files_removed: usize,
    pub files_archived: usize,
    pub bytes_copied: u64,
    pub before_findings: SeverityCounts,
    pub after_findings: SeverityCounts,
    pub manifest_written: bool,
    pub manifest_signed: bool,
    pub private_archive_dir: Option<String>,
    pub rollback: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompareReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub generated_utc: String,
    pub left_label: String,
    pub right_label: String,
    pub left_files: usize,
    pub right_files: usize,
    pub left_bytes: u64,
    pub right_bytes: u64,
    pub bytes_delta: i64,
    pub left_findings: SeverityCounts,
    pub right_findings: SeverityCounts,
    pub removed_files: Vec<String>,
    pub added_files: Vec<String>,
    pub changed_files: Vec<String>,
    pub findings_resolved: usize,
    pub findings_remaining: usize,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionalTestResult {
    pub command: String,
    pub runs: usize,
    pub passed: usize,
    pub failed: usize,
    pub exit_codes: Vec<i32>,
    /// Per-run wall-clock milliseconds in run order (raw evidence).
    pub raw_run_ms: Vec<u64>,
    pub min_ms: u64,
    pub median_ms: u64,
    pub max_ms: u64,
    /// MEASURED | MODELED | NOT MEASURED
    pub measurement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BenchmarkResult {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub generated_utc: String,
    pub artifact_label: String,
    pub artifact_files: usize,
    pub artifact_bytes: u64,
    pub artifact_sha256: String,
    pub functional: Option<FunctionalTestResult>,
    pub startup_ms: Option<f64>,
    pub startup_measurement: String,
    pub memory_peak_kb: Option<u64>,
    pub memory_measurement: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolCheck {
    pub name: String,
    pub found: bool,
    pub path: Option<String>,
    pub version: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub os: String,
    pub arch: String,
    pub tools: Vec<ToolCheck>,
    pub notes: Vec<String>,
}
