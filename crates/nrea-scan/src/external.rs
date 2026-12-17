//! Optional external-tool adapters (gitleaks, syft, osv-scanner, trivy, cosign).
//!
//! Every adapter is strictly optional: NREA works without any of these tools.
//! Missing, skipped, or failed tools are reported as UNKNOWN/SKIPPED in the
//! scan report capabilities, never as clean. Reports contain tool names and
//! relative paths only — never absolute personal paths, temp paths, or raw
//! secret values.

use crate::tools::{find_tool, run_with_timeout, tool_version};
use nrea_core::fsutil::is_link_or_reparse;
use nrea_core::json::parse_unique_json;
use nrea_core::model::{CapabilityStatus, ExternalSbomSummary, Finding, Severity};
use serde::Deserialize;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Timeout for bounded external tool executions (gitleaks, syft).
pub const EXTERNAL_TIMEOUT_SECS: u64 = 60;
const GITLEAKS_TIMEOUT: Duration = Duration::from_secs(EXTERNAL_TIMEOUT_SECS);
const SYFT_TIMEOUT: Duration = Duration::from_secs(EXTERNAL_TIMEOUT_SECS);
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound on the gitleaks JSON report we are willing to read into memory.
const MAX_GITLEAKS_REPORT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SYFT_COMPONENTS: usize = 20_000;
const MAX_DESCRIPTION_CHARS: usize = 160;
const MAX_RULE_CHARS: usize = 80;
const MAX_VERSION_CHARS: usize = 80;

pub const GITLEAKS_RULE_ID: &str = "NREA-EXT-GITLEAKS";
pub const GITLEAKS_ORIGIN: &str = "external:gitleaks";
const GITLEAKS_REMEDIATION: &str =
    "Remove/rotate secret; use a secret manager instead of shipping it in the release.";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Result of running all optional external adapters for one scan.
#[derive(Debug, Default)]
pub struct ExternalScanOutcome {
    pub findings: Vec<Finding>,
    pub capabilities: Vec<CapabilityStatus>,
    pub sbom: Option<ExternalSbomSummary>,
}

#[derive(Debug, Deserialize)]
struct GitleaksRawFinding {
    #[serde(rename = "RuleID", default)]
    rule_id: String,
    #[serde(rename = "File", default)]
    file: String,
    #[serde(rename = "StartLine", default)]
    start_line: u64,
    #[serde(rename = "Description", default)]
    description: String,
    #[serde(rename = "Match", default)]
    matched: String,
    #[serde(rename = "Secret", default)]
    secret: String,
}

/// Run all optional external adapters. `enabled` mirrors
/// `policy.scan.secret_scan`; when false every adapter is reported as skipped
/// (not clean) and no external process is started.
pub fn run_external_adapters(root: &Path, enabled: bool) -> ExternalScanOutcome {
    let mut outcome = ExternalScanOutcome::default();
    if !enabled {
        for tool in ["gitleaks", "syft", "osv-scanner", "trivy", "cosign"] {
            outcome.capabilities.push(capability(
                tool,
                "skipped",
                "External adapter skipped because policy.scan.secret_scan is false (SKIPPED, not clean).",
            ));
        }
        return outcome;
    }

    let (gitleaks_findings, gitleaks_cap) = run_gitleaks(root);
    outcome.findings.extend(gitleaks_findings);
    outcome.capabilities.push(gitleaks_cap);
    let (syft_cap, syft_sbom) = run_syft(root);
    outcome.capabilities.push(syft_cap);
    outcome.sbom = syft_sbom;
    for tool in ["osv-scanner", "trivy", "cosign"] {
        outcome.capabilities.push(probe_tool_version(tool));
    }
    outcome
}

fn capability(tool: &str, status: &str, detail: impl Into<String>) -> CapabilityStatus {
    CapabilityStatus {
        id: format!("external-{tool}"),
        name: format!("External tool: {tool}"),
        status: status.into(),
        detail: detail.into(),
    }
}

fn unknown_missing(tool: &str) -> CapabilityStatus {
    capability(
        tool,
        "unknown",
        "Not installed on PATH; optional external check skipped (UNKNOWN, not clean).",
    )
}

/// Create a fresh private temp directory (0700 on Unix) and return (dir, report_path).
fn create_private_report_path() -> Result<(PathBuf, PathBuf), String> {
    let base = std::env::temp_dir();
    for _ in 0..16 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "nrea-gitleaks-{}-{}-{}",
            std::process::id(),
            nanos,
            seq
        ));
        #[allow(unused_mut)]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&dir) {
            Ok(()) => {
                let report = dir.join("report.json");
                return Ok((dir, report));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create private temp dir: {e}")),
        }
    }
    Err("cannot create private temp dir".to_string())
}

fn sanitize_version(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_VERSION_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty()
        || looks_like_path(trimmed)
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn looks_like_path(s: &str) -> bool {
    if s.starts_with('/')
        || s.starts_with("\\\\")
        || s.contains('\\')
        || s.contains(":/")
        || s.contains(":\\")
    {
        return true;
    }
    if s.contains("..") {
        return true;
    }
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn tool_version_checked(tool: &str, exe: &Path) -> Option<String> {
    if let Some(v) = tool_version(tool) {
        if let Some(clean) = sanitize_version(&v) {
            return Some(clean);
        }
    }
    // Some tools (notably cosign) use a `version` subcommand rather than --version.
    let res = run_with_timeout(exe, &["version"], VERSION_TIMEOUT, None).ok()?;
    if res.0 != 0 {
        return None;
    }
    let first = res.1.lines().next().unwrap_or("");
    sanitize_version(first)
}

fn version_suffix(tool: &str, exe: &Path) -> String {
    match tool_version_checked(tool, exe) {
        Some(v) => {
            let tool_version_prefix = format!("{tool} version ");
            let tool_prefix = format!("{tool} ");
            let display = v
                .strip_prefix(&tool_version_prefix)
                .or_else(|| v.strip_prefix(&tool_prefix))
                .unwrap_or(v.as_str());
            format!(" {display}")
        }
        None => String::new(),
    }
}

fn probe_tool_version(tool: &str) -> CapabilityStatus {
    let Some(exe) = find_tool(tool) else {
        return unknown_missing(tool);
    };
    match tool_version_checked(tool, &exe) {
        Some(version) => capability(
            tool,
            "supported",
            format!(
                "Found on PATH (version {version}); availability/version check only, full scan not run."
            ),
        ),
        None => capability(
            tool,
            "unknown",
            "Found on PATH but the version check failed; availability is UNKNOWN, not clean.",
        ),
    }
}

fn run_gitleaks(root: &Path) -> (Vec<Finding>, CapabilityStatus) {
    let Some(exe) = find_tool("gitleaks") else {
        return (Vec::new(), unknown_missing("gitleaks"));
    };
    let version = version_suffix("gitleaks", &exe);
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let (report_dir, report_path) = match create_private_report_path() {
        Ok(v) => v,
        Err(_) => {
            return (
                Vec::new(),
                capability(
                    "gitleaks",
                    "unknown",
                    format!(
                        "gitleaks{version} could not create a private temp report location; external check result is UNKNOWN, not clean."
                    ),
                ),
            );
        }
    };
    let report_arg = report_path.to_string_lossy().into_owned();
    let root_arg = canonical_root.to_string_lossy().into_owned();
    let args = [
        "detect",
        "--no-git",
        "--redact",
        "--source",
        root_arg.as_str(),
        "--report-format",
        "json",
        "--report-path",
        report_arg.as_str(),
    ];
    let run = run_with_timeout(&exe, &args, GITLEAKS_TIMEOUT, None);
    // Always remove the temp report file after reading (or after failure).
    let parsed = match &run {
        Ok(_) => read_gitleaks_report(&report_path, root),
        Err(_) => Err("gitleaks did not complete".to_string()),
    };
    let _ = fs::remove_dir_all(&report_dir);

    match run {
        Err(err) => {
            let reason = if err.starts_with("timeout") {
                format!(
                    "timed out after {}s",
                    GITLEAKS_TIMEOUT.as_secs()
                )
            } else {
                "could not be started or exited abnormally".to_string()
            };
            (
                Vec::new(),
                capability(
                    "gitleaks",
                    "unknown",
                    format!(
                        "gitleaks{version} execution failed ({reason}); external check result is UNKNOWN, not clean."
                    ),
                ),
            )
        }
        Ok((0, _, _)) => match parsed {
            Ok(findings) => {
                let n = findings.len();
                let detail = if n == 0 {
                    format!(
                        "Executed (gitleaks{version}): exit code 0, no leaks reported (0 findings)."
                    )
                } else {
                    format!(
                        "Executed (gitleaks{version}): exit code 0 but report contained {n} finding(s)."
                    )
                };
                (findings, capability("gitleaks", "supported", detail))
            }
            Err(_) => (
                Vec::new(),
                capability(
                    "gitleaks",
                    "unknown",
                    format!(
                        "gitleaks{version} exited 0 but its JSON report could not be read; result is UNKNOWN, not clean."
                    ),
                ),
            ),
        },
        Ok((1, _, _)) => match parsed {
            Ok(findings) if !findings.is_empty() => {
                let n = findings.len();
                let detail = format!(
                    "Executed (gitleaks{version}): {n} finding(s) reported (exit code 1 = leaks found)."
                );
                (findings, capability("gitleaks", "supported", detail))
            }
            Ok(_) => (
                Vec::new(),
                capability(
                    "gitleaks",
                    "unknown",
                    format!(
                        "gitleaks{version} reported leaks (exit code 1) but its JSON report contained no findings; result is UNKNOWN, not clean."
                    ),
                ),
            ),
            Err(_) => (
                Vec::new(),
                capability(
                    "gitleaks",
                    "unknown",
                    format!(
                        "gitleaks{version} reported leaks (exit code 1) but its JSON report could not be read or parsed; result is UNKNOWN, not clean."
                    ),
                ),
            ),
        },
        Ok((code, _, _)) => (
            Vec::new(),
            capability(
                "gitleaks",
                "unknown",
                format!(
                    "gitleaks{version} execution failed with exit code {code}; external check result is UNKNOWN, not clean."
                ),
            ),
        ),
    }
}

#[derive(Debug)]
struct SyftSbomSummary {
    component_count: usize,
    spec_version: String,
}

/// Strictly validate a Syft CycloneDX JSON SBOM and summarize it. The SBOM is not
/// embedded in the scan report; only the bounded component count/spec version
/// are used in the capability detail.
fn is_valid_spec_version(v: &str) -> bool {
    if v.is_empty() || v.len() > 16 {
        return false;
    }
    let mut parts = 0usize;
    for part in v.split('.') {
        if part.is_empty() || part.len() > 3 || !part.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        parts += 1;
    }
    (2..=3).contains(&parts)
}

fn parse_syft_sbom(json: &str) -> Result<SyftSbomSummary, String> {
    let text = json.trim_start_matches('\u{feff}').trim_start();
    let value = parse_unique_json(text).map_err(|e| format!("invalid CycloneDX JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "CycloneDX JSON root must be an object".to_string())?;
    let bom_format = obj
        .get("bomFormat")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing string bomFormat".to_string())?;
    if bom_format != "CycloneDX" {
        return Err("unsupported bomFormat (expected CycloneDX)".to_string());
    }
    let spec_version = obj
        .get("specVersion")
        .and_then(|v| v.as_str())
        .filter(|v| is_valid_spec_version(v))
        .ok_or_else(|| "missing or invalid specVersion".to_string())?;
    let components = match obj.get("components") {
        None => &[][..],
        Some(v) => v
            .as_array()
            .map(|a| a.as_slice())
            .ok_or_else(|| "components must be an array".to_string())?,
    };
    if components.len() > MAX_SYFT_COMPONENTS {
        return Err(format!(
            "SBOM lists more than {MAX_SYFT_COMPONENTS} components"
        ));
    }
    if components.iter().any(|c| !c.is_object()) {
        return Err("components must contain JSON objects".to_string());
    }
    Ok(SyftSbomSummary {
        component_count: components.len(),
        spec_version: spec_version.to_string(),
    })
}

fn syft_output_result(
    stdout: &str,
    version: &str,
) -> (CapabilityStatus, Option<ExternalSbomSummary>) {
    let bytes = stdout.len();
    match parse_syft_sbom(stdout) {
        Ok(sbom) => {
            let cap = capability(
                "syft",
                "supported",
                format!(
                    "Executed (syft{version}): CycloneDX JSON SBOM validated ({bytes} bytes, {} component(s), spec {}); SBOM is not embedded in the scan report.",
                    sbom.component_count, sbom.spec_version
                ),
            );
            let summary = ExternalSbomSummary {
                tool: "syft".into(),
                spec_version: sbom.spec_version,
                component_count: sbom.component_count,
            };
            (cap, Some(summary))
        }
        Err(_) => (
            capability(
                "syft",
                "unknown",
                format!(
                    "syft{version} ran but did not return valid CycloneDX JSON ({bytes} bytes); result is UNKNOWN, not clean."
                ),
            ),
            None,
        ),
    }
}

fn run_syft(root: &Path) -> (CapabilityStatus, Option<ExternalSbomSummary>) {
    let Some(exe) = find_tool("syft") else {
        return (unknown_missing("syft"), None);
    };
    let version = version_suffix("syft", &exe);
    // Canonicalize the root so a relative path beginning with '-' can never be parsed as a flag.
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let root_arg = canonical_root.to_string_lossy().into_owned();
    let args = [root_arg.as_str(), "-o", "cyclonedx-json"];
    match run_with_timeout(&exe, &args, SYFT_TIMEOUT, None) {
        Ok((0, stdout, _)) => syft_output_result(&stdout, &version),
        Ok((code, _, _)) => (
            capability(
                "syft",
                "unknown",
                format!(
                    "syft{version} execution failed with exit code {code}; SBOM check result is UNKNOWN, not clean."
                ),
            ),
            None,
        ),
        Err(err) => {
            let reason = if err.starts_with("timeout") {
                format!("timed out after {}s", SYFT_TIMEOUT.as_secs())
            } else {
                "could not be started or exited abnormally".to_string()
            };
            (
                capability(
                    "syft",
                    "unknown",
                    format!(
                        "syft{version} execution failed ({reason}); SBOM check result is UNKNOWN, not clean."
                    ),
                ),
                None,
            )
        }
    }
}

fn read_gitleaks_report(path: &Path, root: &Path) -> Result<Vec<Finding>, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "report file missing".to_string())?;
    if is_link_or_reparse(&meta) || !meta.is_file() {
        return Err("report path is not a regular file".to_string());
    }
    if meta.len() > MAX_GITLEAKS_REPORT_BYTES {
        return Err("report file exceeds size limit".to_string());
    }
    let file = fs::File::open(path).map_err(|_| "report file unreadable".to_string())?;
    let mut bytes = Vec::new();
    file.take(MAX_GITLEAKS_REPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "report file unreadable".to_string())?;
    if bytes.len() as u64 > MAX_GITLEAKS_REPORT_BYTES {
        return Err("report file exceeds size limit".to_string());
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| "report file is not valid UTF-8".to_string())?;
    parse_gitleaks_findings(text, root)
}

/// Parse a gitleaks JSON report into NREA findings. Only RuleID, File,
/// StartLine and a redacted Description are used; Match/Secret values are
/// never copied into the finding.
pub fn parse_gitleaks_findings(json: &str, root: &Path) -> Result<Vec<Finding>, String> {
    let text = json.trim_start_matches('\u{feff}');
    let value =
        parse_unique_json(text).map_err(|e| format!("invalid gitleaks JSON report: {e}"))?;
    let raw: Vec<GitleaksRawFinding> =
        serde_json::from_value(value).map_err(|_| "invalid gitleaks JSON report".to_string())?;
    let mut findings = Vec::with_capacity(raw.len());
    for item in raw {
        findings.push(gitleaks_raw_to_finding(item, root));
    }
    Ok(findings)
}

fn gitleaks_raw_to_finding(item: GitleaksRawFinding, root: &Path) -> Finding {
    let rule = sanitize_rule_id(&item.rule_id);
    let rule_lower = rule.to_ascii_lowercase();
    let severity = if rule_lower.contains("private-key")
        || rule_lower.contains("private_key")
        || rule_lower.contains("privatekey")
    {
        Severity::Critical
    } else {
        Severity::High
    };
    let path = relative_finding_path(&item.file, root);
    let line = item.start_line;
    let description = redact_description(
        &item.description,
        &[item.matched.as_str(), item.secret.as_str()],
    );
    let evidence = redact_sensitive(
        &format!(
            "External gitleaks rule '{rule}' matched at line {line}. Description (redacted): {description}"
        ),
        &[item.matched.as_str(), item.secret.as_str()],
    );
    let id_rule = sanitize_id_part(&rule);
    Finding {
        id: format!("{GITLEAKS_RULE_ID}:{path}:{line}:{id_rule}"),
        rule_id: GITLEAKS_RULE_ID.into(),
        title: format!("External gitleaks detected a possible secret ({rule})"),
        severity,
        category: "secret-exposure".into(),
        path,
        origin: GITLEAKS_ORIGIN.into(),
        evidence,
        remediation: GITLEAKS_REMEDIATION.into(),
    }
}

fn sanitize_rule_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_RULE_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unknown-rule".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_id_part(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .take(MAX_RULE_CHARS)
        .collect()
}

fn redact_description(desc: &str, sensitive: &[&str]) -> String {
    let mut out = desc.to_string();
    for s in sensitive {
        let trimmed = s.trim();
        if trimmed.len() >= 4 && trimmed != "REDACTED" {
            out = out.replace(trimmed, "[redacted]");
        }
    }
    let cleaned: String = out
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DESCRIPTION_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "no description provided".to_string()
    } else {
        trimmed.to_string()
    }
}

fn redact_sensitive(text: &str, sensitive: &[&str]) -> String {
    let mut out = text.to_string();
    for s in sensitive {
        let trimmed = s.trim();
        if trimmed.len() >= 3 && trimmed != "REDACTED" {
            out = out.replace(trimmed, "[redacted]");
        }
    }
    out
}

fn normalize_slashes(s: &str) -> String {
    s.replace('\\', "/")
}

fn is_absolute_like(s: &str) -> bool {
    if s.starts_with('/') {
        return true;
    }
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn normalize_relative_path(raw: &str) -> String {
    let cleaned = normalize_slashes(raw.trim());
    let segments: Vec<&str> = cleaned
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    // Untrusted tool output must not inject parent traversal segments into reports.
    if segments.contains(&"..") {
        return segments
            .iter()
            .rev()
            .find(|s| **s != "..")
            .copied()
            .unwrap_or("unknown")
            .to_string();
    }
    segments.join("/")
}

fn strip_root_prefix(raw: &str, root: &Path) -> Option<String> {
    let raw_path = Path::new(raw);
    let mut bases: Vec<PathBuf> = vec![root.to_path_buf()];
    if let Ok(canon) = root.canonicalize() {
        if !bases.contains(&canon) {
            bases.push(canon);
        }
    }
    let safe_rel = |rel: String| -> Option<String> {
        let cleaned = normalize_relative_path(&rel);
        if cleaned.is_empty() || cleaned == "unknown" || is_absolute_like(&cleaned) {
            None
        } else {
            Some(cleaned)
        }
    };
    if let Ok(canon_file) = raw_path.canonicalize() {
        for base in &bases {
            if let Ok(stripped) = canon_file.strip_prefix(base) {
                let rel = normalize_slashes(&stripped.to_string_lossy());
                if let Some(safe) = safe_rel(rel) {
                    return Some(safe);
                }
            }
        }
    }
    for base in &bases {
        if let Ok(stripped) = raw_path.strip_prefix(base) {
            let rel = normalize_slashes(&stripped.to_string_lossy());
            if let Some(safe) = safe_rel(rel) {
                return Some(safe);
            }
        }
    }
    // Case-insensitive string-prefix fallback (Windows drive letters may differ in case).
    let raw_norm = normalize_slashes(raw.trim());
    for base in &bases {
        let base_norm = normalize_slashes(&base.to_string_lossy());
        let base_trim = base_norm.trim_end_matches('/');
        if raw_norm.len() > base_trim.len() {
            if let Some(prefix) = raw_norm.get(..base_trim.len()) {
                if prefix.eq_ignore_ascii_case(base_trim) {
                    let rest = raw_norm[base_trim.len()..].trim_start_matches('/');
                    if let Some(safe) = safe_rel(rest.to_string()) {
                        return Some(safe);
                    }
                }
            }
        }
    }
    None
}

/// Convert a gitleaks `File` value into a relative path that never exposes an
/// absolute personal path in the scan report.
fn safe_basename(raw: &str) -> String {
    let normalized = normalize_slashes(raw.trim());
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .collect();
    segments
        .last()
        .map(|s| s.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn relative_finding_path(raw: &str, root: &Path) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "<unknown>".to_string();
    }
    let raw_path = Path::new(trimmed);
    if !raw_path.is_absolute() {
        let rel = normalize_relative_path(trimmed);
        if !rel.is_empty() && !is_absolute_like(&rel) {
            return rel;
        }
    }
    if let Some(rel) = strip_root_prefix(trimmed, root) {
        return rel;
    }
    // Never emit an absolute path: fall back to the final path segment (cross-platform).
    let base = safe_basename(trimmed);
    if base == "unknown" {
        "<redacted-path>".to_string()
    } else {
        base
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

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
                "nrea-scan-ext-{}-{}-{}",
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

    #[test]
    fn parse_gitleaks_findings_maps_fields_and_redacts() {
        let root = Path::new("C:/work/release");
        let secret = ["AKIAEXAMPLE", "VALUE123456"].concat();
        let payload = serde_json::json!([
            {
                "RuleID": "aws-access-token",
                "Description": "Identified a pattern that may indicate AWS credentials.",
                "StartLine": 12,
                "Match": format!("aws_access_key_id = {secret}"),
                "Secret": secret,
                "File": "C:/work/release/config/app.env"
            },
            {
                "RuleID": "private-key",
                "Description": format!("Private key block containing {secret}"),
                "StartLine": 3,
                "Match": secret,
                "Secret": secret,
                "File": "keys/server.pem"
            },
            {
                "RuleID": "generic-api-key",
                "Description": "Generic secret",
                "StartLine": 1,
                "Match": "REDACTED",
                "Secret": "REDACTED",
                "File": "D:/Users/someone/Desktop/other.txt"
            }
        ]);
        let findings = parse_gitleaks_findings(&payload.to_string(), root).unwrap();
        assert_eq!(findings.len(), 3);

        let aws = &findings[0];
        assert_eq!(aws.rule_id, GITLEAKS_RULE_ID);
        assert_eq!(aws.severity, Severity::High);
        assert_eq!(aws.category, "secret-exposure");
        assert_eq!(aws.path, "config/app.env");
        assert_eq!(aws.origin, GITLEAKS_ORIGIN);
        assert!(aws.evidence.contains("aws-access-token"));
        assert!(aws.evidence.contains("line 12"));
        assert!(aws.remediation.contains("Remove/rotate secret"));
        assert!(!aws.evidence.contains(&secret));
        assert!(!aws.path.contains("C:"));
        assert!(aws.id.starts_with("NREA-EXT-GITLEAKS:config/app.env:12:"));

        let key = &findings[1];
        assert_eq!(key.severity, Severity::Critical);
        assert_eq!(key.path, "keys/server.pem");
        assert!(!key.evidence.contains(&secret));
        assert!(key.evidence.contains("[redacted]"));

        let outside = &findings[2];
        assert_eq!(outside.path, "other.txt");
        assert!(!outside.path.contains('/'));
        assert!(!outside.path.contains(':'));
    }

    #[test]
    fn parse_gitleaks_rejects_invalid_json() {
        let root = Path::new("release");
        assert!(parse_gitleaks_findings("not json", root).is_err());
        assert!(parse_gitleaks_findings("{}", root).is_err());
        assert!(parse_gitleaks_findings("[]", root).unwrap().is_empty());
        let dup_err = parse_gitleaks_findings(r#"[{"RuleID":"a","RuleID":"b","File":"x"}]"#, root)
            .unwrap_err();
        assert!(dup_err.contains("duplicate JSON object key"), "{dup_err}");
    }

    #[test]
    fn read_gitleaks_report_rejects_invalid_utf8_and_duplicate_keys() {
        let tmp = TempDir::new("gitleaks-strict");
        let root = Path::new("release");
        let bad = tmp.path.join("bad.json");
        fs::write(&bad, b"[{\"RuleID\":\"a\",\"File\":\"\xff\"}]").unwrap();
        let err = read_gitleaks_report(&bad, root).unwrap_err();
        assert!(err.contains("not valid UTF-8"), "{err}");
        let dup = tmp.path.join("dup.json");
        fs::write(&dup, br#"[{"RuleID":"a","RuleID":"b","File":"x"}]"#).unwrap();
        let err = read_gitleaks_report(&dup, root).unwrap_err();
        assert!(err.contains("duplicate JSON object key"), "{err}");
    }

    #[test]
    fn parse_syft_sbom_validates_cyclonedx_and_bounds_components() {
        let ok = parse_syft_sbom(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a"},{"name":"b"}]}"#,
        )
        .unwrap();
        assert_eq!(ok.component_count, 2);
        assert_eq!(ok.spec_version, "1.5");
        let zero = parse_syft_sbom(r#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#).unwrap();
        assert_eq!(zero.component_count, 0);
        assert!(parse_syft_sbom(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","bomFormat":"CycloneDX"}"#
        )
        .unwrap_err()
        .contains("duplicate JSON object key"));
        assert!(parse_syft_sbom(r#"{"bomFormat":"SPDX","specVersion":"1.5"}"#).is_err());
        assert!(parse_syft_sbom(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":{}}"#
        )
        .is_err());
        assert!(parse_syft_sbom(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[1]}"#
        )
        .is_err());
        assert!(parse_syft_sbom(r#"{"bomFormat":"CycloneDX","specVersion":"1.5/evil"}"#).is_err());
        assert!(parse_syft_sbom(r#"{"bomFormat":"CycloneDX","specVersion":"..."}"#).is_err());
        assert!(parse_syft_sbom(r#"{"bomFormat":"CycloneDX","specVersion":"zzz"}"#).is_err());
        assert!(parse_syft_sbom(r#"{"bomFormat":"CycloneDX","specVersion":"1."}"#).is_err());
        assert!(parse_syft_sbom(r#"{"bomFormat":"CycloneDX","specVersion":"1"}"#).is_err());
        assert!(parse_syft_sbom(r#"{"bomFormat":"CycloneDX","specVersion":"1.5.0.0"}"#).is_err());
        assert!(parse_syft_sbom(r#"{"bomFormat":"CycloneDX","specVersion":"1111.5"}"#).is_err());
        assert!(
            parse_syft_sbom(r#"{"bomFormat":"CycloneDX","specVersion":"1.5"} trailing"#).is_err()
        );
        assert!(parse_syft_sbom(r#"[]"#).is_err());
        assert!(parse_syft_sbom(r#"{"specVersion":"1.5"}"#).is_err());
        assert!(parse_syft_sbom(r#"{"bomFormat":"CycloneDX"}"#).is_err());
        assert!(parse_syft_sbom(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"a":1,"a":2}}"#
        )
        .is_err());
        let bom_ok =
            parse_syft_sbom("\u{feff}{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\"}")
                .unwrap();
        assert_eq!(bom_ok.component_count, 0);
        let dotted_ok =
            parse_syft_sbom(r#"{"bomFormat":"CycloneDX","specVersion":"1.5.0"}"#).unwrap();
        assert_eq!(dotted_ok.spec_version, "1.5.0");
        let many = format!(
            "{{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[{}]}}",
            (0..=MAX_SYFT_COMPONENTS)
                .map(|_| "{}")
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(parse_syft_sbom(&many).unwrap_err().contains("components"));
    }

    #[test]
    fn syft_output_maps_to_capability_and_summary_only_when_valid() {
        let (cap, sbom) = syft_output_result(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a"},{"name":"b"}]}"#,
            " 1.0.0",
        );
        assert_eq!(cap.status, "supported");
        assert!(cap.detail.contains("2 component(s)"));
        assert!(cap.detail.contains("spec 1.5"));
        let summary = sbom.expect("valid SBOM summary");
        assert_eq!(summary.tool, "syft");
        assert_eq!(summary.spec_version, "1.5");
        assert_eq!(summary.component_count, 2);

        let (cap, sbom) =
            syft_output_result(r#"{"bomFormat":"CycloneDX","specVersion":"..."}"#, "");
        assert_eq!(cap.status, "unknown");
        assert!(cap.detail.contains("UNKNOWN, not clean"));
        assert!(sbom.is_none());

        let (cap, sbom) = syft_output_result("not json", "");
        assert_eq!(cap.status, "unknown");
        assert!(sbom.is_none());
    }

    #[test]
    fn disabled_adapters_are_skipped_not_clean() {
        let outcome = run_external_adapters(Path::new("."), false);
        assert!(outcome.findings.is_empty());
        assert!(outcome.sbom.is_none());
        assert_eq!(outcome.capabilities.len(), 5);
        for cap in &outcome.capabilities {
            assert_eq!(cap.status, "skipped");
            assert!(cap.detail.contains("SKIPPED, not clean"));
        }
    }

    #[test]
    fn gitleaks_adapter_detects_runtime_secret_and_redacts_evidence() {
        if find_tool("gitleaks").is_none() {
            eprintln!("gitleaks not on PATH; skipping live adapter test");
            return;
        }
        let dir = TempDir::new("gitleaks");
        // Build the synthetic credential at runtime so no literal key is committed.
        let key = format!("{}{}{}", "AK", "IA", "ABCDEFGHIJKLMNOP");
        let content = format!("aws_access_key_id = {key}\n");
        let secret_path = dir.path.join("config").join("secret.txt");
        fs::create_dir_all(secret_path.parent().unwrap()).unwrap();
        let mut f = fs::File::create(&secret_path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        drop(f);

        let outcome = run_external_adapters(&dir.path, true);
        let cap = outcome
            .capabilities
            .iter()
            .find(|c| c.id == "external-gitleaks")
            .expect("gitleaks capability present");
        assert_eq!(cap.status, "supported", "detail: {}", cap.detail);
        assert!(
            cap.detail.contains("finding"),
            "expected finding count in detail: {}",
            cap.detail
        );
        assert!(
            !cap.detail.contains(&dir.path.to_string_lossy().to_string()),
            "capability detail leaked absolute path: {}",
            cap.detail
        );

        assert!(
            !outcome.findings.is_empty(),
            "expected gitleaks to detect runtime secret"
        );
        for finding in &outcome.findings {
            assert_eq!(finding.rule_id, GITLEAKS_RULE_ID);
            assert_eq!(finding.origin, GITLEAKS_ORIGIN);
            assert_eq!(finding.category, "secret-exposure");
            assert_eq!(finding.path, "config/secret.txt");
            assert!(!finding.evidence.contains(&key));
            assert!(!finding.evidence.contains("ABCDEFGHIJKLMNOP"));
            assert!(!finding.path.contains(':'));
            assert!(!finding.path.starts_with('/'));
        }
    }

    #[test]
    fn scan_directory_includes_external_gitleaks_findings() {
        if find_tool("gitleaks").is_none() {
            eprintln!("gitleaks not on PATH; skipping scan_directory live adapter test");
            return;
        }
        let dir = TempDir::new("scan");
        let key = format!("{}{}{}", "AK", "IA", "QRSTUVWXYZ012345");
        fs::write(dir.path.join("credentials.txt"), format!("key = {key}\n")).unwrap();

        let policy = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Audit);
        let report = crate::scan::scan_directory(&dir.path, &policy).unwrap();
        assert!(report.findings.iter().any(|f| {
            f.rule_id == GITLEAKS_RULE_ID
                && f.origin == GITLEAKS_ORIGIN
                && f.path == "credentials.txt"
        }));
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains(&key));
        assert!(!serialized.contains(&dir.path.to_string_lossy().to_string()));
        let cap = report
            .capabilities
            .iter()
            .find(|c| c.id == "external-gitleaks")
            .unwrap();
        assert_eq!(cap.status, "supported");
        assert!(report.summary.total >= 1);
    }

    #[test]
    fn sanitize_version_rejects_paths_and_traversal() {
        assert!(sanitize_version("/home/alice/secret/osv-scanner").is_none());
        assert!(sanitize_version("osv-scanner version /home/alice/secret/osv-scanner").is_none());
        assert!(sanitize_version("tool ../bin/x").is_none());
        assert_eq!(
            sanitize_version("gitleaks 8.30.1").as_deref(),
            Some("gitleaks 8.30.1")
        );
    }

    #[test]
    fn relative_path_normalization_rejects_parent_traversal() {
        assert_eq!(normalize_relative_path("../../etc/passwd"), "passwd");
        assert_eq!(
            normalize_relative_path("a/../../b/secret.txt"),
            "secret.txt"
        );
        assert_eq!(normalize_relative_path("./src/app.js"), "src/app.js");
        assert_eq!(
            normalize_relative_path("/abs/path/file.txt"),
            "abs/path/file.txt"
        );
        assert_eq!(normalize_relative_path(".."), "unknown");
    }
}
