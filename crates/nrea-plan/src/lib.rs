//! Deterministic, read-only protection planner for NREA.
//!
//! `nrea-plan` turns an existing scan report JSON, a planning policy profile, and an optional
//! platform hint into a structured, reproducible protection plan. It is pure Rust: it performs no
//! network access, spawns no processes, and never modifies files or artifacts. Actions in the plan
//! are advisory recommendations with safe placeholder commands; nothing is executed automatically.

mod platform;

pub use platform::{detect_platform, parse_platform_hint, Platform};

use nrea_core::model::Severity;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

pub const PLAN_SCHEMA_VERSION: &str = "1.0";
/// Hard input bound for the planner (bytes).
pub const MAX_PLAN_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Hard bound on findings accepted from a single report.
pub const MAX_FINDINGS: usize = 20_000;
/// Hard bound on asset paths accepted from a single report.
pub const MAX_ASSETS: usize = 50_000;
const MAX_TARGETS_PER_ACTION: usize = 200;
const MAX_RULES_PER_ACTION: usize = 64;

const CATEGORIES: [&str; 9] = [
    "remove",
    "archive",
    "strip-debug",
    "harden",
    "build-config",
    "server-isolation",
    "verify",
    "benchmark",
    "manual-review",
];

fn category_order(cat: &str) -> usize {
    CATEGORIES.iter().position(|c| *c == cat).unwrap_or(99)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanPolicyProfile {
    Audit,
    Standard,
    Hardened,
    Custom,
}

impl PlanPolicyProfile {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "audit" => Ok(PlanPolicyProfile::Audit),
            "standard" => Ok(PlanPolicyProfile::Standard),
            "hardened" => Ok(PlanPolicyProfile::Hardened),
            "custom" => Ok(PlanPolicyProfile::Custom),
            other => Err(format!(
                "unknown plan policy profile '{other}' (expected audit, standard, hardened, custom)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PlanPolicyProfile::Audit => "audit",
            PlanPolicyProfile::Standard => "standard",
            PlanPolicyProfile::Hardened => "hardened",
            PlanPolicyProfile::Custom => "custom",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            PlanPolicyProfile::Audit => {
                "Report-only: exposure findings are prioritized for review; protect remove/archive/strip actions become manual-review and non-secret priorities shift down one level. Exposed secrets remain P0."
            }
            PlanPolicyProfile::Standard => {
                "Balanced: staged removal/archival with nrea protect, hardening guidance, server-side isolation, manifest verification, and functional benchmark."
            }
            PlanPolicyProfile::Hardened => {
                "Stronger: signed manifest and trusted-key verification are expected, protect/harden commands include --sign-key <signing-key.json>, and platform hardening guidance is prioritized one level higher."
            }
            PlanPolicyProfile::Custom => {
                "Custom: nrea plan uses standard planning semantics and records the profile; apply your own policy decisions outside the planner."
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PlanOptions {
    pub policy_profile: String,
    pub platform_hint: String,
}

impl PlanOptions {
    pub fn new(policy_profile: &str, platform_hint: &str) -> Self {
        PlanOptions {
            policy_profile: policy_profile.to_string(),
            platform_hint: platform_hint.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlannerInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanSource {
    pub root_label: String,
    pub report_schema_version: String,
    pub report_profile: String,
    pub report_generated_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanPolicyInfo {
    pub profile: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanPlatform {
    pub selected: String,
    pub detected: String,
    /// auto | explicit
    pub source: String,
    pub signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanSeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleCount {
    pub rule_id: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CategoryCount {
    pub category: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PriorityCounts {
    #[serde(rename = "P0")]
    pub p0: usize,
    #[serde(rename = "P1")]
    pub p1: usize,
    #[serde(rename = "P2")]
    pub p2: usize,
    #[serde(rename = "P3")]
    pub p3: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanSummary {
    /// critical | high | medium | low | info | none
    pub risk_level: String,
    pub findings_total: usize,
    pub findings_by_severity: PlanSeverityCounts,
    pub findings_by_rule: Vec<RuleCount>,
    pub actions_total: usize,
    pub actions_by_priority: PriorityCounts,
    pub actions_by_category: Vec<CategoryCount>,
    pub automated_actions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanAction {
    pub id: String,
    /// P0..P3
    pub priority: String,
    /// remove | archive | strip-debug | harden | build-config | server-isolation | verify | benchmark | manual-review
    pub category: String,
    pub title: String,
    pub targets: Vec<String>,
    pub rule_ids: Vec<String>,
    pub rationale: String,
    pub command: Option<String>,
    pub snippet: Option<String>,
    pub reversible: bool,
    pub automated_by_nrea: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanCapability {
    pub id: String,
    pub name: String,
    /// supported | experimental | planned | unsupported
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectionPlan {
    pub schema_version: String,
    /// SHA-256 of canonical plan inputs (sanitized root, report/policy profiles, platform,
    /// findings, assets, completeness flag). Excludes timestamps and tool versions.
    pub plan_id: String,
    pub planner: PlannerInfo,
    pub source: PlanSource,
    pub policy: PlanPolicyInfo,
    pub platform: PlanPlatform,
    pub summary: PlanSummary,
    pub actions: Vec<PlanAction>,
    pub capabilities: Vec<PlanCapability>,
    pub limitations: Vec<String>,
    pub next_commands: Vec<String>,
}

#[derive(Debug, Clone)]
struct InputFinding {
    rule_id: String,
    severity: Severity,
    category: String,
    path: String,
}

#[derive(Debug, Clone)]
struct InputReport {
    root_label: String,
    report_profile: String,
    generated_utc: Option<String>,
    findings: Vec<InputFinding>,
    assets: Vec<String>,
    complete: Option<bool>,
    summary_note: Option<String>,
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Parse and plan from a scan report JSON string.
pub fn plan_from_json_str(input: &str, options: &PlanOptions) -> Result<ProtectionPlan, String> {
    if input.len() > MAX_PLAN_INPUT_BYTES {
        return Err(format!(
            "scan report exceeds the planner size limit ({MAX_PLAN_INPUT_BYTES} bytes)"
        ));
    }
    let value: Value = nrea_core::json::parse_unique_json(input)
        .map_err(|e| format!("invalid scan report JSON: {e}"))?;
    plan_from_value(&value, options)
}

/// Plan from an already-parsed scan report JSON value.
pub fn plan_from_value(value: &Value, options: &PlanOptions) -> Result<ProtectionPlan, String> {
    let policy = PlanPolicyProfile::parse(&options.policy_profile)?;
    let explicit_platform = parse_platform_hint(&options.platform_hint)?;
    let report = parse_report(value)?;

    let detection_input: Vec<(String, String)> = report
        .findings
        .iter()
        .map(|f| (f.rule_id.clone(), f.path.clone()))
        .collect();
    let (detected, signals) = detect_platform(&report.root_label, &detection_input, &report.assets);
    let selected = explicit_platform.unwrap_or(detected);
    let platform_source = if explicit_platform.is_some() {
        "explicit"
    } else {
        "auto"
    };

    let plan_id = compute_plan_id(&report, policy, selected, detected, platform_source);
    let risk_level = risk_level(&report.findings).to_string();

    let all_rule_ids: Vec<String> = {
        let set: BTreeSet<String> = report.findings.iter().map(|f| f.rule_id.clone()).collect();
        set.into_iter().collect()
    };
    let code_rule_ids: Vec<String> = {
        let set: BTreeSet<String> = report
            .findings
            .iter()
            .filter(|f| is_code_exposure(f))
            .map(|f| f.rule_id.clone())
            .collect();
        set.into_iter().collect()
    };
    let runtime_js = runtime_js_targets(&report);
    let runtime_dotnet = runtime_dotnet_targets(&report);
    let finding_paths: Vec<String> = {
        let set: BTreeSet<String> = report.findings.iter().map(|f| f.path.clone()).collect();
        set.into_iter().collect()
    };

    let mut drafts: Vec<DraftAction> = Vec::new();
    let mut secret_rule_ids: BTreeSet<String> = BTreeSet::new();

    for finding in &report.findings {
        if is_secret_finding(finding) {
            secret_rule_ids.insert(finding.rule_id.clone());
        }
        let draft = map_finding(finding, policy);
        drafts.push(draft);
    }

    let has_exposure = report.findings.iter().any(|f| {
        f.rule_id != "NREA-INT-001"
            && f.category != "integrity-missing"
            && f.rule_id != "NREA-ARCHA-006"
            && f.category != "server-authority-evidence"
    });
    if has_exposure && selected != Platform::Generic {
        let ctx = PlanContext {
            platform: selected,
            policy,
            risk_level: &risk_level,
            all_rule_ids: &all_rule_ids,
            code_rule_ids: &code_rule_ids,
            runtime_js: &runtime_js,
            runtime_dotnet: &runtime_dotnet,
            finding_paths: &finding_paths,
        };
        add_platform_actions(&ctx, &mut drafts);
    }

    if !secret_rule_ids.is_empty() {
        let p = policy_bump(1, policy);
        let mut d = DraftAction::new(
            p,
            "server-isolation",
            "Move secrets out of the client and rotate exposed values",
            "Remove secret values from client artifacts, inject secrets server-side at runtime, and rotate every exposed credential. nrea protect can remove files from a staged copy but cannot revoke a leaked secret.",
        )
        .reversible(false)
        .automated(false);
        for r in secret_rule_ids {
            d.rule_ids.insert(r);
        }
        for t in &finding_paths {
            if report
                .findings
                .iter()
                .any(|f| is_secret_finding(f) && &f.path == t && !is_in_archive(f))
            {
                d.targets.insert(t.clone());
            }
        }
        if d.targets.is_empty() {
            for r in &d.rule_ids {
                d.targets.insert(r.clone());
            }
        }
        drafts.push(d);
    }

    let asset_rule_ids: BTreeSet<String> = report
        .findings
        .iter()
        .filter(|f| is_asset_finding(f))
        .map(|f| f.rule_id.clone())
        .collect();
    if !asset_rule_ids.is_empty() {
        let mut d = DraftAction::new(
            policy_bump(2, policy),
            "build-config",
            "Encrypt private assets at rest with nrea assets and plan key rotation",
            "nrea assets provides AES-256-GCM chunked streaming encryption (keygen/encrypt/decrypt), keyring decryption (--keyring), and copy-then-swap re-encryption (rotate) without a plaintext temporary file. Keep keys private and outside the release, rebuild and verify the asset manifest after encrypting, and rotate keys on exposure or schedule. Encryption at rest does not protect assets decrypted at runtime, and rotation does not revoke the old key; keep authoritative logic and secrets server-side.",
        )
        .snippet(
            "nrea assets keygen --out <asset-key.json>\nnrea assets encrypt <private-asset> --output <private-asset.enc> --key-file <asset-key.json>\nnrea assets rotate <private-asset.enc> --output <private-asset.rotated.enc> --old-key-file <old-key.json> --new-key-file <new-key.json>\nnrea assets decrypt <private-asset.enc> --output <restored-asset> --keyring <asset-keyring-dir>\nnrea assets manifest <prepared-dir> --sign-key <signing-key.json>\nnrea assets verify <prepared-dir> --public-key <public-key.json> --require-signature --json <assets-verify.json>",
        )
        .reversible(true)
        .automated(false);
        for r in asset_rule_ids {
            d.rule_ids.insert(r);
        }
        for f in &report.findings {
            if is_asset_finding(f) {
                d.targets.insert(f.path.clone());
            }
        }
        if d.targets.is_empty() {
            for r in &d.rule_ids {
                d.targets.insert(r.clone());
            }
        }
        drafts.push(d);
    }

    // Baseline lifecycle actions: always verify and benchmark the staged output.
    let verify_priority = {
        let base = if matches!(risk_level.as_str(), "critical" | "high")
            || policy == PlanPolicyProfile::Hardened
        {
            1
        } else {
            2
        };
        adjust_priority(base, policy)
    };
    drafts.push(
        DraftAction::new(
            verify_priority,
            "verify",
            "Verify staged release manifest and signatures",
            "Verify file hashes, missing/unexpected files, and signature trust on the staged output after protection. Supply a trusted --public-key to establish signature trust; validity alone is not trust.",
        )
        .target("nrea-manifest.json")
        .command(verify_command(policy))
        .reversible(true)
        .automated(true),
    );

    let bench_priority = policy_bump(2, policy);
    drafts.push(
        DraftAction::new(
            bench_priority,
            "benchmark",
            "Measure functional compatibility and timing on the staged release",
            "Run a functional smoke test (for example a --self-test entry point) and measure size and timing on the staged output before shipping. Hardening and obfuscation can break runtime behavior.",
        )
        .target("<staged-dir>")
        .command(benchmark_command())
        .reversible(true)
        .automated(true),
    );

    let actions = finalize_actions(drafts);
    let summary = build_summary(&report.findings, &actions, &risk_level);
    let capabilities = build_capabilities(selected);
    let limitations = build_limitations(selected, policy, &report);
    let next_commands = build_next_commands(&actions, policy);

    Ok(ProtectionPlan {
        schema_version: PLAN_SCHEMA_VERSION.to_string(),
        plan_id,
        planner: PlannerInfo {
            name: "nrea-plan".into(),
            version: env!("CARGO_PKG_VERSION").into(),
        },
        source: PlanSource {
            root_label: report.root_label,
            report_schema_version: PLAN_SCHEMA_VERSION.into(),
            report_profile: report.report_profile,
            report_generated_utc: report.generated_utc,
        },
        policy: PlanPolicyInfo {
            profile: policy.as_str().into(),
            description: policy.description().into(),
        },
        platform: PlanPlatform {
            selected: selected.as_str().into(),
            detected: detected.as_str().into(),
            source: platform_source.into(),
            signals,
        },
        summary,
        actions,
        capabilities,
        limitations,
        next_commands,
    })
}

/// Render a deterministic Markdown representation of a plan.
pub fn render_markdown(plan: &ProtectionPlan) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# NREA protection plan");
    let _ = writeln!(out);
    let _ = writeln!(out, "- Plan ID: `{}`", plan.plan_id);
    let _ = writeln!(
        out,
        "- Source artifact: `{}` (scan report profile `{}`, schema `{}`)",
        md_code(&plan.source.root_label),
        md_code(&plan.source.report_profile),
        md_code(&plan.source.report_schema_version)
    );
    let _ = writeln!(
        out,
        "- Planning policy: `{}` — {}",
        md_code(&plan.policy.profile),
        plan.policy.description
    );
    let _ = writeln!(
        out,
        "- Platform: `{}` (detected `{}`, source `{}`; signals: {})",
        md_code(&plan.platform.selected),
        md_code(&plan.platform.detected),
        md_code(&plan.platform.source),
        plan.platform
            .signals
            .iter()
            .map(|s| format!("`{}`", md_code(s)))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(out, "- Risk level: **{}**", plan.summary.risk_level);
    let _ = writeln!(
        out,
        "- Planner: `{} {}` (advisory only; nothing is executed or modified)",
        md_code(&plan.planner.name),
        md_code(&plan.planner.version)
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Summary");
    let _ = writeln!(out);
    let s = &plan.summary;
    let _ = writeln!(
        out,
        "Findings: {} (critical {}, high {}, medium {}, low {}, info {})",
        s.findings_total,
        s.findings_by_severity.critical,
        s.findings_by_severity.high,
        s.findings_by_severity.medium,
        s.findings_by_severity.low,
        s.findings_by_severity.info
    );
    let _ = writeln!(
        out,
        "Actions: {} (P0 {}, P1 {}, P2 {}, P3 {}; automated by NREA: {})",
        s.actions_total,
        s.actions_by_priority.p0,
        s.actions_by_priority.p1,
        s.actions_by_priority.p2,
        s.actions_by_priority.p3,
        s.automated_actions
    );
    let _ = writeln!(out);
    if !s.findings_by_rule.is_empty() {
        let _ = writeln!(out, "### Findings by rule");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Rule | Count |");
        let _ = writeln!(out, "| --- | ---: |");
        for r in &s.findings_by_rule {
            let _ = writeln!(out, "| `{}` | {} |", md_cell(&r.rule_id), r.count);
        }
        let _ = writeln!(out);
    }
    if !s.actions_by_category.is_empty() {
        let _ = writeln!(out, "### Actions by category");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Category | Count |");
        let _ = writeln!(out, "| --- | ---: |");
        for c in &s.actions_by_category {
            let _ = writeln!(out, "| `{}` | {} |", md_cell(&c.category), c.count);
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Actions");
    let _ = writeln!(out);
    if plan.actions.is_empty() {
        let _ = writeln!(out, "No actions.");
        let _ = writeln!(out);
    }
    for a in &plan.actions {
        let _ = writeln!(
            out,
            "### {} — {} — {} (`{}`)",
            a.priority,
            md_inline(&a.category),
            md_inline(&a.title),
            a.id
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "- Targets: {}",
            if a.targets.is_empty() {
                "(none)".to_string()
            } else {
                a.targets
                    .iter()
                    .map(|t| format!("`{}`", md_code(t)))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
        let _ = writeln!(
            out,
            "- Rules: {}",
            if a.rule_ids.is_empty() {
                "(none)".to_string()
            } else {
                a.rule_ids
                    .iter()
                    .map(|r| format!("`{}`", md_code(r)))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
        let _ = writeln!(
            out,
            "- Reversible: {}; automated by NREA: {}",
            yes_no(a.reversible),
            yes_no(a.automated_by_nrea)
        );
        let _ = writeln!(out, "- Rationale: {}", a.rationale);
        if let Some(cmd) = &a.command {
            let _ = writeln!(out, "- Command: `{}`", md_code(cmd));
        }
        if let Some(snippet) = &a.snippet {
            let _ = writeln!(out, "- Snippet:");
            let _ = writeln!(out);
            let _ = writeln!(out, "```text");
            let _ = writeln!(out, "{}", snippet);
            let _ = writeln!(out, "```");
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Capabilities");
    let _ = writeln!(out);
    for c in &plan.capabilities {
        let _ = writeln!(
            out,
            "- **{}** (`{}`): {}",
            md_inline(&c.name),
            c.status,
            c.detail
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Limitations");
    let _ = writeln!(out);
    for l in &plan.limitations {
        let _ = writeln!(out, "- {l}");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Next commands");
    let _ = writeln!(out);
    if plan.next_commands.is_empty() {
        let _ = writeln!(out, "None.");
    } else {
        for (i, cmd) in plan.next_commands.iter().enumerate() {
            let _ = writeln!(out, "{}. `{}`", i + 1, md_code(cmd));
        }
    }
    out
}

fn yes_no(v: bool) -> &'static str {
    if v {
        "yes"
    } else {
        "no"
    }
}

fn md_code(s: &str) -> String {
    s.replace('`', "'").replace(['\n', '\r'], " ")
}

fn md_cell(s: &str) -> String {
    md_code(s).replace('|', "\\|")
}

fn md_inline(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}

// ---------------------------------------------------------------------------
// Input parsing and sanitization
// ---------------------------------------------------------------------------

fn parse_report(value: &Value) -> Result<InputReport, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "scan report must be a JSON object".to_string())?;

    let schema_version = obj
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or_else(|| "scan report missing required string field 'schema_version'".to_string())?;
    if schema_version != PLAN_SCHEMA_VERSION {
        return Err(format!(
            "unsupported scan report schema_version '{schema_version}' (expected '{PLAN_SCHEMA_VERSION}')"
        ));
    }

    let root_raw = obj
        .get("root_label")
        .and_then(Value::as_str)
        .ok_or_else(|| "scan report missing required string field 'root_label'".to_string())?;
    if root_raw.trim().is_empty() {
        return Err("scan report field 'root_label' must not be empty".into());
    }
    let root_label = sanitize_label(root_raw);

    let report_profile = match obj.get("profile") {
        Some(Value::String(s)) => sanitize_profile(s),
        Some(_) => return Err("scan report field 'profile' must be a string".into()),
        None => "unknown".into(),
    };
    let generated_utc = match obj.get("generated_utc") {
        Some(Value::String(s)) => sanitize_timestamp(s),
        Some(_) => return Err("scan report field 'generated_utc' must be a string".into()),
        None => None,
    };

    let findings_value = obj
        .get("findings")
        .ok_or_else(|| "scan report missing required array field 'findings'".to_string())?;
    let findings_array = findings_value
        .as_array()
        .ok_or_else(|| "scan report field 'findings' must be an array".to_string())?;
    if findings_array.len() > MAX_FINDINGS {
        return Err(format!(
            "scan report exceeds planner limits ({} findings > max {MAX_FINDINGS})",
            findings_array.len()
        ));
    }
    let mut findings = Vec::with_capacity(findings_array.len());
    for (i, f) in findings_array.iter().enumerate() {
        let fo = f
            .as_object()
            .ok_or_else(|| format!("scan report findings[{i}] must be an object"))?;
        let rule_raw = fo
            .get("rule_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("scan report findings[{i}] missing string field 'rule_id'"))?;
        let rule_id = sanitize_rule_id(rule_raw);
        let sev_raw = fo
            .get("severity")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("scan report findings[{i}] missing string field 'severity'"))?;
        let severity = sev_raw
            .parse::<Severity>()
            .map_err(|e| format!("scan report findings[{i}] invalid severity: {e}"))?;
        let category_raw = fo
            .get("category")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("scan report findings[{i}] missing string field 'category'"))?;
        let category = sanitize_category(category_raw);
        let path_raw = fo
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("scan report findings[{i}] missing string field 'path'"))?;
        let path = sanitize_path(path_raw);
        findings.push(InputFinding {
            rule_id,
            severity,
            category,
            path,
        });
    }

    let assets = match obj.get("assets") {
        Some(Value::Array(arr)) => {
            if arr.len() > MAX_ASSETS {
                return Err(format!(
                    "scan report exceeds planner limits ({} assets > max {MAX_ASSETS})",
                    arr.len()
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for (i, a) in arr.iter().enumerate() {
                let ao = a
                    .as_object()
                    .ok_or_else(|| format!("scan report assets[{i}] must be an object"))?;
                let p = ao.get("path").and_then(Value::as_str).ok_or_else(|| {
                    format!("scan report assets[{i}] missing string field 'path'")
                })?;
                out.push(sanitize_path(p));
            }
            out
        }
        Some(_) => return Err("scan report field 'assets' must be an array".into()),
        None => Vec::new(),
    };

    let complete = match obj.get("completeness") {
        Some(Value::Object(c)) => match c.get("complete") {
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => {
                return Err("scan report field 'completeness.complete' must be a boolean".into())
            }
            None => None,
        },
        Some(_) => return Err("scan report field 'completeness' must be an object".into()),
        None => None,
    };

    let summary_note = check_summary(obj.get("summary"), &findings)?;

    Ok(InputReport {
        root_label,
        report_profile,
        generated_utc,
        findings,
        assets,
        complete,
        summary_note,
    })
}

fn check_summary(
    summary: Option<&Value>,
    findings: &[InputFinding],
) -> Result<Option<String>, String> {
    let Some(sv) = summary else {
        return Ok(None);
    };
    let so = sv
        .as_object()
        .ok_or_else(|| "scan report field 'summary' must be an object".to_string())?;
    let computed = severity_counts(findings);
    let mut mismatch = false;
    let fields: [(&str, usize); 6] = [
        ("critical", computed.critical),
        ("high", computed.high),
        ("medium", computed.medium),
        ("low", computed.low),
        ("info", computed.info),
        ("total", computed.total),
    ];
    for (name, actual) in fields {
        if let Some(v) = so.get(name) {
            let declared = v.as_u64().ok_or_else(|| {
                format!("scan report field 'summary.{name}' must be a non-negative integer")
            })?;
            if declared as usize != actual {
                mismatch = true;
            }
        }
    }
    if mismatch {
        Ok(Some(
            "Input report summary counts did not match its findings array; plan counts are computed from findings."
                .into(),
        ))
    } else {
        Ok(None)
    }
}

fn severity_counts(findings: &[InputFinding]) -> PlanSeverityCounts {
    let mut c = PlanSeverityCounts {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
        total: 0,
    };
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

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

fn looks_secret_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    const MARKERS: [&str; 20] = [
        "akia",
        "asia",
        "sk_live_",
        "rk_live_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "aiza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "-----begin",
        "bearer",
        "fw_",
        "sk-ant-",
        "sk-proj-",
    ];
    if MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    const ASSIGN_MARKERS: [&str; 10] = [
        "password=",
        "passwd=",
        "secret=",
        "api_key=",
        "apikey=",
        "api-key=",
        "token=",
        "auth_token=",
        "access_token=",
        "client_secret=",
    ];
    ASSIGN_MARKERS.iter().any(|m| lower.contains(m))
}

fn scrub_tokens(text: &str) -> String {
    text.split_whitespace()
        .map(|t| {
            if looks_secret_token(t) {
                "[redacted]".to_string()
            } else {
                t.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn sanitize_component(component: &str) -> String {
    component
        .chars()
        .filter(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '.' | '_' | '-' | '+' | '!' | '(' | ')' | '[' | ']' | '#' | '%' | ','
                )
        })
        .take(128)
        .collect()
}

/// Sanitize an untrusted path into a relative forward-slash path with no absolute prefixes,
/// drive letters, parent components, control characters, or secret-like tokens.
pub fn sanitize_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ".".into();
    }
    let replaced = trimmed.replace('\\', "/");
    let is_absolute = replaced.starts_with('/')
        || (replaced.len() >= 2 && replaced.as_bytes()[1] == b':')
        || replaced.starts_with('~');
    let comps: Vec<&str> = replaced
        .split('/')
        .filter(|c| !c.is_empty() && *c != "." && *c != "..")
        .collect();
    let selected: Vec<&str> = if is_absolute {
        comps.last().copied().into_iter().collect()
    } else {
        comps
            .into_iter()
            .filter(|c| !c.contains(':') && !c.starts_with('~'))
            .collect()
    };
    let mut parts: Vec<String> = Vec::new();
    for c in selected {
        let s = sanitize_component(c);
        if !s.is_empty() {
            parts.push(s);
        }
    }
    if parts.is_empty() {
        return ".".into();
    }
    let joined = scrub_tokens(&parts.join("/"));
    if joined.is_empty() || joined == "[redacted]" {
        return "[redacted]".into();
    }
    truncate_chars(&joined, 512)
}

/// Sanitize a report root label: basename-like, bounded, no paths or secret-like tokens.
pub fn sanitize_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "artifact".into();
    }
    let replaced = trimmed.replace('\\', "/");
    let base = replaced
        .split('/')
        .rfind(|c| !c.is_empty() && *c != "." && *c != "..")
        .unwrap_or("artifact");
    let cleaned: String = base
        .chars()
        .filter(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '(' | ')' | '[' | ']')
        })
        .take(64)
        .collect();
    let scrubbed = scrub_tokens(&cleaned);
    if scrubbed.is_empty() {
        "artifact".into()
    } else {
        scrubbed
    }
}

fn sanitize_rule_id(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    let scrubbed = scrub_tokens(&cleaned);
    if scrubbed.is_empty() || scrubbed == "[redacted]" {
        "NREA-UNKNOWN".into()
    } else {
        scrubbed
    }
}

fn sanitize_category(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "unknown".into()
    } else {
        cleaned
    }
}

fn sanitize_profile(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "unknown".into()
    } else {
        cleaned
    }
}

fn sanitize_timestamp(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | '+'))
        .take(40)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(scrub_tokens(&cleaned))
    }
}

// ---------------------------------------------------------------------------
// Planning helpers
// ---------------------------------------------------------------------------

fn base_priority(sev: Severity) -> u8 {
    match sev {
        Severity::Critical | Severity::High => 0,
        Severity::Medium => 1,
        Severity::Low => 2,
        Severity::Info => 3,
    }
}

fn adjust_priority(base: u8, policy: PlanPolicyProfile) -> u8 {
    match policy {
        PlanPolicyProfile::Audit => (base + 1).min(3),
        _ => base.min(3),
    }
}

fn policy_bump(base: u8, policy: PlanPolicyProfile) -> u8 {
    let b = match policy {
        PlanPolicyProfile::Hardened => base.saturating_sub(1),
        _ => base,
    };
    adjust_priority(b, policy)
}

fn priority_label(p: u8) -> &'static str {
    match p {
        0 => "P0",
        1 => "P1",
        2 => "P2",
        _ => "P3",
    }
}

fn risk_level(findings: &[InputFinding]) -> &'static str {
    if findings.iter().any(|f| f.severity == Severity::Critical) {
        "critical"
    } else if findings.iter().any(|f| f.severity == Severity::High) {
        "high"
    } else if findings.iter().any(|f| f.severity == Severity::Medium) {
        "medium"
    } else if findings.iter().any(|f| f.severity == Severity::Low) {
        "low"
    } else if findings.iter().any(|f| f.severity == Severity::Info) {
        "info"
    } else {
        "none"
    }
}

fn protect_command(policy: PlanPolicyProfile, dry_run: bool) -> String {
    let mut cmd = String::from("nrea protect <release-dir> --output <staged-dir>");
    if dry_run {
        cmd.push_str(" --dry-run");
    }
    cmd.push_str(&format!(" --profile {}", policy.as_str()));
    if policy == PlanPolicyProfile::Hardened {
        cmd.push_str(" --sign-key <signing-key.json>");
    }
    cmd
}

fn verify_command(policy: PlanPolicyProfile) -> String {
    match policy {
        PlanPolicyProfile::Hardened => {
            "nrea verify <staged-dir> --require-signature --public-key <public-key>".into()
        }
        _ => "nrea verify <staged-dir>".into(),
    }
}

fn harden_command(adapter: &str, target: &str, policy: PlanPolicyProfile) -> String {
    let mut cmd = format!(
        "nrea harden <release-dir> --output <hardened-dir> --adapter {adapter} --target {target} --dry-run --profile {}",
        policy.as_str()
    );
    if policy == PlanPolicyProfile::Hardened {
        cmd.push_str(" --sign-key <signing-key.json>");
    }
    cmd
}

fn benchmark_command() -> String {
    "nrea benchmark <staged-dir> --command \"<self-test-command>\" --json <benchmark.json>".into()
}

fn compare_command() -> String {
    "nrea compare <release-dir> <staged-dir> --json <compare.json>".into()
}

fn is_secret_finding(f: &InputFinding) -> bool {
    f.category == "secret-exposure"
        || f.category == "embedded-secret-material"
        || f.category == "secret"
        || f.rule_id == "NREA-ARCHA-003"
        || f.rule_id.starts_with("NREA-SEC-")
        || f.rule_id == "NREA-EXT-GITLEAKS"
        || matches!(
            f.rule_id.as_str(),
            "NREA-TAURI-047" | "NREA-TAURI-048" | "NREA-TAURI-049" | "NREA-TAURI-050"
        )
}

fn is_code_exposure(f: &InputFinding) -> bool {
    matches!(
        f.category.as_str(),
        "source-exposure"
            | "source-map-exposure"
            | "source-map-reference"
            | "secret-exposure"
            | "architecture-advisory"
            | "client-side-business-logic"
            | "client-side-licensing-authority"
            | "client-side-feature-gating"
            | "embedded-secret-material"
            | "client-side-obfuscation-note"
    ) || f.rule_id.starts_with("NREA-ARCH-")
        || f.rule_id.starts_with("NREA-WEB-ARCH-")
        || (f.rule_id.starts_with("NREA-ARCHA-") && f.rule_id != "NREA-ARCHA-006")
}

fn is_asset_finding(f: &InputFinding) -> bool {
    f.category == "asset-exposure" || f.rule_id == "NREA-ASSET-001"
}

fn is_in_archive(f: &InputFinding) -> bool {
    f.rule_id.starts_with("NREA-APK-")
        || f.rule_id.starts_with("NREA-DEX-")
        || f.rule_id.starts_with("NREA-IOS-")
        || f.rule_id.starts_with("NREA-ASAR-")
        || f.rule_id.starts_with("NREA-PAK-")
        || f.rule_id.starts_with("NREA-IOSTORE-")
        || f.rule_id.starts_with("NREA-UNITYFS-")
        || f.rule_id.starts_with("NREA-PCK-")
        || f.rule_id.starts_with("NREA-JAR-")
}

#[derive(Debug, Clone)]
struct DraftAction {
    priority: u8,
    category: String,
    title: String,
    targets: BTreeSet<String>,
    rule_ids: BTreeSet<String>,
    rationale: String,
    command: Option<String>,
    snippet: Option<String>,
    reversible: bool,
    automated_by_nrea: bool,
}

impl DraftAction {
    fn new(priority: u8, category: &str, title: &str, rationale: impl Into<String>) -> Self {
        DraftAction {
            priority,
            category: category.to_string(),
            title: title.to_string(),
            targets: BTreeSet::new(),
            rule_ids: BTreeSet::new(),
            rationale: rationale.into(),
            command: None,
            snippet: None,
            reversible: true,
            automated_by_nrea: false,
        }
    }

    fn target(mut self, t: impl Into<String>) -> Self {
        self.targets.insert(t.into());
        self
    }

    fn rule(mut self, r: impl Into<String>) -> Self {
        self.rule_ids.insert(r.into());
        self
    }

    fn command(mut self, c: impl Into<String>) -> Self {
        self.command = Some(c.into());
        self
    }

    fn snippet(mut self, s: impl Into<String>) -> Self {
        self.snippet = Some(s.into());
        self
    }

    fn reversible(mut self, v: bool) -> Self {
        self.reversible = v;
        self
    }

    fn automated(mut self, v: bool) -> Self {
        self.automated_by_nrea = v;
        self
    }
}

fn apply_audit_conversion(mut action: DraftAction, policy: PlanPolicyProfile) -> DraftAction {
    if policy == PlanPolicyProfile::Audit
        && action.automated_by_nrea
        && matches!(
            action.category.as_str(),
            "remove" | "archive" | "strip-debug"
        )
    {
        action.rationale = format!(
            "Audit profile is report-only: artifacts are not modified. {}",
            action.rationale
        );
        action.category = "manual-review".into();
        action.command = None;
        action.automated_by_nrea = false;
    }
    action
}

fn protect_guided(action: DraftAction, policy: PlanPolicyProfile, automated: bool) -> DraftAction {
    let action = if automated {
        action
            .command(protect_command(policy, true))
            .automated(true)
    } else {
        action.automated(false)
    };
    apply_audit_conversion(action, policy)
}

fn map_finding(f: &InputFinding, policy: PlanPolicyProfile) -> DraftAction {
    let rule = f.rule_id.as_str();
    let cat = f.category.as_str();
    let sev = f.severity;
    let archive_backed = is_in_archive(f);
    let embedded_native = rule.starts_with("NREA-NATIVE-");
    let protect_ok = !archive_backed && !embedded_native;
    let p = adjust_priority(base_priority(sev), policy);

    // Exposed secrets: rotation is urgent regardless of profile.
    if is_secret_finding(f) {
        return DraftAction::new(
            0,
            "manual-review",
            "Rotate exposed secret material and remove it from the release",
            "Treat this value as compromised: rotate/revoke it immediately, remove the file or value from the release, and load secrets server-side at runtime. nrea protect can remove the file from a staged copy but cannot revoke a leaked credential.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .reversible(false)
        .automated(false);
    }

    // Missing integrity manifest.
    if rule == "NREA-INT-001" || cat == "integrity-missing" {
        let p = policy_bump(base_priority(sev), policy);
        if policy == PlanPolicyProfile::Audit {
            return DraftAction::new(
                p,
                "manual-review",
                "Plan manifest generation and signing (audit profile; artifacts unchanged)",
                "Audit profile is report-only: no manifest is written. Run nrea protect with the standard or hardened profile to generate a deterministic SHA-256 manifest (hardened also signs it with Ed25519).",
            )
            .rule(rule.to_string())
            .target("nrea-manifest.json")
            .reversible(true)
            .automated(false);
        }
        let d = DraftAction::new(
            p,
            "verify",
            "Generate and sign an integrity manifest",
            "No nrea-manifest.json was found at the release root. Stage the release with nrea protect to write a deterministic SHA-256 manifest; hardened policy signs it with Ed25519 and requires a trusted public key for verification.",
        )
        .rule(rule.to_string())
        .target("nrea-manifest.json")
        .command(protect_command(policy, true))
        .reversible(true)
        .automated(true);
        return apply_audit_conversion(d, policy);
    }

    // Client-side architecture advisory -> server isolation.
    if rule == "NREA-ARCH-001" || rule == "NREA-WEB-ARCH-001" || cat == "architecture-advisory" {
        return DraftAction::new(
            p,
            "server-isolation",
            "Move licensing, entitlement, pricing, and secret decisions server-side",
            "Client-side checks can be inspected and patched. Make a server you control authoritative for licenses, entitlements, pricing, quota, and secrets; treat client checks as tamper evidence only. See docs/server-isolation.md and fixtures/server-isolation-demo/.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .reversible(true)
        .automated(false);
    }

    if rule.starts_with("NREA-EFUSE-") {
        return apply_audit_conversion(map_efuse_finding(f, policy), policy);
    }
    if rule.starts_with("NREA-DEX-") {
        return apply_audit_conversion(map_dex_finding(f, policy), policy);
    }
    if rule.starts_with("NREA-IOSTORE-") {
        return apply_audit_conversion(map_iostore_finding(f, policy), policy);
    }
    if rule.starts_with("NREA-UNITYFS-") {
        return apply_audit_conversion(map_unityfs_finding(f, policy), policy);
    }
    if rule == "NREA-NATIVE-006" || rule == "NREA-NATIVE-007" {
        return apply_audit_conversion(map_native_exports_finding(f, policy), policy);
    }
    if rule.starts_with("NREA-ARCHA-") {
        return apply_audit_conversion(map_archa_finding(f, policy), policy);
    }
    if rule.starts_with("NREA-TAURI-") {
        return apply_audit_conversion(map_tauri_finding(f, policy), policy);
    }
    if rule.starts_with("NREA-IL2CPP-") {
        return apply_audit_conversion(map_il2cpp_finding(f, policy), policy);
    }

    let base = match cat {
        "source-map-exposure" => {
            if archive_backed {
                DraftAction::new(
                    p,
                    "archive",
                    "Exclude source maps from the archive and rebuild",
                    "Rebuild the archive without source maps; NREA does not rewrite archives. Keep source maps private for crash symbolication or upload them to an access-controlled error-reporting service.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            } else {
                protect_guided(
                    DraftAction::new(
                        p,
                        "archive",
                        "Archive source maps privately instead of shipping them",
                        "Do not ship source maps publicly. nrea protect archives source maps to a private sibling directory outside the public output; hardened policy removes them from the staged output.",
                    )
                    .target(f.path.clone())
                    .rule(rule.to_string())
                    .reversible(true),
                    policy,
                    protect_ok,
                )
            }
        }
        "source-map-reference" => DraftAction::new(
            p,
            "build-config",
            "Strip source map reference comments from production bundles",
            "Remove //# sourceMappingURL comments in the production build (bundler production mode or minifier) so shipped bundles do not point at source maps.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "source-exposure" => {
            if archive_backed {
                DraftAction::new(
                    p,
                    "remove",
                    "Rebuild the archive without shipped source files",
                    "Keep source in the private repository and rebuild the archive without source entries; NREA does not rewrite archives.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            } else {
                protect_guided(
                    DraftAction::new(
                        p,
                        "remove",
                        "Remove shipped source files from the release",
                        "Keep source in the private repository and ship only compiled/minified runtime artifacts. nrea protect removes source files from a staged copy; the original release directory is never modified.",
                    )
                    .target(f.path.clone())
                    .rule(rule.to_string())
                    .reversible(true),
                    policy,
                    protect_ok,
                )
            }
        }
        "config-exposure" => {
            if archive_backed {
                DraftAction::new(
                    p,
                    "remove",
                    "Rebuild the archive without development configuration",
                    "Ship only production configuration with no secrets or internal endpoints; rebuild the archive without development configuration entries. NREA does not rewrite archives.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            } else {
                protect_guided(
                    DraftAction::new(
                        p,
                        "remove",
                        "Remove development configuration from the release",
                        "Ship only production configuration with no secrets or internal endpoints. nrea protect removes dev config files from a staged copy.",
                    )
                    .target(f.path.clone())
                    .rule(rule.to_string())
                    .reversible(true),
                    policy,
                    protect_ok,
                )
            }
        }
        "documentation-exposure" => {
            if archive_backed {
                DraftAction::new(
                    p,
                    "remove",
                    "Rebuild the archive without internal documentation",
                    "Internal design/developer notes reveal business rules to human and AI analysts; rebuild the archive without documentation entries. NREA does not rewrite archives.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            } else {
                protect_guided(
                    DraftAction::new(
                        p,
                        "remove",
                        "Remove internal documentation from the release",
                        "Internal design/developer notes reveal business rules to human and AI analysts; keep them in the private repository. nrea protect removes internal docs from a staged copy.",
                    )
                    .target(f.path.clone())
                    .rule(rule.to_string())
                    .reversible(true),
                    policy,
                    protect_ok,
                )
            }
        }
        "debug-symbol-exposure" => {
            if rule == "NREA-DBG-001" {
                protect_guided(
                    DraftAction::new(
                        p,
                        "strip-debug",
                        "Archive loose debug symbols outside the public release",
                        "Loose debug symbol files make reconstruction easier. nrea protect archives debug symbols to a private sibling directory outside the public output.",
                    )
                    .target(f.path.clone())
                    .rule(rule.to_string())
                    .reversible(true),
                    policy,
                    protect_ok,
                )
            } else if embedded_native {
                DraftAction::new(
                    p,
                    "strip-debug",
                    "Rebuild native binaries without debug sections and symbol tables",
                    "NREA only audits PE/ELF debug metadata read-only and never rewrites native binaries. Rebuild with stripped symbols (for example the verified GCC flags in docs/native-hardening.md), remove loose .pdb/.debug files, and keep secrets and authoritative logic server-side.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .snippet("gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <binary> <source>")
                .automated(false)
            } else if rule.starts_with("NREA-JAR-") {
                DraftAction::new(
                    p,
                    "strip-debug",
                    "Recompile Java classes without debug attributes",
                    "Compile release classes with javac -g:none so class files carry no SourceFile, LineNumberTable, or LocalVariableTable attributes, and exclude debug/source-map entries from the JAR. This removes debug metadata only; logic remains inspectable.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .snippet("javac -g:none -encoding UTF-8 -d <classes-dir> <sources>")
                .automated(false)
            } else if archive_backed {
                DraftAction::new(
                    p,
                    "strip-debug",
                    "Rebuild the archive without debug symbols or mappings",
                    "Rebuild the archive without debug symbol files, mapping files, or debug attributes; NREA does not rewrite archives. Keep mapping files private for symbolication.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            } else {
                DraftAction::new(
                    p,
                    "strip-debug",
                    "Strip debug symbols from shipped artifacts",
                    "Remove or archive debug symbols and rebuild artifacts without debug information where possible.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            }
        }
        "metadata-exposure" => protect_guided(
            DraftAction::new(
                p,
                "remove",
                "Remove sensitive metadata and developer artifacts",
                "Remove editor/user files, package caches, and other sensitive metadata from the release. nrea protect removes sensitive metadata from a staged copy.",
            )
            .target(f.path.clone())
            .rule(rule.to_string())
            .reversible(true),
            policy,
            protect_ok,
        ),
        "asset-exposure" => {
            if archive_backed {
                DraftAction::new(
                    p,
                    "archive",
                    "Keep sensitive assets out of the archive",
                    "Rebuild the archive without sensitive assets, serve them from an authenticated server-side channel, or encrypt them at rest with nrea assets (AES-256-GCM streaming) and plan key rotation; NREA does not rewrite archives and decrypted runtime assets remain extractable.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            } else {
                protect_guided(
                    DraftAction::new(
                        p,
                        "archive",
                        "Archive sensitive assets outside the public release",
                        "nrea protect archives sensitive assets to a private sibling directory and records them in the action log; private assets that must ship can be encrypted at rest with nrea assets (AES-256-GCM streaming, keyring decryption, and rotation) while authoritative logic and secrets stay server-side. Decrypted client assets remain extractable at runtime.",
                    )
                    .target(f.path.clone())
                    .rule(rule.to_string())
                    .reversible(true),
                    policy,
                    protect_ok,
                )
            }
        }
        "debug-configuration" => {
            if rule.starts_with("NREA-APK-") {
                DraftAction::new(
                    p,
                    "build-config",
                    "Disable Android debug settings in release builds",
                    "Build release variants with android:debuggable=\"false\" (or no debuggable flag) and verify the merged release manifest.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .snippet("android:debuggable=\"false\"")
                .automated(false)
            } else if rule.starts_with("NREA-IOS-") {
                DraftAction::new(
                    p,
                    "build-config",
                    "Disable iOS debugging entitlements in release builds",
                    "Build with the Release configuration and ensure get-task-allow is false in app entitlements and the provisioning profile; use a distribution profile.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .snippet("get-task-allow = false")
                .automated(false)
            } else {
                DraftAction::new(
                    p,
                    "build-config",
                    "Disable debug settings in release builds",
                    "Disable debug flags and debugger attachment options in the release build configuration.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            }
        }
        "transport-security" => {
            if rule.starts_with("NREA-APK-") {
                DraftAction::new(
                    p,
                    "build-config",
                    "Disable cleartext HTTP traffic in release builds",
                    "Disable cleartext traffic (android:usesCleartextTraffic=\"false\" or a network security config) and use HTTPS/TLS for all endpoints.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .snippet("android:usesCleartextTraffic=\"false\"")
                .automated(false)
            } else if rule.starts_with("NREA-IOS-") {
                DraftAction::new(
                    p,
                    "build-config",
                    "Restrict arbitrary network loads in release builds",
                    "Remove NSAllowsArbitraryLoads and scope any App Transport Security exceptions narrowly to reviewed domains.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .snippet("NSAllowsArbitraryLoads = false")
                .automated(false)
            } else {
                DraftAction::new(
                    p,
                    "build-config",
                    "Enforce encrypted transport in release configuration",
                    "Require HTTPS/TLS for all endpoints and remove cleartext exceptions from release configuration.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            }
        }
        "data-backup-advisory" => DraftAction::new(
            p,
            "build-config",
            "Choose the Android backup policy deliberately",
            "Set android:allowBackup=\"false\" unless backups are an intentional, reviewed feature, and exclude sensitive data from backup rules.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .snippet("android:allowBackup=\"false\"")
        .automated(false),
        "exported-component-advisory" => DraftAction::new(
            p,
            "build-config",
            "Restrict exported Android components",
            "Set android:exported=\"false\" on components that do not need external access and enforce permissions and input validation on exported components.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "provisioning-advisory" => DraftAction::new(
            p,
            "build-config",
            "Ship with a current release provisioning profile",
            "Use a distribution/App Store provisioning profile without ProvisionedDevices and keep it current; never ship development or ad-hoc profiles.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "data-exposure-advisory" => DraftAction::new(
            p,
            "build-config",
            "Disable unnecessary file sharing in release builds",
            "Set UIFileSharingEnabled to false unless file sharing is a reviewed product requirement.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .snippet("UIFileSharingEnabled = false")
        .automated(false),
        "native-library-metadata" => DraftAction::new(
            p,
            "strip-debug",
            "Strip native libraries before packaging",
            "Do not ship unstripped native .so libraries; strip debug symbols before packaging and keep native logic non-authoritative.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .snippet("strip --strip-unneeded <lib.so>   # or link native code with -s")
        .automated(false),
        "bytecode-exposure" => DraftAction::new(
            p,
            "manual-review",
            "Do not rely on Python bytecode as secrecy",
            "Compiled .pyc/.pyo bytecode can be disassembled or decompiled and retains identifiers and source paths. Exclude tests and build metadata, keep authoritative logic server-side, and ship only the minimum required bytecode.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "test-exposure" => {
            if archive_backed {
                DraftAction::new(
                    p,
                    "remove",
                    "Rebuild the archive without test suites",
                    "Tests reveal expected behavior and fixtures; rebuild the archive without test entries. NREA does not rewrite archives.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            } else {
                protect_guided(
                    DraftAction::new(
                        p,
                        "remove",
                        "Remove test suites from the release",
                        "Tests reveal expected behavior and fixtures; keep them in the private repository. nrea protect removes shipped source files from a staged copy.",
                    )
                    .target(f.path.clone())
                    .rule(rule.to_string())
                    .reversible(true),
                    policy,
                    protect_ok,
                )
            }
        }
        "build-metadata-exposure" => DraftAction::new(
            p,
            "remove",
            "Exclude build and packaging metadata from the release",
            "Packaging metadata (for example egg-info or build configuration) reveals project layout and tooling; exclude it from release artifacts.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "build-path-exposure" => DraftAction::new(
            p,
            "manual-review",
            "Remove build-machine paths from compiled bytecode",
            "Compiled bytecode records source paths from the build machine. Compile from a normalized build path or strip debug metadata with your Python toolchain; bytecode remains reconstructible.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "build-artifact-exposure" => DraftAction::new(
            p,
            "remove",
            "Exclude build and import/export artifacts from the release",
            "Rebuild the package or archive without build artifacts and import/export libraries; NREA does not rewrite archives.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "staging-exposure" => DraftAction::new(
            p,
            "remove",
            "Exclude staging and build directories from the release",
            "Rebuild the package or archive without staging directories; NREA does not rewrite archives.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "development-build-exposure" => DraftAction::new(
            p,
            "build-config",
            "Ship a production build without development or HMR markers",
            "Build production assets with development mode and hot-module-replacement markers disabled.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "debug-artifact-exposure" => DraftAction::new(
            p,
            "build-config",
            "Remove debugger statements from production bundles",
            "Strip debugger statements and debug-only code paths in the production build.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "comment-exposure" => DraftAction::new(
            p,
            "build-config",
            "Strip internal TODO/FIXME comments from production bundles",
            "Remove internal comments during production minification/build steps; do not ship source comments that describe business rules.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "html-integrity-advisory" => {
            if rule == "NREA-WEB-018" {
                DraftAction::new(
                    p,
                    "build-config",
                    "Add crossorigin alongside Subresource Integrity",
                    "Cross-origin SRI is only enforced when the request uses CORS. Add crossorigin=\"anonymous\" (or use-credentials where required) alongside integrity on cross-origin script/link tags and verify the CDN sends Access-Control-Allow-Origin; self-host pinned assets when CORS is not available.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .snippet("integrity=\"sha384-...\" crossorigin=\"anonymous\"")
                .automated(false)
            } else {
                DraftAction::new(
                    p,
                    "build-config",
                    "Add Subresource Integrity to external scripts and stylesheets",
                    "Add integrity and crossorigin attributes to external script, stylesheet and preload tags, or self-host pinned assets. SRI protects only pinned external resources; validate hashes during the build.",
                )
                .target(f.path.clone())
                .rule(rule.to_string())
                .automated(false)
            }
        }
        "html-csp-advisory" => DraftAction::new(
            p,
            "build-config",
            "Deploy a Content-Security-Policy",
            "Add a restrictive Content-Security-Policy (HTTP header preferred, meta tag fallback) for the web release; remove weak 'unsafe-inline'/'unsafe-eval'/wildcard sources and add companion security headers (HSTS, X-Content-Type-Options: nosniff, Referrer-Policy). Static file auditing cannot inspect HTTP response headers.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "bundle-size-advisory" => DraftAction::new(
            p,
            "build-config",
            "Review large JavaScript bundle size and obfuscation cost",
            "A shipped JavaScript bundle exceeds the size advisory threshold. Split code, tree-shake and compress the bundle, and treat obfuscation as a build/performance cost rather than secrecy; keep authoritative logic and secrets server-side.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "html-inline-script-advisory" => DraftAction::new(
            p,
            "build-config",
            "Reduce inline scripts in HTML",
            "Prefer external scripts with CSP and SRI over inline script blocks; inline scripts weaken CSP and complicate integrity checks.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "dynamic-code-advisory" => DraftAction::new(
            p,
            "manual-review",
            "Review dynamic code evaluation constructs",
            "Avoid eval/new Function in shipped code where possible; dynamic code weakens CSP and can hide behavior from static review.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "fixture-verification" => DraftAction::new(
            p,
            "manual-review",
            "Remove synthetic fixture markers before production release",
            "This marker identifies a synthetic fixture or test placeholder; exclude it from real production artifacts.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        _ => DraftAction::new(
            p,
            "manual-review",
            &format!("Review finding for rule {rule}"),
            format!(
                "No automated NREA action mapping exists for rule {rule} (category {cat}). Review the finding in the scan report and apply the report remediation manually."
            ),
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
    };

    apply_audit_conversion(base, policy)
}

fn map_efuse_finding(f: &InputFinding, policy: PlanPolicyProfile) -> DraftAction {
    let rule = f.rule_id.as_str();
    let p = policy_bump(base_priority(f.severity), policy);
    let mut d = match rule {
        "NREA-EFUSE-001" | "NREA-EFUSE-002" | "NREA-EFUSE-003" | "NREA-EFUSE-004"
        | "NREA-EFUSE-005" | "NREA-EFUSE-006" | "NREA-EFUSE-007" | "NREA-EFUSE-008" => {
            DraftAction::new(
                p,
                "build-config",
                "Apply hardened Electron fuses at package time and re-sign/notarize the app",
                "Electron fuse states are package-time flags embedded in the Electron binary, not encryption, signing, or DRM. Apply the recommended states with @electron/fuses before OS-level code signing/notarization (for example Gatekeeper/notarization on macOS or Authenticode on Windows); fuses flipped after signing invalidate the signature, and an unsigned binary can be flipped back. NREA does not rewrite Electron binaries or verify code signatures. See docs/electron-auditing.md.",
            )
            .snippet(
                "// @electron/fuses package-time fuse states (apply before OS code signing/notarization)\nFuseV1Options.RunAsNode = false\nFuseV1Options.EnableCookieEncryption = true\nFuseV1Options.EnableNodeOptionsEnvironmentVariable = false\nFuseV1Options.EnableNodeCliInspectArguments = false\nFuseV1Options.EnableEmbeddedAsarIntegrityValidation = true\nFuseV1Options.OnlyLoadAppFromAsar = true\nFuseV1Options.LoadBrowserProcessSpecificV8Snapshot = true\nFuseV1Options.GrantFileProtocolExtraPrivileges = false\n// Review conditional states before shipping; then OS code sign/notarize.",
            )
            .automated(false)
        }
        "NREA-EFUSE-009" => DraftAction::new(
            p,
            "build-config",
            "Repackage the Electron binary with a supported fuse schema",
            "The fuse wire contains an unrecognized state byte; do not trust the fuse state. Repackage with a supported Electron and @electron/fuses version before OS code signing, then re-scan the binary. NREA does not rewrite Electron binaries.",
        )
        .automated(false),
        "NREA-EFUSE-010" | "NREA-EFUSE-011" => DraftAction::new(
            p,
            "build-config",
            "Repackage the Electron binary with an intact fuse wire before signing",
            "The Electron fuse wire is truncated/corrupt or has excessive/inconsistent sentinel copies. Do not ship this binary; repackage from a clean official Electron release, apply fuses with @electron/fuses, re-run the fuse adapter, and OS code sign/notarize only after fuses are final. NREA does not rewrite Electron binaries.",
        )
        .snippet(
            "# Repackage from a clean official Electron release, apply fuses with @electron/fuses,\n# re-run node integrations/electron/scan-fuses.mjs <release-dir> --json <fuse-scan.json>,\n# then OS code sign/notarize only after fuses are final.",
        )
        .automated(false),
        "NREA-EFUSE-012" => DraftAction::new(
            p,
            "manual-review",
            "Do not assume v1 defaults for an unsupported Electron fuse wire version",
            "Upgrade the adapter's fuse schema mapping for this fuse wire version; do not assume v1 defaults for an unknown version. Repackage with a supported Electron and @electron/fuses version before OS code signing. NREA does not rewrite Electron binaries.",
        )
        .automated(false),
        "NREA-EFUSE-013" => DraftAction::new(
            p,
            "manual-review",
            "Inspect the uninspected Electron binary before release",
            "An Electron candidate binary could not be inspected (missing sentinel, size above --max-binary-bytes, or stat/read error); do not treat it as clean. Verify the binary is a complete Electron build within bounds or raise --max-binary-bytes deliberately, then re-run the fuse adapter.",
        )
        .command(
            "node integrations/electron/scan-fuses.mjs <release-dir> --json <fuse-scan.json> --max-binary-bytes <bytes>",
        )
        .automated(false),
        "NREA-EFUSE-014" => DraftAction::new(
            p,
            "build-config",
            "Repackage with a current Electron release so all fuse slots exist",
            "The version-1 fuse wire is shorter than the known schema, so later hardening fuse slots are absent. Confirm the Electron version and repackage with a current Electron release and @electron/fuses before OS code signing. NREA does not rewrite Electron binaries.",
        )
        .automated(false),
        _ => DraftAction::new(
            p,
            "manual-review",
            &format!("Review Electron fuse finding for rule {rule}"),
            format!(
                "No specific Electron fuse action mapping exists for rule {rule}; inspect the binary fuse states and repackage before OS code signing."
            ),
        )
        .automated(false),
    };
    d.targets.insert(f.path.clone());
    d.rule_ids.insert(rule.to_string());
    d
}

fn map_dex_finding(f: &InputFinding, policy: PlanPolicyProfile) -> DraftAction {
    let rule = f.rule_id.as_str();
    let p = policy_bump(base_priority(f.severity), policy);
    let mut d = match rule {
        "NREA-DEX-001" => DraftAction::new(
            p,
            "strip-debug",
            "Strip DEX debug info with R8/ProGuard release settings",
            "DEX retains debug_info_item pointers for methods with code. Rebuild the release with R8/ProGuard (minifyEnabled true) and debug stripping (-g:none; avoid keeping SourceFile/LineNumberTable/LocalVariable* unless required for crash retracing), keep mapping.txt private, and verify the release DEX with the Android adapter. NREA audits APK/DEX read-only and does not rewrite APKs or DEX.",
        )
        .snippet(
            r#"android {
  buildTypes {
    release {
      minifyEnabled true
      shrinkResources true
      proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'
    }
  }
}
# proguard-rules.pro: -g:none (omit SourceFile/LineNumberTable/LocalVariable* from -keepattributes unless required for retracing)"#,
        )
        .automated(false),
        "NREA-DEX-002" => DraftAction::new(
            p,
            "strip-debug",
            "Strip DEX source-file metadata with R8/ProGuard release settings",
            "DEX class definitions retain source_file_idx metadata. Rebuild the release with R8/ProGuard debug stripping (-g:none or omit SourceFile from -keepattributes unless crash retracing requires it), upload mapping files privately, and verify the release DEX with the Android adapter. NREA does not rewrite APKs or DEX.",
        )
        .snippet(
            "# proguard-rules.pro / R8 release config\n-g:none\n# Do not keep SourceFile unless crash retracing requires it; upload mapping.txt privately.",
        )
        .automated(false),
        "NREA-DEX-003" => DraftAction::new(
            p,
            "build-config",
            "Remove absolute source/build paths from Android release DEX",
            "DEX string-table entries contain absolute source/build path patterns. Remove path constants from source and CI, normalize build paths, strip debug metadata with R8/ProGuard -g:none, and verify the release DEX; keep authoritative logic and secrets server-side. NREA audits DEX metadata read-only and does not rewrite APKs or DEX.",
        )
        .snippet(
            "# R8/ProGuard release config\n-g:none\n# Normalize CI build paths and avoid embedding absolute source paths in strings/constants.",
        )
        .automated(false),
        "NREA-DEX-004" => DraftAction::new(
            p,
            "manual-review",
            "Re-inspect the unparseable or bounded Android DEX",
            "DEX metadata could not be inspected or the scan was bounded; do not treat the DEX as clean. Rebuild or audit an intact standard little-endian DEX (version 035-040) with a valid Adler-32 checksum and SHA-1 signature within the --max-dex-* bounds, or inspect the release build pipeline that produced it. NREA does not disassemble, decompile, or rewrite DEX.",
        )
        .command("node integrations/android/scan-apk.mjs <release-dir> --json <apk-scan.json>")
        .automated(false),
        _ => DraftAction::new(
            p,
            "manual-review",
            &format!("Review Android DEX finding for rule {rule}"),
            format!(
                "No specific DEX action mapping exists for rule {rule}; review the adapter report and rebuild or verify the release DEX."
            ),
        )
        .automated(false),
    };
    d.targets.insert(f.path.clone());
    d.rule_ids.insert(rule.to_string());
    d
}

fn map_unityfs_finding(f: &InputFinding, policy: PlanPolicyProfile) -> DraftAction {
    let rule = f.rule_id.as_str();
    let p = policy_bump(base_priority(f.severity), policy);
    let mut d = match rule {
        "NREA-UNITYFS-001" => DraftAction::new(
            p,
            "build-config",
            "Review UnityFS bundle encryption/compression and keep authoritative assets server-side",
            "The UnityFS bundle appears unencrypted with readable blocks-info metadata (NREA-UNITYFS-001; compression none, LZ4 or LZ4HC); blocks-info metadata and node paths can be inspected without a decryption key. Review Unity AssetBundle encryption/compression and signing for the release, ship only client-safe content, and keep authoritative gameplay logic, economy rules and secrets server-side (a key shipped to clients is not secrecy). NREA parses bounded UnityFS metadata read-only (in-memory LZ4/LZ4HC blocks-info decompression only); it does not decompress data blocks, decrypt, parse serialized assets or rewrite bundles.",
        )
        .snippet(
            "# Review Unity AssetBundle packaging:\n# - Use UnityFS compression/encryption where appropriate and deliver keys from a server you control.\n# - Ship only client-safe assets; keep authoritative logic and secrets server-side.\n# - A key shipped to clients is not secrecy.",
        )
        .command("node integrations/unity/scan-unityfs.mjs <release-dir> --json <unityfs-scan.json>")
        .automated(false),
        "NREA-UNITYFS-002" => DraftAction::new(
            p,
            "manual-review",
            "Verify UnityFS unsupported/compressed/encrypted metadata and key handling",
            "The UnityFS bundle uses LZMA/LZHAM or malformed LZ4 blocks-info compression, or encryption/unknown flags; NREA reports such blocks-info as partial/uninspected and does not attempt LZMA/LZHAM decompression or any decryption (only bounded LZ4/LZ4HC blocks-info decompression is implemented). Verify key handling is server-side, do not treat a client-shipped key as secrecy, and keep authoritative assets and logic server-side. NREA does not rewrite bundles.",
        )
        .command("node integrations/unity/scan-unityfs.mjs <release-dir> --json <unityfs-scan.json>")
        .automated(false),
        "NREA-UNITYFS-003" => DraftAction::new(
            p,
            "manual-review",
            "Re-audit unreadable or unsupported UnityFS bundle (fail closed)",
            "The UnityFS bundle could not be audited (NREA-UNITYFS-003); NREA fails closed and does not treat it as clean. Verify the bundle came from the expected build pipeline, re-export it, and re-run the read-only metadata audit. NREA does not decompress data blocks, decrypt, parse serialized assets or rewrite bundles.",
        )
        .command("node integrations/unity/scan-unityfs.mjs <release-dir> --json <unityfs-scan.json>")
        .automated(false),
        "NREA-UNITYFS-004" => DraftAction::new(
            p,
            "manual-review",
            "Inspect UnityFS block compression ratio advisory",
            "UnityFS blocks metadata exceeded the configured compression-ratio advisory bound. Inspect the bundle/export pipeline for unusually large expansion ratios or malformed headers before release; NREA does not decompress data blocks or rewrite UnityFS files.",
        )
        .command("node integrations/unity/scan-unityfs.mjs <release-dir> --json <unityfs-scan.json>")
        .automated(false),
        "NREA-UNITYFS-005" => DraftAction::new(
            p,
            "build-config",
            "Fix unsafe UnityFS node paths and rebuild the AssetBundle",
            "Node path(s) in the UnityFS directory are absolute, contain traversal/backslashes/control characters, or exceed maxPathLength (NREA-UNITYFS-005). Rebuild the AssetBundle with clean relative node paths and audit the build pipeline that produced the directory table; NREA does not rewrite bundles.",
        )
        .command("node integrations/unity/scan-unityfs.mjs <release-dir> --json <unityfs-scan.json>")
        .automated(false),
        _ => DraftAction::new(
            p,
            "manual-review",
            &format!("Review UnityFS bundle finding for rule {rule}"),
            format!(
                "No specific UnityFS action mapping exists for rule {rule}; inspect the Unity adapter report, rebuild or validate the bundle, and keep authoritative logic server-side. NREA audits UnityFS metadata read-only and does not decompress data blocks, decrypt or rewrite bundles."
            ),
        )
        .command("node integrations/unity/scan-unityfs.mjs <release-dir> --json <unityfs-scan.json>")
        .automated(false),
    };
    if d.targets.is_empty() {
        d.targets.insert(f.path.clone());
    }
    d.rule_ids.insert(rule.to_string());
    d
}

fn map_iostore_finding(f: &InputFinding, policy: PlanPolicyProfile) -> DraftAction {
    let rule = f.rule_id.as_str();
    let p = policy_bump(base_priority(f.severity), policy);
    let mut d = match rule {
        "NREA-IOSTORE-001" => DraftAction::new(
            p,
            "build-config",
            "Review IoStore encryption/signing and keep authoritative assets server-side",
            "The .utoc container is unencrypted (Encrypted flag not set); paired .ucas chunk data can be read without a decryption key. Review pak/IoStore container encryption and signing for the release, ship only client-safe content, serve authoritative assets and logic from a server you control, and do not treat a key shipped to clients as secrecy. NREA audits IoStore metadata read-only and does not encrypt, decrypt, or rewrite containers.",
        )
        .snippet(
            "# Review Unreal packaging:\n# - Enable IoStore container encryption/signing where appropriate for the release.\n# - Ship only client-safe assets; keep authoritative logic and secrets server-side.\n# - A key shipped to clients is not secrecy.",
        )
        .automated(false),
        "NREA-IOSTORE-002" => DraftAction::new(
            p,
            "manual-review",
            "Verify IoStore encryption key handling and keep authority server-side",
            "The .utoc container is encrypted or its encryption status is unknown/inconsistent; NREA does not decrypt or inspect chunk contents. Verify the decryption key is not embedded in client binaries or configuration, re-export with consistent IoStore encryption settings when status is unknown, and keep authoritative logic and secrets server-side. NREA does not rewrite IoStore containers.",
        )
        .automated(false),
        "NREA-IOSTORE-003" => DraftAction::new(
            p,
            "manual-review",
            "Rebuild or validate the unreadable Unreal IoStore container",
            "The IoStore .utoc container could not be audited (unsupported version/header/limits/corrupt/truncated/size/IO); do not treat it as clean. Rebuild/re-export an intact container for a supported IoStore version or inspect the release build pipeline, then re-run the Unreal adapter. NREA does not decrypt or rewrite IoStore containers.",
        )
        .command("node integrations/unreal/scan-unreal.mjs <release-dir> --json <unreal-scan.json>")
        .automated(false),
        _ => DraftAction::new(
            p,
            "manual-review",
            &format!("Review Unreal IoStore finding for rule {rule}"),
            format!(
                "No specific IoStore action mapping exists for rule {rule}; inspect the Unreal adapter report and rebuild or validate the container."
            ),
        )
        .automated(false),
    };
    d.targets.insert(f.path.clone());
    d.rule_ids.insert(rule.to_string());
    d
}

fn map_native_exports_finding(f: &InputFinding, policy: PlanPolicyProfile) -> DraftAction {
    let rule = f.rule_id.as_str();
    let p = policy_bump(base_priority(f.severity), policy);
    let mut d = DraftAction::new(
        p,
        "build-config",
        "Reduce exported native symbol surface (advisory)",
        "PE export-directory and ELF .dynsym findings are Low advisories: exported symbol names are often the intentional public API and are not secrets. Rebuild with only reviewed public exports (PE: module-definition .def or explicit __declspec(dllexport); ELF: -fvisibility=hidden with visibility(\"default\") only on public API), strip unneeded metadata, and keep authoritative logic server-side. NREA audits native metadata read-only and never rewrites binaries.",
    )
    .snippet(
        "# PE/MSVC: export only reviewed public API (__declspec(dllexport) or .def); avoid internal exports\n# ELF/GCC/Clang: hide non-public symbols and mark only public API visibility(\"default\")\ngcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <lib> <source>",
    )
    .automated(false);
    d.targets.insert(f.path.clone());
    d.rule_ids.insert(rule.to_string());
    d
}

fn map_archa_finding(f: &InputFinding, policy: PlanPolicyProfile) -> DraftAction {
    let rule = f.rule_id.as_str();
    let p = adjust_priority(base_priority(f.severity), policy);
    let mut d = match rule {
        "NREA-ARCHA-001" => DraftAction::new(
            p,
            "server-isolation",
            "Move pricing and business calculations server-side",
            "Static heuristic detected client-side pricing/business logic (NREA-ARCHA-001; heuristic, not semantic proof). Make a server you control authoritative for pricing, discounts, tax, and quotes; treat client calculations as display hints and validate every amount server-side. See docs/architecture-assessment.md and docs/server-isolation.md.",
        )
        .automated(false),
        "NREA-ARCHA-002" => DraftAction::new(
            p,
            "server-isolation",
            "Move licensing and entitlement authority server-side",
            "Static heuristic detected client-side licensing/entitlement authority (NREA-ARCHA-002; heuristic, not semantic proof). Move license validation, tier/seat/expiry, and entitlement decisions to a server you control; issue short-lived signed entitlements and verify them on every protected endpoint. See docs/architecture-assessment.md.",
        )
        .automated(false),
        "NREA-ARCHA-003" => DraftAction::new(
            p,
            "manual-review",
            "Rotate embedded secret material and move secret handling server-side",
            "Secret-like material was detected in client-side source (NREA-ARCHA-003; values redacted). Rotate/revoke any real credential immediately, remove it from client code, and move signing/encryption and secret handling to a server you control. See docs/architecture-assessment.md.",
        )
        .automated(false)
        .reversible(false),
        "NREA-ARCHA-004" => DraftAction::new(
            p,
            "server-isolation",
            "Enforce feature gates, roles, and admin authorization server-side",
            "Static heuristic detected client-side feature gating or role/admin checks (NREA-ARCHA-004; heuristic, not semantic proof). Enforce feature gates, roles, and administrative authorization on the server; use client checks only for UI hints and never as the trust boundary. See docs/architecture-assessment.md.",
        )
        .automated(false),
        "NREA-ARCHA-005" => DraftAction::new(
            p,
            "manual-review",
            "Do not rely on minification or obfuscation for authority or secrets",
            "Client JavaScript appears minified or obfuscated (NREA-ARCHA-005 advisory; heuristic markers may be incomplete). Obfuscation is reversible and not secrecy; review the unminified source and keep authoritative logic and secrets on a server you control. See docs/architecture-assessment.md.",
        )
        .automated(false),
        "NREA-ARCHA-006" => DraftAction::new(
            p,
            "manual-review",
            "Verify server-side enforcement behind the detected server component (positive signal)",
            "Paired server-side source components were detected alongside client code (NREA-ARCHA-006 positive signal). This is static architecture evidence only and does not prove enforcement; verify authentication and authorization on every protected API endpoint and keep authoritative logic server-side. See docs/architecture-assessment.md.",
        )
        .automated(false),
        _ => DraftAction::new(
            p,
            "manual-review",
            &format!("Review architecture finding for rule {rule}"),
            format!(
                "No specific architecture action mapping exists for rule {rule}; review the architecture adapter report and move sensitive authority server-side."
            ),
        )
        .automated(false),
    };
    d.targets.insert(f.path.clone());
    d.rule_ids.insert(rule.to_string());
    d
}

const TAURI_SCAN_COMMAND: &str =
    "node integrations/tauri/scan-tauri.mjs <release-dir> --json <tauri-scan.json>";
const IL2CPP_SCAN_COMMAND: &str =
    "node integrations/unity/scan-il2cpp.mjs <release-dir> --json <il2cpp-scan.json>";

fn map_tauri_finding(f: &InputFinding, policy: PlanPolicyProfile) -> DraftAction {
    let rule = f.rule_id.as_str();
    let p = policy_bump(base_priority(f.severity), policy);
    let mut d = match rule {
        "NREA-TAURI-001" => DraftAction::new(
            p,
            "build-config",
            "Disable withGlobalTauri and import only the Tauri API modules needed",
            "app.withGlobalTauri=true exposes the Tauri API on window.__TAURI__. Set it to false and import only the specific @tauri-apps/api modules the frontend needs. NREA audits Tauri configuration statically and does not build the app or rewrite bundles.",
        )
        .snippet("\"app\": { \"withGlobalTauri\": false }")
        .automated(false),
        "NREA-TAURI-002" => DraftAction::new(
            p,
            "build-config",
            "Configure a restrictive Content Security Policy in tauri.conf.json",
            "app.security.csp is missing or invalid. Set a restrictive CSP (default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self') and avoid remote sources. NREA audits Tauri configuration statically and does not verify runtime enforcement.",
        )
        .snippet("\"app\": { \"security\": { \"csp\": \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\" } }")
        .automated(false),
        "NREA-TAURI-003" => DraftAction::new(
            p,
            "build-config",
            "Remove 'unsafe-eval' from the Tauri CSP",
            "The configured CSP allows 'unsafe-eval'. Remove it, precompile templates, and avoid eval/new Function in frontend code. CSP hardening is build configuration, not a boundary against a modified client.",
        )
        .automated(false),
        "NREA-TAURI-004" => DraftAction::new(
            p,
            "build-config",
            "Remove 'unsafe-inline' from the Tauri CSP",
            "The configured CSP allows 'unsafe-inline'. Remove it; Tauri injects hashes/nonces for bundled scripts and styles automatically.",
        )
        .automated(false),
        "NREA-TAURI-005" => DraftAction::new(
            p,
            "build-config",
            "Replace wildcard CSP sources with explicit trusted origins",
            "The configured CSP contains wildcard sources. Replace wildcards with explicit trusted origins or 'self' and avoid loading remote scripts.",
        )
        .automated(false),
        "NREA-TAURI-006" => DraftAction::new(
            p,
            "build-config",
            "Keep Tauri CSP injection enabled (dangerousDisableAssetCspModification)",
            "dangerousDisableAssetCspModification disables or partially excludes Tauri's compile-time CSP nonce/hash injection. Set it to false and remove directive exclusions so Tauri CSP hardening applies to all directives.",
        )
        .snippet("\"app\": { \"security\": { \"dangerousDisableAssetCspModification\": false } }")
        .automated(false),
        "NREA-TAURI-007" => DraftAction::new(
            p,
            "build-config",
            "Disable or narrow the Tauri asset protocol scope",
            "app.security.assetProtocol is enabled with a broad wildcard scope or disables literal leading-dot matching. Disable the asset protocol if unused, or narrow scope to app-specific directories such as $APPCACHE/<app>/**/* with deny rules and keep requireLiteralLeadingDot at its default.",
        )
        .snippet("\"assetProtocol\": { \"enable\": false }   // or narrow scope to app-specific directories with deny rules")
        .automated(false),
        "NREA-TAURI-008" => DraftAction::new(
            p,
            "build-config",
            "Configure the updater public key and keep the private key out of the build",
            "The Tauri updater is configured without a non-empty plugins.updater.pubkey. Generate updater keys with the Tauri CLI and set pubkey to the public key content (not a file path); keep the private key out of the repository and build output. NREA does not verify updater signatures.",
        )
        .snippet("\"plugins\": { \"updater\": { \"pubkey\": \"<updater-public-key>\", \"endpoints\": [\"https://<updater-host>/...\"] } }")
        .automated(false),
        "NREA-TAURI-009" => DraftAction::new(
            p,
            "build-config",
            "Remove dangerousInsecureTransportProtocol from the Tauri updater",
            "plugins.updater.dangerousInsecureTransportProtocol=true weakens updater transport. Remove it and serve updates only over HTTPS. NREA does not verify updater signatures.",
        )
        .automated(false),
        "NREA-TAURI-010" => DraftAction::new(
            p,
            "build-config",
            "Use HTTPS endpoints for the Tauri updater",
            "One or more updater endpoints use plain http://. Use HTTPS endpoints for all updater URLs.",
        )
        .automated(false),
        "NREA-TAURI-011" => DraftAction::new(
            p,
            "build-config",
            "Remove the devtools Cargo feature from release builds",
            "build.features includes the devtools feature, enabling the web inspector in release builds. Remove it from build.features and Cargo features for release builds.",
        )
        .automated(false),
        "NREA-TAURI-012" => DraftAction::new(
            p,
            "build-config",
            "Disable devtools on release windows",
            "One or more app.windows entries set devtools=true (effective in release only with the devtools feature). Set devtools to false for release configurations.",
        )
        .automated(false),
        "NREA-TAURI-013" => DraftAction::new(
            p,
            "build-config",
            "Keep devUrl out of release configuration",
            "build.devUrl is a development-only setting. Keep it in development configuration only; release builds should embed local assets via frontendDist.",
        )
        .automated(false),
        "NREA-TAURI-014" => DraftAction::new(
            p,
            "build-config",
            "Enable freezePrototype in the Tauri security configuration",
            "app.security.freezePrototype is not true. Enable it to harden the frontend against prototype pollution after testing your frontend libraries.",
        )
        .snippet("\"app\": { \"security\": { \"freezePrototype\": true } }")
        .automated(false),
        "NREA-TAURI-015" => DraftAction::new(
            p,
            "build-config",
            "Set a unique reverse-domain Tauri identifier",
            "identifier is missing, invalid, or still the default com.tauri.dev. Set a unique reverse-domain identifier such as com.example.app (A-Z, a-z, 0-9, hyphen, period).",
        )
        .automated(false),
        "NREA-TAURI-016" => DraftAction::new(
            p,
            "manual-review",
            "Inspect the unreadable or malformed Tauri configuration (fail-closed)",
            "The Tauri configuration could not be inspected (stat/read error, size above --max-config-bytes, malformed JSON, or non-object root); do not treat it as clean. Fix the file or inspect it manually, then re-run the read-only Tauri adapter.",
        )
        .automated(false),
        "NREA-TAURI-017" => DraftAction::new(
            p,
            "manual-review",
            "Inspect the JSON5/TOML Tauri configuration manually or convert to JSON",
            "The Tauri adapter parses JSON configs only and reports JSON5/TOML configs as uninspected (fail-closed). Convert to tauri.conf.json for automated auditing or inspect the configuration manually against the Tauri v2 config reference.",
        )
        .automated(false),
        "NREA-TAURI-018" => DraftAction::new(
            p,
            "build-config",
            "Bundle local frontend assets instead of a remote frontendDist",
            "build.frontendDist is a remote URL, so no local assets are embedded and remote content increases supply-chain and XSS exposure. Prefer bundling local frontend assets with a frontendDist path.",
        )
        .automated(false),
        "NREA-TAURI-030" => DraftAction::new(
            p,
            "build-config",
            "Remove shell execution permissions from Tauri capabilities",
            "A Tauri capability grants shell execute/spawn permissions to the webview. Remove shell execute/spawn permissions and expose narrow Rust commands with explicit argument validation instead. NREA does not rewrite capability files.",
        )
        .automated(false),
        "NREA-TAURI-031" => DraftAction::new(
            p,
            "build-config",
            "Narrow filesystem permissions and scopes in Tauri capabilities",
            "A Tauri capability grants filesystem permissions with broad wildcard scope paths. Narrow scopes to specific user-selected or app-owned paths; avoid **, **/*, $HOME/** and drive-wide scopes.",
        )
        .automated(false),
        "NREA-TAURI-032" => DraftAction::new(
            p,
            "build-config",
            "Avoid remote capability URLs in Tauri",
            "A Tauri capability exposes IPC permissions to remote URLs (plain HTTP or wildcard hosts raise severity). Avoid remote capability URLs; if unavoidable, restrict to exact HTTPS origins with minimal permissions and never plain HTTP or wildcard hosts.",
        )
        .automated(false),
        "NREA-TAURI-033" => DraftAction::new(
            p,
            "build-config",
            "Replace core:default with specific Tauri core permissions",
            "A Tauri capability includes the broad core:default permission set. Replace it with only the specific core permissions the window needs.",
        )
        .automated(false),
        "NREA-TAURI-034" => DraftAction::new(
            p,
            "build-config",
            "Replace plugin :default permissions with minimal allow-* permissions",
            "A Tauri capability includes broad plugin default permission sets (fs/http/updater/process). Replace them with the minimal individual allow-* permissions and scopes.",
        )
        .automated(false),
        "NREA-TAURI-035" => DraftAction::new(
            p,
            "build-config",
            "Bind Tauri capabilities to named windows/webviews",
            "A Tauri capability targets all windows/webviews with \"*\". Bind capabilities to named window/webview labels instead of a wildcard.",
        )
        .automated(false),
        "NREA-TAURI-036" => DraftAction::new(
            p,
            "manual-review",
            "Inspect the JSON5/TOML Tauri capability manually or convert to JSON",
            "The Tauri adapter parses JSON capabilities only and reports JSON5/TOML capabilities as uninspected (fail-closed). Use a JSON capability file for automated auditing or inspect the TOML/JSON5 capability manually.",
        )
        .automated(false),
        "NREA-TAURI-037" => DraftAction::new(
            p,
            "manual-review",
            "Fix the malformed or incomplete Tauri capability (fail-closed)",
            "A Tauri capability could not be inspected or is missing a permissions array; do not treat it as clean. Define an explicit permissions array, fix JSON syntax/readability, and re-run the read-only Tauri adapter.",
        )
        .automated(false),
        "NREA-TAURI-040" => DraftAction::new(
            p,
            "remove",
            "Exclude source maps from the Tauri release tree",
            "A source map is shipped in the release tree. Disable production source map generation or exclude *.map files from frontendDist and bundle resources. NREA does not rewrite bundles or installers.",
        )
        .automated(false),
        "NREA-TAURI-041" => DraftAction::new(
            p,
            "remove",
            "Exclude shipped frontend source files from the Tauri release",
            "Frontend source files (.ts/.tsx/.jsx/.vue/.svelte) are shipped in the release tree. Ship only transpiled/minified built assets and exclude sources from frontendDist and bundle resources.",
        )
        .automated(false),
        "NREA-TAURI-042" => DraftAction::new(
            p,
            "remove",
            "Remove development configs and .env files from the Tauri release",
            "A development configuration or environment file is shipped in the release tree. Remove .env-like and dev config files from release trees and bundle resources; inject configuration at build time from CI secrets.",
        )
        .automated(false),
        "NREA-TAURI-043" => DraftAction::new(
            p,
            "remove",
            "Exclude internal documentation from the Tauri release",
            "Internal notes or docs are shipped in the release tree. Exclude internal notes and docs from frontendDist and bundle resources.",
        )
        .automated(false),
        "NREA-TAURI-044" => DraftAction::new(
            p,
            "remove",
            "Do not ship Rust source files in the Tauri release",
            "src-tauri Rust .rs sources are shipped in the release tree. Do not ship src-tauri sources in release artifacts; publish only compiled binaries and installer bundles.",
        )
        .automated(false),
        "NREA-TAURI-045" => DraftAction::new(
            p,
            "remove",
            "Exclude Cargo.toml/Cargo.lock from the Tauri release",
            "A Cargo manifest or lockfile is shipped in the release tree. Exclude Cargo.toml/Cargo.lock and src-tauri from release artifacts.",
        )
        .automated(false),
        "NREA-TAURI-046" => DraftAction::new(
            p,
            "strip-debug",
            "Strip debug symbols and exclude symbol files from the Tauri release",
            "Debug symbol files (.pdb/.debug/.dbg/.sym/.dSYM) are shipped in the release tree. Strip debug symbols and exclude symbol artifacts from release distributions. NREA does not rewrite binaries or bundles.",
        )
        .automated(false),
        "NREA-TAURI-060" => DraftAction::new(
            p,
            "manual-review",
            "Exclude synthetic fixture markers before a production Tauri release",
            "This informational finding identifies a synthetic fixture placeholder marker (value redacted; not a credential). Exclude synthetic fixture files from production release artifacts.",
        )
        .automated(false),
        _ => DraftAction::new(
            p,
            "manual-review",
            &format!("Review Tauri finding for rule {rule}"),
            format!(
                "No specific Tauri action mapping exists for rule {rule}; inspect the Tauri adapter report and re-run the read-only adapter. NREA does not build Tauri apps, verify updater signatures, or rewrite bundles."
            ),
        )
        .automated(false),
    };
    d.command = Some(TAURI_SCAN_COMMAND.into());
    d.targets.insert(f.path.clone());
    d.rule_ids.insert(rule.to_string());
    d
}

fn map_il2cpp_finding(f: &InputFinding, policy: PlanPolicyProfile) -> DraftAction {
    let rule = f.rule_id.as_str();
    let p = policy_bump(base_priority(f.severity), policy);
    let mut d = match rule {
        "NREA-IL2CPP-001" => DraftAction::new(
            p,
            "server-isolation",
            "Treat IL2CPP global-metadata.dat as client-visible (plain metadata)",
            "Unity IL2CPP global-metadata.dat is readable by design; this is not by itself a vulnerability or a protection claim. Treat it as client-visible and keep authoritative game logic, pricing/business rules, and secrets on a server you control. Metadata encryption/obfuscation tools exist but their client-side keys and decryption routines are extractable; do not rely on metadata secrecy as DRM. NREA parses metadata read-only and does not disassemble, decompile, decrypt, or rewrite the player.",
        )
        .automated(false),
        "NREA-IL2CPP-002" => DraftAction::new(
            p,
            "manual-review",
            "Review the IL2CPP metadata summary and client-visible names/literals",
            "Informational IL2CPP metadata counts and sanitized samples show what client-visible names and literals the player ships. Only the header, string, string-literal, and image tables were parsed; no decompilation or full metadata parsing is performed.",
        )
        .automated(false),
        "NREA-IL2CPP-003" => DraftAction::new(
            p,
            "server-isolation",
            "Keep secrets and authoritative rules out of IL2CPP string literals",
            "String literals are readable in global-metadata.dat and extractable from a shipped player. Do not ship secrets, credentials, internal URLs, or authoritative business rules in client string literals; move authoritative logic and secret material to a server you control. NREA does not disassemble, decompile, or rewrite the player.",
        )
        .automated(false),
        "NREA-IL2CPP-004" => DraftAction::new(
            p,
            "manual-review",
            "Re-audit the uninspected IL2CPP global-metadata.dat (fail-closed)",
            "global-metadata.dat could not be audited (unsupported version, corrupt/truncated/oversized, bad magic, third-party modified/encrypted, or IO error); this is fail-closed and the file must not be treated as clean. Audit an intact Unity IL2CPP global-metadata.dat for a supported metadata version (27, 29, or 31) within the --max-* bounds; no decryption is attempted. NREA does not disassemble, decompile, or rewrite the player.",
        )
        .automated(false),
        "NREA-IL2CPP-005" => DraftAction::new(
            p,
            "strip-debug",
            "Remove IL2CPP debug symbols and generated sources from the release",
            "The release layout contains debug symbols (.pdb/.debug/.dSYM) and/or generated IL2CPP sources (Unity's *_BackUpThisFolder_ButDontShipItWithYourGame backup folder or il2cppOutput C/C++ sources) that expose managed names, generated logic, and file paths. Remove the backup folder, generated sources, and symbol files; rebuild with release settings and strip symbols. NREA audits metadata read-only and does not rewrite binaries.",
        )
        .automated(false),
        "NREA-IL2CPP-006" => DraftAction::new(
            p,
            "remove",
            "Remove leftover managed assemblies from the IL2CPP release layout",
            "Managed DLLs under a Managed folder are shipped alongside IL2CPP metadata or native binaries and are directly inspectable with .NET metadata readers. Verify the build uses a consistent IL2CPP player and remove leftover Managed/*.dll assemblies from the shipped release directory if the player does not need them; keep authoritative logic and secrets server-side.",
        )
        .automated(false),
        "NREA-IL2CPP-007" => DraftAction::new(
            p,
            "manual-review",
            "Verify the IL2CPP player layout and locate global-metadata.dat (fail-closed)",
            "No global-metadata.dat was found within the search bounds, so IL2CPP metadata was not inspected; this is fail-closed and not a clean result. Point the adapter at a Unity IL2CPP release directory containing <Player>_Data/il2cpp_data/Metadata/global-metadata.dat (or at the metadata file itself), or verify the player uses the IL2CPP scripting backend. NREA does not disassemble or rewrite the player.",
        )
        .automated(false),
        "NREA-IL2CPP-008" => DraftAction::new(
            p,
            "manual-review",
            "Re-run the IL2CPP layout audit with higher bounds or a narrower target",
            "IL2CPP release layout inspection was incomplete (fail-closed; bounds reached: --max-search-depth, --max-entries-visited, or --max-metadata-files); missing findings do not mean the layout is clean. Re-run the audit deliberately with higher bounds or narrow the target to one player directory.",
        )
        .automated(false),
        _ => DraftAction::new(
            p,
            "manual-review",
            &format!("Review IL2CPP finding for rule {rule}"),
            format!(
                "No specific IL2CPP action mapping exists for rule {rule}; inspect the IL2CPP adapter report and re-run the read-only metadata audit. NREA does not disassemble, decompile, decrypt, or rewrite the player."
            ),
        )
        .automated(false),
    };
    d.command = Some(IL2CPP_SCAN_COMMAND.into());
    d.targets.insert(f.path.clone());
    d.rule_ids.insert(rule.to_string());
    d
}

struct PlanContext<'a> {
    platform: Platform,
    policy: PlanPolicyProfile,
    risk_level: &'a str,
    all_rule_ids: &'a [String],
    code_rule_ids: &'a [String],
    runtime_js: &'a [String],
    runtime_dotnet: &'a [String],
    finding_paths: &'a [String],
}

fn runtime_js_targets(report: &InputReport) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    let paths = report
        .assets
        .iter()
        .chain(report.findings.iter().map(|f| &f.path));
    for p in paths {
        let lower = p.to_ascii_lowercase();
        let is_js = lower.ends_with(".js")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
            || lower.ends_with(".jsx")
            || lower.ends_with(".ts")
            || lower.ends_with(".tsx");
        if !is_js
            || lower.ends_with(".d.ts")
            || lower.ends_with(".test.js")
            || lower.ends_with(".spec.js")
            || lower.starts_with("src/")
            || lower.contains("/src/")
            || lower.starts_with("tests/")
            || lower.contains("/tests/")
            || lower.starts_with("node_modules/")
            || lower.contains("/node_modules/")
            || p.contains('<')
        {
            continue;
        }
        set.insert(p.clone());
    }
    set.into_iter().take(5).collect()
}

fn runtime_dotnet_targets(report: &InputReport) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    let paths = report
        .assets
        .iter()
        .chain(report.findings.iter().map(|f| &f.path));
    for p in paths {
        let lower = p.to_ascii_lowercase();
        if !lower.ends_with(".dll") || p.contains('<') {
            continue;
        }
        let file = lower.rsplit('/').next().unwrap_or(&lower);
        if file.starts_with("system.")
            || file.starts_with("microsoft.")
            || file == "mscorlib.dll"
            || file == "netstandard.dll"
            || file.starts_with("windowsbase")
        {
            continue;
        }
        set.insert(p.clone());
    }
    set.into_iter().take(5).collect()
}

fn is_non_js_rule(rule_id: &str) -> bool {
    [
        "NREA-EFUSE-",
        "NREA-DEX-",
        "NREA-IOSTORE-",
        "NREA-UNITYFS-",
        "NREA-NATIVE-",
        "NREA-PAK-",
        "NREA-PCK-",
        "NREA-APK-",
        "NREA-IOS-",
        "NREA-JAR-",
        "NREA-PY-",
        "NREA-TAURI-",
        "NREA-IL2CPP-",
    ]
    .iter()
    .any(|prefix| rule_id.starts_with(prefix))
}

fn add_platform_actions(ctx: &PlanContext<'_>, drafts: &mut Vec<DraftAction>) {
    let rule_ids = ctx.all_rule_ids;
    let code_rules = ctx.code_rule_ids;
    let harden_rules_vec: Vec<String> = if code_rules.is_empty() {
        rule_ids
            .iter()
            .filter(|r| !is_non_js_rule(r))
            .cloned()
            .collect()
    } else {
        code_rules.to_vec()
    };
    let harden_rules: &[String] = &harden_rules_vec;
    let push_rules = |d: DraftAction, ids: &[String]| -> DraftAction {
        let mut d = d;
        for r in ids {
            d.rule_ids.insert(r.clone());
        }
        d
    };

    match ctx.platform {
        Platform::Js | Platform::Electron => {
            let target = ctx
                .runtime_js
                .first()
                .cloned()
                .unwrap_or_else(|| "<app.js>".into());
            let targets: Vec<String> = if ctx.runtime_js.is_empty() {
                harden_rules.to_vec()
            } else {
                ctx.runtime_js.to_vec()
            };
            if !harden_rules.is_empty() {
                let p_terser = policy_bump(
                    if ctx.risk_level == "critical" || ctx.risk_level == "high" {
                        1
                    } else {
                        2
                    },
                    ctx.policy,
                );
                let mut terser = push_rules(
                    DraftAction::new(
                        p_terser,
                        "harden",
                        "Minify and mangle JavaScript runtime bundles with Terser",
                        "Transform runtime bundles with nrea harden js-terser (Terser minify + identifier mangling) to raise reconstruction effort. Requires Terser on PATH or --tool-dir; run functional tests after hardening. Minification is not secrecy.",
                    )
                    .command(harden_command("js-terser", &target, ctx.policy))
                    .reversible(true)
                    .automated(true),
                    harden_rules,
                );
                for t in &targets {
                    terser.targets.insert(t.clone());
                }
                drafts.push(terser);

                let p_obf = policy_bump(
                    if ctx.risk_level == "critical" || ctx.risk_level == "high" {
                        1
                    } else {
                        2
                    },
                    ctx.policy,
                );
                let mut obf = push_rules(
                    DraftAction::new(
                        p_obf,
                        "harden",
                        "Apply stronger JavaScript obfuscation with javascript-obfuscator",
                        "Transform runtime bundles with nrea harden js-obfuscator (identifier renaming, string array, control-flow flattening). Requires javascript-obfuscator on PATH or --tool-dir; run functional tests and benchmark after hardening. Obfuscation raises effort only and is not a boundary.",
                    )
                    .command(harden_command("js-obfuscator", &target, ctx.policy))
                    .reversible(true)
                    .automated(true),
                    harden_rules,
                );
                for t in &targets {
                    obf.targets.insert(t.clone());
                }
                drafts.push(obf);
            }

            if !code_rules.is_empty() {
                let p_iso = policy_bump(1, ctx.policy);
                let mut iso = push_rules(
                    DraftAction::new(
                        p_iso,
                        "server-isolation",
                        "Move pricing, entitlement, and secret logic server-side",
                        "Client-side pricing, entitlement, licensing, and secret logic in JavaScript/Electron can be read and patched. Keep authoritative decisions and secrets on a server you control; treat client checks as tamper evidence only. See docs/server-isolation.md and fixtures/server-isolation-demo/.",
                    )
                    .reversible(true)
                    .automated(false),
                    code_rules,
                );
                for t in &targets {
                    iso.targets.insert(t.clone());
                }
                drafts.push(iso);
            }

            if ctx.platform == Platform::Electron {
                let asar_targets: Vec<String> = ctx
                    .finding_paths
                    .iter()
                    .filter(|p| p.to_ascii_lowercase().ends_with(".asar"))
                    .cloned()
                    .collect();
                let mut scan_action = push_rules(
                    DraftAction::new(
                        policy_bump(2, ctx.policy),
                        "manual-review",
                        "Re-scan the Electron ASAR archive and rebuild without exposed entries",
                        "The Electron ASAR adapter (experimental) inspects archive entries read-only. NREA does not rewrite ASAR archives, Electron binaries, or fuse flags, and does not inspect Electron/V8 bytecode; rebuild the archive without source maps, dev configs, docs, or sources, then re-scan.",
                    )
                    .command("node integrations/electron/scan-asar.mjs <app.asar> --json <asar-scan.json>")
                    .reversible(true)
                    .automated(false),
                    rule_ids,
                );
                if asar_targets.is_empty() {
                    for r in rule_ids {
                        scan_action.targets.insert(r.clone());
                    }
                } else {
                    for t in asar_targets {
                        scan_action.targets.insert(t);
                    }
                }
                drafts.push(scan_action);

                let fuse_targets: Vec<String> = ctx
                    .finding_paths
                    .iter()
                    .filter(|p| {
                        let lower = p.to_ascii_lowercase();
                        lower.contains("electron")
                            || lower.ends_with(".exe")
                            || lower.ends_with(".dll")
                            || lower.ends_with(".dylib")
                            || lower.ends_with(".app")
                    })
                    .cloned()
                    .collect();
                let mut fuse_action = push_rules(
                    DraftAction::new(
                        policy_bump(2, ctx.policy),
                        "manual-review",
                        "Re-scan Electron fuse states with the fuse adapter after each package/sign",
                        "The Electron fuse adapter (experimental) parses Electron binary fuse sentinel/wire states read-only (NREA-EFUSE-001..014). Fuses are package-time flags, not encryption or signing; OS-level code signing/notarization is what protects them from being flipped back. Apply fuse changes before signing and re-run the adapter after each package/sign. NREA does not rewrite Electron binaries, verify code signatures, or inspect V8 bytecode.",
                    )
                    .command("node integrations/electron/scan-fuses.mjs <release-dir> --json <fuse-scan.json>")
                    .reversible(true)
                    .automated(false),
                    rule_ids,
                );
                if fuse_targets.is_empty() {
                    for r in rule_ids {
                        fuse_action.targets.insert(r.clone());
                    }
                } else {
                    for t in fuse_targets {
                        fuse_action.targets.insert(t);
                    }
                }
                drafts.push(fuse_action);
            }
        }
        Platform::Dotnet => {
            let target = ctx
                .runtime_dotnet
                .first()
                .cloned()
                .unwrap_or_else(|| "<App.dll>".into());
            let targets: Vec<String> = if ctx.runtime_dotnet.is_empty() {
                rule_ids.to_vec()
            } else {
                ctx.runtime_dotnet.to_vec()
            };
            let p = policy_bump(
                if ctx.risk_level == "critical" || ctx.risk_level == "high" {
                    1
                } else {
                    2
                },
                ctx.policy,
            );
            let mut obf = push_rules(
                DraftAction::new(
                    p,
                    "harden",
                    "Obfuscate .NET assemblies with Obfuscar",
                    "Transform managed assemblies with nrea harden dotnet-obfuscar (symbol renaming, string hiding, metadata suppression). Requires Obfuscar on PATH or --tool-dir; keep the Mapping archive private; run functional tests. Obfuscar is incompatible with single-file publish and obfuscation is not absolute protection.",
                )
                .command(harden_command("dotnet-obfuscar", &target, ctx.policy))
                .reversible(true)
                .automated(true),
                rule_ids,
            );
            for t in &targets {
                obf.targets.insert(t.clone());
            }
            drafts.push(obf);

            let mut build = push_rules(
                DraftAction::new(
                    p,
                    "build-config",
                    "Publish .NET release trimmed or Native AOT without symbols",
                    "Trimming and Native AOT reduce managed metadata and symbol exposure but are not obfuscation. Keep PDBs private, publish without DebugType=portable, and run functional tests. Use single-file publish instead of Obfuscar, not together with it.",
                )
                .snippet(
                    "dotnet publish -c Release -o <publish-dir> -p:PublishTrimmed=true -p:SelfContained=true -p:TrimMode=partial -p:DebugType=none -p:DebugSymbols=false\ndotnet publish -c Release -o <publish-dir> -p:PublishAot=true -p:StripSymbols=true -p:DebugType=none -p:DebugSymbols=false",
                )
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in &targets {
                build.targets.insert(t.clone());
            }
            drafts.push(build);
        }
        Platform::Tauri => {
            let mut scan_action = push_rules(
                DraftAction::new(
                    policy_bump(2, ctx.policy),
                    "manual-review",
                    "Scan the Tauri v2 release/config with the Tauri adapter after each build",
                    "The Tauri adapter (experimental) inspects Tauri v2 configuration, capability files, and release-tree files read-only (NREA-TAURI-001..018, 030..037, 040..050, 060); checks are static heuristics only. NREA does not build or run the Tauri app, verify updater signatures, or rewrite bundles/installers. Re-run the adapter after every build.",
                )
                .command(TAURI_SCAN_COMMAND)
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            if ctx.finding_paths.is_empty() {
                for r in rule_ids {
                    scan_action.targets.insert(r.clone());
                }
            } else {
                for t in ctx.finding_paths {
                    scan_action.targets.insert(t.clone());
                }
            }
            drafts.push(scan_action);

            let mut build = push_rules(
                DraftAction::new(
                    policy_bump(
                        if ctx.risk_level == "critical" || ctx.risk_level == "high" {
                            1
                        } else {
                            2
                        },
                        ctx.policy,
                    ),
                    "build-config",
                    "Harden Tauri v2 configuration, capabilities, and release contents",
                    "Build release configuration with withGlobalTauri disabled, a restrictive app.security.csp (no unsafe-eval/unsafe-inline/wildcards), dangerousDisableAssetCspModification disabled, freezePrototype enabled, devtools/devUrl excluded, the asset protocol disabled or narrowly scoped, updater HTTPS endpoints with a configured public key, and minimal capability permissions/scopes bound to named windows. Exclude source maps, frontend/Rust sources, Cargo manifests, dev configs/.env, internal docs, debug symbols, and key material from release trees. Keep authoritative logic and secrets server-side; a key shipped to clients is not secrecy. NREA reports exposures only and does not rewrite Tauri bundles or verify updater signatures.",
                )
                .snippet(
                    "// tauri.conf.json (release)\n\"app\": { \"withGlobalTauri\": false, \"security\": { \"csp\": \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\", \"freezePrototype\": true, \"dangerousDisableAssetCspModification\": false, \"assetProtocol\": { \"enable\": false } } }\n// capabilities: minimal allow-* permissions with narrow scopes bound to named windows/webviews; no shell execute/spawn\n// updater: https:// endpoints + plugins.updater.pubkey set (private key kept out of the build)",
                )
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            if ctx.finding_paths.is_empty() {
                build.targets.insert("<tauri-release>".into());
            } else {
                for t in ctx.finding_paths {
                    build.targets.insert(t.clone());
                }
            }
            drafts.push(build);
        }
        Platform::Unity => {
            let il2cpp_rules: Vec<String> = rule_ids
                .iter()
                .filter(|r| r.starts_with("NREA-IL2CPP-"))
                .cloned()
                .collect();
            if !il2cpp_rules.is_empty() {
                let mut scan_action = push_rules(
                    DraftAction::new(
                        policy_bump(2, ctx.policy),
                        "manual-review",
                        "Re-scan the Unity IL2CPP release with the metadata adapter after each build",
                        "The Unity IL2CPP adapter (experimental) parses global-metadata.dat versions 27/29/31 and the release layout metadata-only, read-only (NREA-IL2CPP-001..008). IL2CPP metadata is readable by design; no disassembly, decompilation, decryption, or rewriting is performed, and uninspected/unsupported metadata fails closed. Re-run the adapter after every build.",
                    )
                    .command(IL2CPP_SCAN_COMMAND)
                    .reversible(true)
                    .automated(false),
                    &il2cpp_rules,
                );
                let il2cpp_targets: Vec<String> = ctx
                    .finding_paths
                    .iter()
                    .filter(|p| {
                        let lower = p.to_ascii_lowercase();
                        lower.contains("global-metadata")
                            || lower.contains("il2cpp")
                            || lower.contains("backupthisfolder")
                            || lower.ends_with(".pdb")
                            || lower.ends_with(".dsym")
                    })
                    .cloned()
                    .collect();
                if il2cpp_targets.is_empty() {
                    for r in &il2cpp_rules {
                        scan_action.targets.insert(r.clone());
                    }
                } else {
                    for t in il2cpp_targets {
                        scan_action.targets.insert(t);
                    }
                }
                drafts.push(scan_action);
            }

            let p = policy_bump(
                if ctx.risk_level == "critical" || ctx.risk_level == "high" {
                    1
                } else {
                    2
                },
                ctx.policy,
            );
            let mut build = push_rules(
                DraftAction::new(
                    p,
                    "build-config",
                    "Enable Unity IL2CPP, High managed stripping, and Strip Engine Code",
                    "IL2CPP plus High managed stripping and stripEngineCode shrink the player and raise reconstruction effort, but managed/IL2CPP logic remains inspectable. The IL2CPP player module must be installed in the Unity editor. Never ship the *_BackUpThisFolder_ButDontShipItWithYourGame backup folder (it contains generated C++ and PDB files); nrea protect removes/archives source and PDB files from staged copies.",
                )
                .snippet(
                    "PlayerSettings.SetScriptingBackend(NamedBuildTarget.Standalone, ScriptingImplementation.IL2CPP)\nPlayerSettings.SetIl2CppCompilerConfiguration(NamedBuildTarget.Standalone, Il2CppCompilerConfiguration.Release)\nPlayerSettings.SetManagedStrippingLevel(NamedBuildTarget.Standalone, ManagedStrippingLevel.High)\nPlayerSettings.stripEngineCode = true",
                )
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            if ctx.finding_paths.is_empty() {
                build.targets.insert("<unity-build>".into());
            } else {
                for t in ctx.finding_paths {
                    build.targets.insert(t.clone());
                }
            }
            drafts.push(build);
        }
        Platform::Unreal => {
            let mut action = push_rules(
                DraftAction::new(
                    policy_bump(if ctx.risk_level == "critical" || ctx.risk_level == "high" { 1 } else { 2 }, ctx.policy),
                    "manual-review",
                    "Scan Unreal pak/IoStore containers with the Unreal adapter and rebuild without exposed artifacts",
                    "The Unreal adapter (experimental) inspects directory exposures, pak layouts, and IoStore .utoc/.ucas metadata read-only (NREA-PAK-* and NREA-IOSTORE-001..003); NREA does not decrypt, extract, or rewrite pak/IoStore containers. Use Shipping packaging, exclude debug symbols, sources, staging directories, and editor configs, review container encryption/signing where appropriate, and keep authoritative assets and logic server-side.",
                )
                .command("node integrations/unreal/scan-unreal.mjs <release-dir> --json <unreal-scan.json>")
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                action.targets.insert(t.clone());
            }
            drafts.push(action);
        }
        Platform::Godot => {
            let mut action = push_rules(
                DraftAction::new(
                    policy_bump(if ctx.risk_level == "critical" || ctx.risk_level == "high" { 1 } else { 2 }, ctx.policy),
                    "build-config",
                    "Rebuild the Godot export without scripts, dev configs, docs, or secrets",
                    "Godot PCK auditing is built into nrea scan (format v1/v2) and is read-only; NREA does not decrypt or rewrite PCK files. Export release templates with debug disabled, exclude scripts/sources, dev configs, docs, and secrets from the PCK, and keep authoritative logic server-side.",
                )
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                action.targets.insert(t.clone());
            }
            drafts.push(action);
        }
        Platform::Android => {
            let mut scan_action = push_rules(
                DraftAction::new(
                    policy_bump(2, ctx.policy),
                    "manual-review",
                    "Scan the APK with the Android adapter after each build",
                    "The Android adapter (experimental) inspects APK/AAB archives, binary AndroidManifest, and classes*.dex metadata read-only (NREA-DEX-001..004); NREA does not disassemble/decompile bytecode, verify signing, or rewrite APKs or DEX. Re-run the adapter after every build.",
                )
                .command("node integrations/android/scan-apk.mjs <release-dir> --json <apk-scan.json>")
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                scan_action.targets.insert(t.clone());
            }
            drafts.push(scan_action);

            let dex_rules: Vec<String> = rule_ids
                .iter()
                .filter(|r| r.starts_with("NREA-DEX-"))
                .cloned()
                .collect();
            if !dex_rules.is_empty() {
                let dex_targets: Vec<String> = ctx
                    .finding_paths
                    .iter()
                    .filter(|p| {
                        let lower = p.to_ascii_lowercase();
                        lower.contains(".dex") || lower.contains(".apk") || lower.contains(".aab")
                    })
                    .cloned()
                    .collect();
                let mut iso = push_rules(
                    DraftAction::new(
                        policy_bump(1, ctx.policy),
                        "server-isolation",
                        "Keep authoritative logic and secrets server-side (DEX metadata is inspectable)",
                        "DEX debug/source/path metadata can be inspected by the Android adapter and bytecode remains disassemblable/decompilable. Stripping metadata raises effort only; keep licensing, pricing, entitlement, and secrets on a server you control and treat client checks as tamper evidence only. See docs/server-isolation.md.",
                    )
                    .reversible(true)
                    .automated(false),
                    &dex_rules,
                );
                if dex_targets.is_empty() {
                    for r in &dex_rules {
                        iso.targets.insert(r.clone());
                    }
                } else {
                    for t in dex_targets {
                        iso.targets.insert(t);
                    }
                }
                drafts.push(iso);
            }

            let mut build = push_rules(
                DraftAction::new(
                    policy_bump(if ctx.risk_level == "critical" || ctx.risk_level == "high" { 1 } else { 2 }, ctx.policy),
                    "build-config",
                    "Harden Android release builds (manifest, R8/ProGuard, DEX metadata, native stripping)",
                    "Build release variants with debuggable disabled, cleartext traffic disabled, R8/ProGuard shrinking and obfuscation enabled with debug/source metadata stripped (-g:none; avoid keeping SourceFile/LineNumberTable/LocalVariable* unless required for crash retracing), native .so libraries stripped, and never ship proguard/mapping.txt. NREA reports exposures only; it does not rewrite APKs or DEX and does not decompile bytecode.",
                )
                .snippet(
                    "android:debuggable=\"false\"\nandroid:usesCleartextTraffic=\"false\"\nminifyEnabled true\nshrinkResources true\n-g:none   # proguard-rules.pro debug-info hygiene\nstrip --strip-unneeded <lib.so>   # or link native code with -s",
                )
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                build.targets.insert(t.clone());
            }
            drafts.push(build);
        }
        Platform::Ios => {
            let mut scan_action = push_rules(
                DraftAction::new(
                    policy_bump(2, ctx.policy),
                    "manual-review",
                    "Scan the IPA with the iOS adapter after each build",
                    "The iOS adapter (experimental) inspects IPA archives, plists, and provisioning profiles read-only; it does not disassemble Mach-O, verify signing, or rewrite IPAs. Re-run the adapter after every build.",
                )
                .command("node integrations/ios/scan-ipa.mjs <release-dir> --json <ipa-scan.json>")
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                scan_action.targets.insert(t.clone());
            }
            drafts.push(scan_action);

            let mut build = push_rules(
                DraftAction::new(
                    policy_bump(if ctx.risk_level == "critical" || ctx.risk_level == "high" { 1 } else { 2 }, ctx.policy),
                    "build-config",
                    "Harden iOS release builds (Release config, no get-task-allow, strip symbols)",
                    "Build with the Release configuration (no get-task-allow=true), use a distribution provisioning profile, enable Strip Debug Symbols During Copy / Strip Linked Product, and exclude .env, dev configs, sources, source maps, and internal notes from Copy Bundle Resources. NREA does not rewrite IPAs.",
                )
                .snippet(
                    "get-task-allow = false\nStrip Debug Symbols During Copy = Yes\nStrip Linked Product = Yes",
                )
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                build.targets.insert(t.clone());
            }
            drafts.push(build);
        }
        Platform::Python => {
            let mut scan_action = push_rules(
                DraftAction::new(
                    policy_bump(2, ctx.policy),
                    "manual-review",
                    "Scan the Python release with the Python adapter after each build",
                    "The Python adapter (experimental) inspects bounded .pyc headers and strings read-only without executing or disassembling code. Re-run the adapter after every build.",
                )
                .command("node integrations/python/scan-python.mjs <release-dir> --json <python-scan.json>")
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                scan_action.targets.insert(t.clone());
            }
            drafts.push(scan_action);

            let mut build = push_rules(
                DraftAction::new(
                    policy_bump(if ctx.risk_level == "critical" || ctx.risk_level == "high" { 1 } else { 2 }, ctx.policy),
                    "build-config",
                    "Ship a minimal Python release without sources, tests, dev configs, or docs",
                    "Exclude .py sources, tests, dev configs, internal docs, and build metadata; .pyc bytecode is decompilable and retains identifiers and source paths, so keep authoritative logic server-side. nrea protect removes loose source/config/doc files from staged copies.",
                )
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                build.targets.insert(t.clone());
            }
            drafts.push(build);
        }
        Platform::Web => {
            let mut scan_action = push_rules(
                DraftAction::new(
                    policy_bump(2, ctx.policy),
                    "manual-review",
                    "Scan the web bundle with the web adapter after each build",
                    "The web adapter (experimental) is a bounded read-only heuristic analyzer for source maps, dev markers, secrets, and advisories; it does not rewrite bundles. Re-run the adapter after every build.",
                )
                .command("node integrations/web/scan-web.mjs <release-dir> --json <web-scan.json>")
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                scan_action.targets.insert(t.clone());
            }
            drafts.push(scan_action);

            let mut build = push_rules(
                DraftAction::new(
                    policy_bump(if ctx.risk_level == "critical" || ctx.risk_level == "high" { 1 } else { 2 }, ctx.policy),
                    "build-config",
                    "Ship a production web build without source maps, dev markers, or internal comments",
                    "Disable production source maps (or strip sourcesContent), remove dev/HMR markers, debugger statements, and internal TODO/FIXME comments, and move pricing/entitlement/secret logic server-side. Minification and obfuscation raise effort only.",
                )
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                build.targets.insert(t.clone());
            }
            drafts.push(build);
        }
        Platform::Java => {
            let mut build = push_rules(
                DraftAction::new(
                    policy_bump(if ctx.risk_level == "critical" || ctx.risk_level == "high" { 1 } else { 2 }, ctx.policy),
                    "build-config",
                    "Rebuild Java classes with javac -g:none and consider R8/ProGuard",
                    "javac -g:none removes SourceFile, LineNumberTable, and LocalVariableTable attributes; it does not hide logic. Consider ProGuard or R8 for shrinking and identifier renaming. NREA audits JARs read-only and does not rewrite them.",
                )
                .snippet("javac -g:none -encoding UTF-8 -d <classes-dir> <sources>\n# Consider ProGuard or R8 for shrinking and identifier renaming (external build step).")
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                build.targets.insert(t.clone());
            }
            drafts.push(build);
        }
        Platform::Native => {
            let mut build = push_rules(
                DraftAction::new(
                    policy_bump(if ctx.risk_level == "critical" || ctx.risk_level == "high" { 1 } else { 2 }, ctx.policy),
                    "build-config",
                    "Rebuild native binaries stripped and without debug metadata",
                    "NREA audits PE/ELF/Mach-O metadata read-only (debug sections, symbols, PE export-directory names and ELF .dynsym defined exports) and never rewrites native binaries. Rebuild with stripped symbols (for example the verified GCC flags in docs/native-hardening.md), export only reviewed public API (PE .def/__declspec(dllexport); ELF -fvisibility=hidden), remove loose .pdb/.debug files, and keep secrets and authoritative logic server-side. Exported-symbol findings are Low advisories, not secrets; Mach-O exports trie parsing is not supported.",
                )
                .snippet("gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <binary> <source>\n# Windows/MSVC: rebuild Release without debug symbols, export only reviewed public API, and do not ship .pdb files.")
                .reversible(true)
                .automated(false),
                rule_ids,
            );
            for t in ctx.finding_paths {
                build.targets.insert(t.clone());
            }
            drafts.push(build);
        }
        Platform::Generic => {}
    }
}

fn finalize_actions(drafts: Vec<DraftAction>) -> Vec<PlanAction> {
    let mut drafts = drafts;
    drafts.sort_by(|a, b| {
        let at: Vec<&String> = a.targets.iter().collect();
        let bt: Vec<&String> = b.targets.iter().collect();
        let ar: Vec<&String> = a.rule_ids.iter().collect();
        let br: Vec<&String> = b.rule_ids.iter().collect();
        (
            a.priority,
            category_order(&a.category),
            a.title.as_str(),
            at,
            ar,
            a.command.as_deref().unwrap_or(""),
            a.rationale.as_str(),
        )
            .cmp(&(
                b.priority,
                category_order(&b.category),
                b.title.as_str(),
                bt,
                br,
                b.command.as_deref().unwrap_or(""),
                b.rationale.as_str(),
            ))
    });

    let mut actions = Vec::new();
    let mut seen_full: BTreeSet<String> = BTreeSet::new();
    let mut used_ids: BTreeMap<String, usize> = BTreeMap::new();
    for d in drafts {
        let targets: Vec<String> = d.targets.into_iter().take(MAX_TARGETS_PER_ACTION).collect();
        let rule_ids: Vec<String> = d.rule_ids.into_iter().take(MAX_RULES_PER_ACTION).collect();
        let key = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            d.priority,
            d.category,
            d.title,
            targets.join(","),
            rule_ids.join(","),
            d.rationale,
            d.command.as_deref().unwrap_or(""),
            d.snippet.as_deref().unwrap_or(""),
            d.reversible,
            d.automated_by_nrea
        );
        if !seen_full.insert(key.clone()) {
            continue;
        }
        let digest = hex::encode(Sha256::digest(key.as_bytes()));
        let base_id = format!("ACT-{}", &digest[..12]);
        let count = used_ids.entry(base_id.clone()).or_insert(0);
        *count += 1;
        let id = if *count == 1 {
            base_id
        } else {
            format!("{base_id}-{}", *count)
        };
        actions.push(PlanAction {
            id,
            priority: priority_label(d.priority).into(),
            category: d.category,
            title: d.title,
            targets,
            rule_ids,
            rationale: d.rationale,
            command: d.command,
            snippet: d.snippet,
            reversible: d.reversible,
            automated_by_nrea: d.automated_by_nrea,
        });
    }
    actions
}

fn build_summary(findings: &[InputFinding], actions: &[PlanAction], risk: &str) -> PlanSummary {
    let by_sev = severity_counts(findings);
    let mut by_rule_map: BTreeMap<String, usize> = BTreeMap::new();
    for f in findings {
        *by_rule_map.entry(f.rule_id.clone()).or_insert(0) += 1;
    }
    let findings_by_rule = by_rule_map
        .into_iter()
        .map(|(rule_id, count)| RuleCount { rule_id, count })
        .collect();

    let mut p = PriorityCounts {
        p0: 0,
        p1: 0,
        p2: 0,
        p3: 0,
    };
    let mut cat_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut automated = 0usize;
    for a in actions {
        match a.priority.as_str() {
            "P0" => p.p0 += 1,
            "P1" => p.p1 += 1,
            "P2" => p.p2 += 1,
            _ => p.p3 += 1,
        }
        *cat_map.entry(a.category.clone()).or_insert(0) += 1;
        if a.automated_by_nrea {
            automated += 1;
        }
    }
    let mut actions_by_category: Vec<CategoryCount> = cat_map
        .into_iter()
        .map(|(category, count)| CategoryCount { category, count })
        .collect();
    actions_by_category.sort_by_key(|c| (category_order(&c.category), c.category.clone()));

    PlanSummary {
        risk_level: risk.to_string(),
        findings_total: findings.len(),
        findings_by_severity: by_sev,
        findings_by_rule,
        actions_total: actions.len(),
        actions_by_priority: p,
        actions_by_category,
        automated_actions: automated,
    }
}

fn build_capabilities(platform: Platform) -> Vec<PlanCapability> {
    let mut caps = vec![
        PlanCapability {
            id: "exposure-scan".into(),
            name: "Built-in exposure scanner (nrea scan)".into(),
            status: "supported".into(),
            detail: "Produced the input findings. The planner only reads the scan report.".into(),
        },
        PlanCapability {
            id: "staged-protection".into(),
            name: "Staged protection (nrea protect)".into(),
            status: "supported".into(),
            detail: "Copies runtime files to a new output, removes/archives exposure files, writes a deterministic SHA-256 manifest, and never modifies the source artifact.".into(),
        },
        PlanCapability {
            id: "executable-hardening-js".into(),
            name: "JavaScript hardening (nrea harden js-terser / js-obfuscator)".into(),
            status: "supported".into(),
            detail: "Transforms JS runtime bundles in a staged copy using external Terser or javascript-obfuscator; requires the tool on PATH or --tool-dir. Raises reconstruction effort only.".into(),
        },
        PlanCapability {
            id: "executable-hardening-dotnet".into(),
            name: ".NET hardening (nrea harden dotnet-obfuscar)".into(),
            status: "supported".into(),
            detail: "Transforms managed assemblies in a staged copy using external Obfuscar; requires Obfuscar on PATH or --tool-dir. Incompatible with single-file publish.".into(),
        },
        PlanCapability {
            id: "manifest-signing".into(),
            name: "Deterministic manifest, Ed25519 signing, and verification".into(),
            status: "supported".into(),
            detail: "nrea protect writes and optionally signs nrea-manifest.json; nrea verify checks file hashes and signature validity, with trust only when a trusted public key is supplied.".into(),
        },
        PlanCapability {
            id: "functional-benchmark".into(),
            name: "Functional compatibility and benchmark (nrea benchmark)".into(),
            status: "supported".into(),
            detail: "Runs a caller-provided smoke-test command and measures size, timing, and peak memory on the staged output.".into(),
        },
        PlanCapability {
            id: "asset-encryption-at-rest".into(),
            name: "Asset encryption at rest and key rotation (nrea assets)".into(),
            status: "supported".into(),
            detail: "nrea assets keygen/encrypt/decrypt/rotate use AES-256-GCM chunked streaming, keyring decryption (--keyring, up to 64 keys), and copy-then-swap re-encryption without a plaintext temporary file; nrea assets manifest/verify cover asset integrity and optional Ed25519 signatures. At-rest protection only: decrypted client assets remain extractable at runtime, and rotation does not revoke the old key.".into(),
        },
        PlanCapability {
            id: "server-isolation".into(),
            name: "Server-side isolation guidance".into(),
            status: "supported".into(),
            detail: "Reference demo and docs in fixtures/server-isolation-demo/ and docs/server-isolation.md; moving logic or secrets to a server is a product/architecture change not automated by NREA.".into(),
        },
    ];
    let (id, name, status, detail) = match platform {
        Platform::Js => (
            "platform-auditing-js",
            "JavaScript/TypeScript release auditing",
            "supported",
            "Built-in JS/TS release scanning; nrea harden supports js-terser and js-obfuscator adapters.",
        ),
        Platform::Electron => (
            "platform-auditing-electron",
            "Electron/ASAR/fuse release auditing",
            "experimental",
            "ASAR adapter integrations/electron/scan-asar.mjs and fuse adapter integrations/electron/scan-fuses.mjs (NREA-EFUSE-001..014); tested on synthetic ASAR and fuse binaries, no Electron runtime validation, no ASAR/Electron binary rewriting, and no code-signature verification. Fuses are package-time flags, not encryption or signing.",
        ),
        Platform::Tauri => (
            "platform-auditing-tauri",
            "Tauri v2 release auditing",
            "experimental",
            "Tauri adapter integrations/tauri/scan-tauri.mjs (NREA-TAURI-001..018, 030..037, 040..050, 060); static configuration/capability/frontend heuristics on synthetic fixtures only, read-only, no Tauri build/runtime validation, no updater-signature verification, and no bundle/installer rewriting.",
        ),
        Platform::Dotnet => (
            "platform-auditing-dotnet",
            ".NET release auditing",
            "supported",
            "Built-in release scanning plus nrea harden dotnet-obfuscar (Obfuscar required).",
        ),
        Platform::Unity => (
            "platform-auditing-unity",
            "Unity release auditing, IL2CPP metadata adapter, and build hook",
            "supported",
            "Unity Editor package and build hook verified; nrea scan audits build output; IL2CPP metadata adapter integrations/unity/scan-il2cpp.mjs (NREA-IL2CPP-001..008) is experimental, metadata-only, read-only (synthetic fixtures; no disassembly/decompilation/decryption/rewriting). IL2CPP/stripping build guidance only.",
        ),
        Platform::Unreal => (
            "platform-auditing-unreal",
            "Unreal Engine pak/IoStore release auditing",
            "experimental",
            "Pak and IoStore metadata adapter integrations/unreal/scan-unreal.mjs (NREA-PAK-* and NREA-IOSTORE-001..003); synthetic fixtures only, read-only, no decryption, content extraction, or pak/IoStore rewriting.",
        ),
        Platform::Godot => (
            "platform-auditing-godot",
            "Godot PCK release auditing",
            "supported",
            "Built-in bounded PCK parser in nrea scan (format v1/v2); read-only auditing, no PCK rewriting.",
        ),
        Platform::Android => (
            "platform-auditing-android",
            "Android APK/DEX release auditing",
            "experimental",
            "APK and DEX metadata adapter integrations/android/scan-apk.mjs (NREA-DEX-001..004); synthetic APK fixture, read-only, no bytecode disassembly/decompilation, signing verification, or APK/DEX rewriting.",
        ),
        Platform::Ios => (
            "platform-auditing-ios",
            "iOS IPA release auditing",
            "experimental",
            "IPA auditing adapter integrations/ios/scan-ipa.mjs; synthetic IPA fixture, read-only, no Mach-O disassembly or IPA rewriting.",
        ),
        Platform::Python => (
            "platform-auditing-python",
            "Python release auditing",
            "experimental",
            "Python adapter integrations/python/scan-python.mjs; synthetic fixture, read-only, no package rewriting.",
        ),
        Platform::Web => (
            "platform-auditing-web",
            "Web bundle release auditing",
            "experimental",
            "Web adapter integrations/web/scan-web.mjs; heuristic, read-only, no bundle rewriting.",
        ),
        Platform::Java => (
            "platform-auditing-java",
            "Java/JAR release auditing",
            "supported",
            "Built-in JAR/WAR auditing; javac -g:none build hardening verified; no JAR rewriting.",
        ),
        Platform::Native => (
            "platform-auditing-native",
            "Native PE/ELF/Mach-O metadata auditing",
            "experimental",
            "Built-in bounded PE/ELF/Mach-O metadata auditing, including PE export-directory names (NREA-NATIVE-006) and ELF .dynsym defined exports (NREA-NATIVE-007) as Low advisories; no disassembly, Mach-O exports trie parsing, or binary rewriting.",
        ),
        Platform::Generic => (
            "platform-auditing-generic",
            "Generic release directory auditing",
            "supported",
            "Built-in generic release scanning and staged protection.",
        ),
    };
    caps.push(PlanCapability {
        id: id.into(),
        name: name.into(),
        status: status.into(),
        detail: detail.into(),
    });
    caps.push(PlanCapability {
        id: "binary-and-archive-rewriting".into(),
        name: "Native binary, fuse, DEX, and archive rewriting".into(),
        status: "unsupported".into(),
        detail: "NREA never rewrites native binaries, Electron fuse flags, DEX bytecode, or packaged archives (JAR/WAR/APK/IPA/ASAR/PAK/PCK/IoStore); rebuild/repackage them with the platform toolchain. Tauri bundles/configs and Unity IL2CPP metadata/players are audited read-only and not rewritten.".into(),
    });
    caps.push(PlanCapability {
        id: "runtime-anti-tamper".into(),
        name: "Runtime anti-debug, anti-tamper, or absolute client protection".into(),
        status: "unsupported".into(),
        detail: "NREA provides exposure reduction and tamper evidence only; client-side protection cannot make software impossible to analyze.".into(),
    });
    caps
}

fn build_limitations(
    platform: Platform,
    policy: PlanPolicyProfile,
    report: &InputReport,
) -> Vec<String> {
    let mut out = vec![
        "This plan is advisory: nrea plan reads a scan report and never modifies, executes, or protects artifacts.".into(),
        "Actions marked automated_by_nrea require you to run the listed command; nrea plan executes no commands automatically.".into(),
        "Client-side protection cannot make software impossible to analyze. A determined analyst with the artifact can always observe its behavior; keep secrets and authoritative business decisions server-side.".into(),
        "NREA does not rewrite native binaries, add packers, or virtualize code; stripping native debug symbols requires rebuilding with your compiler/linker.".into(),
        "External hardening adapters require the corresponding tool on PATH or --tool-dir; missing tools fail explicitly and are never reported as clean.".into(),
        "Server-side isolation is an architecture/product change; the plan only points to docs/server-isolation.md and the reference demo.".into(),
        "NREA reports exposure and tamper evidence; it does not prove that a client is trustworthy.".into(),
    ];
    if policy == PlanPolicyProfile::Custom {
        out.push(
            "Custom policy profile: nrea plan does not load a custom policy file; it uses standard planning semantics and records the profile for auditability."
                .into(),
        );
    }
    let platform_note = match platform {
        Platform::Js => Some("Terser and javascript-obfuscator raise reconstruction effort only; small functions remain reconstructible and runtime behavior is observable."),
        Platform::Electron => Some("Electron ASAR/fuse auditing is experimental; fuses are package-time flags, not encryption or signing, and rely on OS-level code signing/notarization. NREA does not rewrite ASAR archives, Electron binaries, or fuse flags, verify code signatures, or inspect Electron/V8 bytecode."),
        Platform::Tauri => Some("Tauri v2 auditing is experimental static configuration/capability/frontend heuristics (synthetic fixtures only); no Tauri build/runtime validation, no updater-signature verification, and no bundle/installer rewriting. A key or capability shipped to clients is not secrecy; keep authoritative logic and secrets server-side."),
        Platform::Dotnet => Some(".NET trimming and Native AOT are not obfuscation; Obfuscar is incompatible with single-file publish."),
        Platform::Unity => Some("Unity IL2CPP requires the IL2CPP player module in the editor; managed stripping is not obfuscation. IL2CPP metadata auditing is experimental, metadata-only, and read-only (global-metadata.dat versions 27/29/31); metadata is readable by design and encryption/obfuscation keys shipped to clients are extractable. NREA does not disassemble, decompile, decrypt, or rewrite the player."),
        Platform::Unreal => Some("Unreal pak/IoStore auditing is experimental and read-only; no pak/IoStore decryption, content extraction, or rewriting. Encrypted IoStore contents are not inspected, and a key shipped to clients is not secrecy."),
        Platform::Godot => Some("Godot PCK auditing is read-only; NREA does not decrypt or rewrite PCK files."),
        Platform::Android => Some("Android APK/DEX metadata auditing is experimental (synthetic fixture); no bytecode disassembly/decompilation, signing verification, or APK/DEX rewriting. DEX metadata removal requires an R8/ProGuard release rebuild."),
        Platform::Ios => Some("iOS IPA auditing is experimental (synthetic fixture); no Mach-O disassembly, signing verification, or IPA rewriting."),
        Platform::Python => Some("Python bytecode is not secrecy and can be decompiled; NREA does not rewrite Python packages."),
        Platform::Web => Some("Web bundle auditing is heuristic; minification and obfuscation raise effort only."),
        Platform::Java => Some("NREA does not rewrite JAR/WAR archives; javac -g:none removes debug attributes only and logic remains inspectable."),
        Platform::Native => Some("Native auditing covers PE/ELF/Mach-O metadata only; exported-symbol findings are Low advisories, not secrets, Mach-O exports trie parsing is unsupported, and binaries are never rewritten."),
        Platform::Generic => None,
    };
    if let Some(n) = platform_note {
        out.push(n.into());
    }
    if report.findings.iter().any(is_asset_finding) {
        out.push(
            "Asset encryption at rest (nrea assets) protects stored files only: decrypted client assets remain extractable at runtime, and key rotation is copy-then-swap rather than revocation of old keys."
                .into(),
        );
    }
    if report.complete == Some(false) {
        out.push(
            "Input scan report marked completeness.complete=false; skipped or uninspectable entries may hide additional exposures."
                .into(),
        );
    }
    if let Some(note) = &report.summary_note {
        out.push(note.clone());
    }
    out
}

fn build_next_commands(actions: &[PlanAction], policy: PlanPolicyProfile) -> Vec<String> {
    let has_automated_protect = actions.iter().any(|a| {
        a.automated_by_nrea
            && a.command
                .as_deref()
                .map(|c| c.starts_with("nrea protect"))
                .unwrap_or(false)
    });
    let mut protect_dry: Vec<String> = Vec::new();
    let mut protect_apply: Vec<String> = Vec::new();
    let mut harden: Vec<String> = Vec::new();
    let mut adapters: Vec<String> = Vec::new();
    let mut verify: Vec<String> = Vec::new();
    let mut benchmark: Vec<String> = Vec::new();
    let mut other: Vec<String> = Vec::new();
    for a in actions {
        let Some(c) = &a.command else { continue };
        if c.starts_with("nrea protect") {
            if c.contains("--dry-run") {
                protect_dry.push(c.clone());
            } else {
                protect_apply.push(c.clone());
            }
        } else if c.starts_with("nrea harden") {
            harden.push(c.clone());
        } else if c.starts_with("node ") {
            adapters.push(c.clone());
        } else if c.starts_with("nrea verify") {
            verify.push(c.clone());
        } else if c.starts_with("nrea benchmark") {
            benchmark.push(c.clone());
        } else {
            other.push(c.clone());
        }
    }
    if has_automated_protect {
        protect_apply.push(protect_command(policy, false));
    }
    let mut cmds: Vec<String> = Vec::new();
    let mut push_unique = |cmd: String| {
        if !cmd.is_empty() && !cmds.contains(&cmd) {
            cmds.push(cmd);
        }
    };
    for c in protect_dry
        .into_iter()
        .chain(protect_apply)
        .chain(harden)
        .chain(adapters)
        .chain(verify)
        .chain(benchmark)
        .chain(other)
    {
        push_unique(c);
    }
    if has_automated_protect {
        push_unique(compare_command());
    }
    cmds
}

// ---------------------------------------------------------------------------
// Plan ID
// ---------------------------------------------------------------------------

fn compute_plan_id(
    report: &InputReport,
    policy: PlanPolicyProfile,
    selected: Platform,
    detected: Platform,
    platform_source: &str,
) -> String {
    #[derive(Serialize)]
    struct CanonFinding<'a> {
        rule_id: &'a str,
        severity: &'a str,
        category: &'a str,
        path: &'a str,
    }
    #[derive(Serialize)]
    struct Canonical<'a> {
        schema_version: &'static str,
        root_label: &'a str,
        report_profile: &'a str,
        policy_profile: &'a str,
        platform_selected: &'a str,
        platform_detected: &'a str,
        platform_source: &'a str,
        complete: Option<bool>,
        findings: Vec<CanonFinding<'a>>,
        assets: Vec<&'a str>,
    }
    let mut findings: Vec<CanonFinding<'_>> = report
        .findings
        .iter()
        .map(|f| CanonFinding {
            rule_id: &f.rule_id,
            severity: f.severity.as_str(),
            category: &f.category,
            path: &f.path,
        })
        .collect();
    findings.sort_by(|a, b| {
        (a.rule_id, a.path, a.category, a.severity)
            .cmp(&(b.rule_id, b.path, b.category, b.severity))
    });
    let mut assets: Vec<&str> = report.assets.iter().map(|s| s.as_str()).collect();
    assets.sort_unstable();
    let canonical = Canonical {
        schema_version: PLAN_SCHEMA_VERSION,
        root_label: &report.root_label,
        report_profile: &report.report_profile,
        policy_profile: policy.as_str(),
        platform_selected: selected.as_str(),
        platform_detected: detected.as_str(),
        platform_source,
        complete: report.complete,
        findings,
        assets,
    };
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(findings: Vec<Value>, assets: Vec<&str>) -> Value {
        json!({
            "schema_version": "1.0",
            "tool": { "name": "nrea", "version": "test" },
            "generated_utc": "2026-12-16T00:00:00Z",
            "root_label": "demo-release",
            "profile": "standard",
            "policy_name": "nrea-standard",
            "policy_schema_version": "1.0",
            "files_scanned": 3,
            "directories_scanned": 1,
            "total_bytes": 10,
            "findings": findings,
            "summary": { "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0 },
            "assets": assets.iter().map(|p| json!({"path": p, "sensitivity": "unknown", "size": 1, "sha256": "0".repeat(64), "reason": "test"})).collect::<Vec<_>>(),
            "capabilities": [],
            "completeness": { "complete": true, "skipped": [], "notes": [] },
            "limitations": []
        })
    }

    fn finding(rule: &str, severity: &str, category: &str, path: &str) -> Value {
        json!({
            "id": format!("{rule}:{path}"),
            "rule_id": rule,
            "title": "Synthetic title DO_NOT_ECHO_TITLE",
            "severity": severity,
            "category": category,
            "path": path,
            "origin": "builtin-scanner",
            "evidence": "DO_NOT_ECHO_EVIDENCE_0000",
            "remediation": "DO_NOT_ECHO_REMEDIATION_0000"
        })
    }

    fn plan(value: &Value, policy: &str, platform: &str) -> ProtectionPlan {
        plan_from_value(value, &PlanOptions::new(policy, platform)).unwrap()
    }

    #[test]
    fn platform_detection_covers_supported_stacks() {
        let cases: Vec<(&str, Vec<&str>, Vec<&str>, Platform)> = vec![
            (
                "javascript-demo",
                vec!["package.json", "app.js", "index.html"],
                vec![],
                Platform::Js,
            ),
            (
                "electron-release",
                vec!["resources/app.asar", "package.json"],
                vec![],
                Platform::Electron,
            ),
            (
                "dotnet-release",
                vec!["Nrea.Demo.dll", "Nrea.Demo.deps.json", "Nrea.Demo.pdb"],
                vec![],
                Platform::Dotnet,
            ),
            (
                "Windows64",
                vec![
                    "UnityPlayer.dll",
                    "NreaUnityDemo_Data/Managed/Assembly-CSharp.dll",
                ],
                vec![],
                Platform::Unity,
            ),
            (
                "Game",
                vec!["Content/Paks/Game-Windows.pak"],
                vec![],
                Platform::Unreal,
            ),
            ("release", vec!["game.pck"], vec![], Platform::Godot),
            (
                "release",
                vec!["nrea-android-demo.apk"],
                vec![],
                Platform::Android,
            ),
            ("release", vec!["nrea-ios-demo.ipa"], vec![], Platform::Ios),
            (
                "release",
                vec!["app.py", "pricing_engine.pyc"],
                vec![],
                Platform::Python,
            ),
            (
                "release",
                vec!["index.html", "sw.js", "assets/app.js"],
                vec![],
                Platform::Web,
            ),
            (
                "release",
                vec!["app.jar", "demo/Main.class"],
                vec![],
                Platform::Java,
            ),
            (
                "baseline",
                vec!["win/native-audit-debug.exe", "linux/native-audit-debug.elf"],
                vec![],
                Platform::Native,
            ),
            ("misc", vec!["README.txt"], vec![], Platform::Generic),
        ];
        for (root, assets, findings, expected) in cases {
            let (detected, signals) = detect_platform(
                root,
                &findings
                    .iter()
                    .map(|s| (s.to_string(), s.to_string()))
                    .collect::<Vec<_>>(),
                &assets.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            );
            assert_eq!(detected, expected, "root={root} assets={assets:?}");
            assert!(!signals.is_empty());
        }
    }

    #[test]
    fn rule_ids_override_extension_detection() {
        let (p, _) = detect_platform(
            "release",
            &[("NREA-PCK-001".into(), "game.pck".into())],
            &[],
        );
        assert_eq!(p, Platform::Godot);
        let (p, _) = detect_platform(
            "release",
            &[("NREA-WEB-ARCH-001".into(), "app.js".into())],
            &[],
        );
        assert_eq!(p, Platform::Web);
    }

    #[test]
    fn core_rules_map_to_expected_actions() {
        let value = report(
            vec![
                finding("NREA-MAP-001", "high", "source-map-exposure", "app.js.map"),
                finding("NREA-SRC-001", "high", "source-exposure", "src/app.js"),
                finding("NREA-CFG-001", "high", "config-exposure", "config/dev.json"),
                finding(
                    "NREA-DOC-001",
                    "medium",
                    "documentation-exposure",
                    "docs/notes.md",
                ),
                finding(
                    "NREA-DBG-001",
                    "medium",
                    "debug-symbol-exposure",
                    "debug/app.pdb",
                ),
                finding(
                    "NREA-ASSET-001",
                    "medium",
                    "asset-exposure",
                    "assets/private.dat",
                ),
                finding("NREA-ARCH-001", "low", "architecture-advisory", "app.js"),
                finding("NREA-INT-001", "low", "integrity-missing", "."),
                finding("NREA-SEC-004", "high", "secret-exposure", ".env"),
            ],
            vec!["app.js", "package.json", "src/app.js"],
        );
        let p = plan(&value, "standard", "auto");
        assert_eq!(p.platform.selected, "js");
        let cat_for = |rule: &str| -> Vec<String> {
            p.actions
                .iter()
                .filter(|a| a.rule_ids.iter().any(|r| r == rule))
                .map(|a| a.category.clone())
                .collect()
        };
        assert!(cat_for("NREA-MAP-001").contains(&"archive".to_string()));
        assert!(cat_for("NREA-SRC-001").contains(&"remove".to_string()));
        assert!(cat_for("NREA-CFG-001").contains(&"remove".to_string()));
        assert!(cat_for("NREA-DBG-001").contains(&"strip-debug".to_string()));
        assert!(cat_for("NREA-ASSET-001").contains(&"archive".to_string()));
        assert!(cat_for("NREA-ARCH-001").contains(&"server-isolation".to_string()));
        assert!(cat_for("NREA-INT-001").contains(&"verify".to_string()));
        assert!(cat_for("NREA-SEC-004").contains(&"manual-review".to_string()));
        let secret = p
            .actions
            .iter()
            .find(|a| a.rule_ids.iter().any(|r| r == "NREA-SEC-004"))
            .unwrap();
        assert_eq!(secret.priority, "P0");
        assert!(!secret.automated_by_nrea);
        assert!(cat_for("NREA-DOC-001").contains(&"remove".to_string()));
        // Platform-specific JS actions exist.
        assert!(p
            .actions
            .iter()
            .any(|a| a.category == "harden"
                && a.command.as_deref().unwrap_or("").contains("js-terser")));
        assert!(p.actions.iter().any(|a| a.category == "harden"
            && a.command.as_deref().unwrap_or("").contains("js-obfuscator")));
        assert!(p.actions.iter().any(|a| a.category == "server-isolation"));
        assert!(p.actions.iter().any(|a| a.category == "verify"));
        assert!(p.actions.iter().any(|a| a.category == "benchmark"));
    }

    #[test]
    fn native_and_archive_findings_are_not_marked_automated_protect() {
        let value = report(
            vec![
                finding(
                    "NREA-NATIVE-002",
                    "high",
                    "debug-symbol-exposure",
                    "win/app.exe",
                ),
                finding(
                    "NREA-APK-008",
                    "high",
                    "debug-configuration",
                    "app.apk!AndroidManifest.xml",
                ),
                finding(
                    "NREA-APK-001",
                    "high",
                    "source-exposure",
                    "app.apk!assets/src/Main.java",
                ),
                finding("NREA-JAR-002", "medium", "debug-symbol-exposure", "app.jar"),
            ],
            vec!["win/app.exe", "app.apk", "app.jar"],
        );
        let p = plan(&value, "standard", "auto");
        for a in &p.actions {
            if a.rule_ids.iter().any(|r| {
                r.starts_with("NREA-NATIVE-")
                    || r.starts_with("NREA-APK-")
                    || r.starts_with("NREA-JAR-")
            }) {
                assert!(
                    !a.automated_by_nrea,
                    "action {} should be manual guidance",
                    a.id
                );
                assert!(
                    a.command.is_none() || !a.command.as_deref().unwrap().contains("nrea protect")
                );
            }
        }
        assert!(p.actions.iter().any(|a| a
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("javac -g:none")));
        assert!(p.actions.iter().any(|a| a
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("android:debuggable")));
    }

    #[test]
    fn platform_guidance_commands_use_real_flags_and_adapters() {
        let dotnet = plan(
            &report(
                vec![finding(
                    "NREA-ARCH-001",
                    "low",
                    "architecture-advisory",
                    "App.dll",
                )],
                vec!["App.dll", "App.deps.json", "App.pdb"],
            ),
            "standard",
            "auto",
        );
        assert_eq!(dotnet.platform.selected, "dotnet");
        assert!(dotnet.actions.iter().any(|a| a
            .command
            .as_deref()
            .unwrap_or("")
            .contains("--adapter dotnet-obfuscar")));
        assert!(dotnet.actions.iter().any(|a| a
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("PublishAot=true")));

        let unity = plan(
            &report(
                vec![
                    finding("NREA-INT-001", "low", "integrity-missing", "."),
                    finding("NREA-CFG-001", "high", "config-exposure", "config/dev.json"),
                ],
                vec!["UnityPlayer.dll"],
            ),
            "standard",
            "unity",
        );
        assert!(unity.actions.iter().any(|a| a
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("ManagedStrippingLevel.High")));
        assert!(unity.actions.iter().any(|a| a
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("stripEngineCode = true")));

        let android = plan(
            &report(
                vec![finding(
                    "NREA-APK-008",
                    "high",
                    "debug-configuration",
                    "app.apk!AndroidManifest.xml",
                )],
                vec!["app.apk"],
            ),
            "standard",
            "auto",
        );
        assert!(android.actions.iter().any(|a| a
            .command
            .as_deref()
            .unwrap_or("")
            .contains("integrations/android/scan-apk.mjs")));
        assert!(android.actions.iter().any(|a| a
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("minifyEnabled true")));

        let java = plan(
            &report(
                vec![finding(
                    "NREA-JAR-002",
                    "medium",
                    "debug-symbol-exposure",
                    "app.jar",
                )],
                vec!["app.jar"],
            ),
            "standard",
            "auto",
        );
        assert!(java.actions.iter().any(|a| a
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("javac -g:none")));

        let web = plan(
            &report(
                vec![finding(
                    "NREA-WEB-001",
                    "high",
                    "source-map-exposure",
                    "assets/app.js.map",
                )],
                vec!["index.html", "assets/app.js"],
            ),
            "standard",
            "auto",
        );
        assert!(web.actions.iter().any(|a| a
            .command
            .as_deref()
            .unwrap_or("")
            .contains("integrations/web/scan-web.mjs")));

        let native = plan(
            &report(
                vec![finding(
                    "NREA-NATIVE-001",
                    "medium",
                    "debug-symbol-exposure",
                    "bin/app.elf",
                )],
                vec!["bin/app.elf"],
            ),
            "standard",
            "auto",
        );
        assert!(native.actions.iter().any(|a| a
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("-fvisibility=hidden")));
    }

    #[test]
    fn web_advisory_rules_map_specific_actions() {
        let p = plan(
            &report(
                vec![
                    finding(
                        "NREA-WEB-018",
                        "low",
                        "html-integrity-advisory",
                        "index.html",
                    ),
                    finding(
                        "NREA-WEB-020",
                        "info",
                        "bundle-size-advisory",
                        "assets/app.js",
                    ),
                ],
                vec!["index.html", "assets/app.js"],
            ),
            "standard",
            "auto",
        );
        let crossorigin = action_for(&p, "NREA-WEB-018");
        let crossorigin_action = crossorigin
            .iter()
            .find(|a| a.title.contains("crossorigin"))
            .expect("NREA-WEB-018 should map to a crossorigin-specific action");
        assert!(crossorigin_action.rationale.contains("CORS"));
        let bundle = action_for(&p, "NREA-WEB-020");
        let bundle_action = bundle
            .iter()
            .find(|a| a.title.contains("bundle size"))
            .expect("NREA-WEB-020 should map to a bundle-size action");
        assert!(bundle_action.rationale.contains("obfuscation"));
        assert!(!bundle_action
            .rationale
            .contains("No automated NREA action mapping"));
    }

    #[test]
    fn deterministic_output_and_stable_ids_regardless_of_finding_order() {
        let f1 = finding("NREA-MAP-001", "high", "source-map-exposure", "app.js.map");
        let f2 = finding("NREA-SRC-001", "high", "source-exposure", "src/app.js");
        let f3 = finding("NREA-INT-001", "low", "integrity-missing", ".");
        let a = report(
            vec![f1.clone(), f2.clone(), f3.clone()],
            vec!["app.js", "package.json", "src/app.js"],
        );
        let b = report(
            vec![f3, f2, f1],
            vec!["src/app.js", "package.json", "app.js"],
        );
        let pa = plan(&a, "standard", "auto");
        let pb = plan(&b, "standard", "auto");
        assert_eq!(pa.plan_id, pb.plan_id);
        assert_eq!(pa.actions, pb.actions);
        assert_eq!(
            serde_json::to_string(&pa).unwrap(),
            serde_json::to_string(&pb).unwrap()
        );
        // Re-running the same input yields byte-identical JSON.
        let pa2 = plan(&a, "standard", "auto");
        assert_eq!(
            serde_json::to_string(&pa).unwrap(),
            serde_json::to_string(&pa2).unwrap()
        );
    }

    #[test]
    fn output_has_no_absolute_paths_or_echoed_secrets() {
        let value = json!({
            "schema_version": "1.0",
            "tool": { "name": "nrea", "version": "test" },
            "generated_utc": "2026-12-16T00:00:00Z",
            "root_label": "C:/example/Users/demo/release",
            "profile": "standard",
            "policy_name": "nrea-standard",
            "policy_schema_version": "1.0",
            "files_scanned": 1,
            "directories_scanned": 1,
            "total_bytes": 1,
            "findings": [{
                "id": "NREA-SEC-004:C:/example/Users/demo/release/.env",
                "rule_id": "NREA-SEC-004",
                "title": "DO_NOT_ECHO_TITLE",
                "severity": "high",
                "category": "secret-exposure",
                "path": "C:/example/Users/demo/release/.env",
                "origin": "builtin-scanner",
                "evidence": "DO_NOT_ECHO_EVIDENCE",
                "remediation": "DO_NOT_ECHO_REMEDIATION"
            }, {
                "id": "NREA-SRC-001:/home/demo/release/src/app.js",
                "rule_id": "NREA-SRC-001",
                "title": "DO_NOT_ECHO_TITLE",
                "severity": "high",
                "category": "source-exposure",
                "path": "/home/demo/release/src/app.js",
                "origin": "builtin-scanner",
                "evidence": "DO_NOT_ECHO_EVIDENCE",
                "remediation": "DO_NOT_ECHO_REMEDIATION"
            }],
            "summary": { "critical": 0, "high": 2, "medium": 0, "low": 0, "info": 0, "total": 2 },
            "assets": [],
            "capabilities": [],
            "completeness": { "complete": true, "skipped": [], "notes": [] },
            "limitations": []
        });
        let p = plan(&value, "standard", "auto");
        let json_text = serde_json::to_string(&p).unwrap();
        let md = render_markdown(&p);
        for text in [&json_text, &md] {
            assert!(!text.contains("C:/example"), "drive path leaked: {text}");
            assert!(!text.contains("/home/demo"), "posix home path leaked");
            assert!(!text.contains("DO_NOT_ECHO"), "input evidence/title leaked");
            assert!(!text.contains("Users/demo"));
        }
        assert_eq!(p.source.root_label, "release");
        let secret = p
            .actions
            .iter()
            .find(|a| a.rule_ids.iter().any(|r| r == "NREA-SEC-004"))
            .unwrap();
        assert_eq!(secret.targets, vec![".env".to_string()]);
    }

    #[test]
    fn malformed_inputs_fail_clearly() {
        let opts = PlanOptions::new("standard", "auto");
        assert!(plan_from_json_str("{not json", &opts)
            .unwrap_err()
            .contains("invalid scan report JSON"));
        let dup =
            r#"{"schema_version":"1.0","schema_version":"1.0","root_label":"x","findings":[]}"#;
        assert!(plan_from_json_str(dup, &opts)
            .unwrap_err()
            .contains("duplicate JSON object key"));
        let empty = json!({});
        let err = plan_from_value(&empty, &opts).unwrap_err();
        assert!(err.contains("schema_version"), "err={err}");
        let wrong_schema = json!({ "schema_version": "9.9", "root_label": "x", "findings": [] });
        assert!(plan_from_value(&wrong_schema, &opts)
            .unwrap_err()
            .contains("unsupported scan report schema_version"));
        let missing_findings = json!({ "schema_version": "1.0", "root_label": "x" });
        assert!(plan_from_value(&missing_findings, &opts)
            .unwrap_err()
            .contains("findings"));
        let bad_sev = json!({
            "schema_version": "1.0",
            "root_label": "x",
            "findings": [{ "rule_id": "NREA-MAP-001", "severity": "extreme", "category": "source-map-exposure", "path": "a.map" }]
        });
        assert!(plan_from_value(&bad_sev, &opts)
            .unwrap_err()
            .contains("invalid severity"));
        let bad_missing_rule = json!({
            "schema_version": "1.0",
            "root_label": "x",
            "findings": [{ "severity": "high", "category": "source-exposure", "path": "a.js" }]
        });
        assert!(plan_from_value(&bad_missing_rule, &opts)
            .unwrap_err()
            .contains("rule_id"));
        let bad_platform = plan_from_value(
            &report(vec![], vec![]),
            &PlanOptions::new("standard", "amiga"),
        );
        assert!(bad_platform.unwrap_err().contains("unknown platform hint"));
        let bad_policy =
            plan_from_value(&report(vec![], vec![]), &PlanOptions::new("loose", "auto"));
        assert!(bad_policy
            .unwrap_err()
            .contains("unknown plan policy profile"));
    }

    #[test]
    fn empty_findings_produce_verify_and_benchmark_only() {
        let p = plan(&report(vec![], vec!["README.txt"]), "standard", "auto");
        assert_eq!(p.summary.risk_level, "none");
        assert_eq!(p.summary.findings_total, 0);
        assert!(p
            .actions
            .iter()
            .all(|a| a.category == "verify" || a.category == "benchmark"));
        assert!(p.actions.iter().any(|a| a.category == "verify"));
        assert!(p.actions.iter().any(|a| a.category == "benchmark"));
        assert!(p
            .actions
            .iter()
            .all(|a| a.category != "remove" && a.category != "harden"));
    }

    #[test]
    fn policy_profiles_change_plan_semantics() {
        let value = report(
            vec![
                finding("NREA-SRC-001", "high", "source-exposure", "src/app.js"),
                finding("NREA-MAP-001", "high", "source-map-exposure", "app.js.map"),
                finding("NREA-INT-001", "low", "integrity-missing", "."),
                finding("NREA-SEC-004", "high", "secret-exposure", ".env"),
            ],
            vec!["app.js", "package.json", "src/app.js", ".env"],
        );
        let audit = plan(&value, "audit", "auto");
        let standard = plan(&value, "standard", "auto");
        let hardened = plan(&value, "hardened", "auto");
        let custom = plan(&value, "custom", "auto");
        assert_ne!(audit.plan_id, standard.plan_id);
        // Audit: no automated protect remove/archive actions; priorities shift down (except secrets).
        assert!(audit.actions.iter().all(|a| !(a.automated_by_nrea
            && matches!(a.category.as_str(), "remove" | "archive" | "strip-debug"))));
        assert!(audit.actions.iter().any(|a| a.category == "manual-review"
            && a.rationale.contains("Audit profile is report-only")));
        let audit_secret = audit
            .actions
            .iter()
            .find(|a| a.rule_ids.iter().any(|r| r == "NREA-SEC-004"))
            .unwrap();
        assert_eq!(audit_secret.priority, "P0");
        // Standard: protect commands with --dry-run.
        assert!(standard.actions.iter().any(|a| a.automated_by_nrea
            && a.command
                .as_deref()
                .unwrap_or("")
                .starts_with("nrea protect")
            && a.command.as_deref().unwrap().contains("--dry-run")));
        // Hardened: signed manifest commands and require-signature verify.
        assert!(hardened
            .next_commands
            .iter()
            .any(|c| c.contains("--sign-key <signing-key.json>")));
        assert!(hardened.actions.iter().any(|a| a
            .command
            .as_deref()
            .unwrap_or("")
            .contains("--require-signature --public-key <public-key>")));
        assert!(hardened
            .next_commands
            .iter()
            .any(|c| c.contains("nrea protect")
                && !c.contains("--dry-run")
                && c.contains("--sign-key")));
        // Custom behaves like standard and notes custom semantics.
        assert!(custom
            .limitations
            .iter()
            .any(|l| l.contains("Custom policy profile")));
        assert_eq!(
            custom
                .actions
                .iter()
                .filter(|a| a.category == "remove")
                .count(),
            standard
                .actions
                .iter()
                .filter(|a| a.category == "remove")
                .count()
        );
    }

    #[test]
    fn explicit_platform_overrides_detection_and_is_recorded() {
        let value = report(
            vec![finding(
                "NREA-SRC-001",
                "high",
                "source-exposure",
                "src/app.js",
            )],
            vec!["package.json"],
        );
        let p = plan(&value, "standard", "unity");
        assert_eq!(p.platform.selected, "unity");
        assert_eq!(p.platform.detected, "js");
        assert_eq!(p.platform.source, "explicit");
        assert!(p.actions.iter().any(|a| a
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("ManagedStrippingLevel.High")));
    }

    #[test]
    fn summary_mismatch_and_incomplete_report_are_reported() {
        let mut value = report(
            vec![finding(
                "NREA-MAP-001",
                "high",
                "source-map-exposure",
                "app.js.map",
            )],
            vec!["app.js"],
        );
        value["summary"]["total"] = json!(99);
        value["completeness"]["complete"] = json!(false);
        let p = plan(&value, "standard", "auto");
        assert_eq!(p.summary.findings_total, 1);
        assert!(p
            .limitations
            .iter()
            .any(|l| l.contains("summary counts did not match")));
        assert!(p
            .limitations
            .iter()
            .any(|l| l.contains("completeness.complete=false")));
    }

    #[test]
    fn adapter_style_report_without_assets_is_accepted() {
        let value = json!({
            "schema_version": "1.0",
            "tool": { "name": "nrea-android-apk-adapter", "version": "test" },
            "generated_utc": "2026-12-16T00:00:00Z",
            "root_label": "release",
            "findings": [
                finding("NREA-APK-008", "high", "debug-configuration", "nrea-android-demo.apk!AndroidManifest.xml"),
                finding("NREA-APK-013", "medium", "transport-security", "nrea-android-demo.apk!AndroidManifest.xml")
            ],
            "summary": { "critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0, "total": 2 }
        });
        let p = plan(&value, "standard", "auto");
        assert_eq!(p.platform.selected, "android");
        assert_eq!(p.platform.source, "auto");
        assert!(p.actions.iter().any(|a| a.category == "build-config"));
    }

    #[test]
    fn markdown_contains_required_sections() {
        let p = plan(
            &report(
                vec![finding(
                    "NREA-MAP-001",
                    "high",
                    "source-map-exposure",
                    "app.js.map",
                )],
                vec!["app.js", "package.json"],
            ),
            "standard",
            "auto",
        );
        let md = render_markdown(&p);
        for needle in [
            "# NREA protection plan",
            "## Summary",
            "## Actions",
            "## Capabilities",
            "## Limitations",
            "## Next commands",
            &p.plan_id,
        ] {
            assert!(md.contains(needle), "markdown missing {needle}");
        }
    }

    #[test]
    fn platform_detection_covers_cycle8_signals() {
        type PlatformCase<'a> = (&'a str, Vec<&'a str>, Vec<(&'a str, &'a str)>, Platform);
        let cases: Vec<PlatformCase> = vec![
            (
                "electron-release",
                vec!["package.json", "resources/electron.exe"],
                vec![("NREA-EFUSE-001", "resources/electron.exe")],
                Platform::Electron,
            ),
            (
                "electron-release",
                vec!["package.json"],
                vec![],
                Platform::Electron,
            ),
            ("release", vec!["fuses.bin"], vec![], Platform::Electron),
            (
                "release",
                vec!["app.apk!classes.dex"],
                vec![("NREA-DEX-001", "app.apk!classes.dex")],
                Platform::Android,
            ),
            (
                "release",
                vec!["app.apk!AndroidManifest.xml"],
                vec![],
                Platform::Android,
            ),
            (
                "release",
                vec!["Game/Content/Paks/Game-Windows.utoc"],
                vec![("NREA-IOSTORE-001", "Game/Content/Paks/Game-Windows.utoc")],
                Platform::Unreal,
            ),
            (
                "release",
                vec!["Game/Content/Paks/Game-Windows.ucas"],
                vec![],
                Platform::Unreal,
            ),
            (
                "release",
                vec!["Content/Paks/Game-Windows.pak"],
                vec![],
                Platform::Unreal,
            ),
            (
                "release",
                vec!["bundles/game.unityfs"],
                vec![],
                Platform::Unity,
            ),
            (
                "release",
                vec!["Payload/Demo.app/Info.plist", "Demo.ipa"],
                vec![("NREA-IOS-001", "Demo.ipa!Payload/Demo.app/Info.plist")],
                Platform::Ios,
            ),
            (
                "release",
                vec!["index.html", "assets/app.js"],
                vec![],
                Platform::Web,
            ),
            (
                "baseline",
                vec!["macho/native-audit-debug.bundle", "native-exports-pe.dll"],
                vec![("NREA-NATIVE-006", "native-exports-pe.dll")],
                Platform::Native,
            ),
            ("release", vec!["package.json"], vec![], Platform::Js),
        ];
        for (root, assets, findings, expected) in cases {
            let (detected, signals) = detect_platform(
                root,
                &findings
                    .iter()
                    .map(|(r, p)| (r.to_string(), p.to_string()))
                    .collect::<Vec<_>>(),
                &assets.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            );
            assert_eq!(
                detected, expected,
                "root={root} assets={assets:?} findings={findings:?}"
            );
            assert!(!signals.is_empty());
        }
        let (p, _) = detect_platform(
            "release",
            &[("NREA-EFUSE-010".into(), "resources/app.bin".into())],
            &[],
        );
        assert_eq!(p, Platform::Electron);
        let (p, _) = detect_platform(
            "release",
            &[("NREA-DEX-003".into(), "classes.dex".into())],
            &[],
        );
        assert_eq!(p, Platform::Android);
        let (p, _) = detect_platform(
            "release",
            &[("NREA-IOSTORE-003".into(), "container.utoc".into())],
            &[],
        );
        assert_eq!(p, Platform::Unreal);
        let (p, _) = detect_platform(
            "release",
            &[("NREA-UNITYFS-001".into(), "bundle.bin".into())],
            &[],
        );
        assert_eq!(p, Platform::Unity);
    }

    #[test]
    fn unityfs_rules_map_to_truthful_actions() {
        let unityfs = plan(
            &report(
                vec![
                    finding(
                        "NREA-UNITYFS-001",
                        "medium",
                        "bundle-exposure",
                        "bundles/a.bundle",
                    ),
                    finding(
                        "NREA-UNITYFS-002",
                        "info",
                        "bundle-encryption",
                        "bundles/b.bundle",
                    ),
                    finding(
                        "NREA-UNITYFS-003",
                        "high",
                        "audit-coverage",
                        "bundles/c.bundle",
                    ),
                    finding(
                        "NREA-UNITYFS-004",
                        "medium",
                        "compression-bomb-suspicion",
                        "bundles/d.bundle",
                    ),
                    finding(
                        "NREA-UNITYFS-005",
                        "medium",
                        "unsafe-path",
                        "bundles/e.bundle",
                    ),
                ],
                vec![
                    "bundles/a.bundle",
                    "bundles/b.bundle",
                    "bundles/c.bundle",
                    "bundles/d.bundle",
                    "bundles/e.bundle",
                ],
            ),
            "standard",
            "auto",
        );
        assert_eq!(unityfs.platform.selected, "unity");
        let expected = [
            ("NREA-UNITYFS-001", "build-config"),
            ("NREA-UNITYFS-002", "manual-review"),
            ("NREA-UNITYFS-003", "manual-review"),
            ("NREA-UNITYFS-004", "manual-review"),
            ("NREA-UNITYFS-005", "build-config"),
        ];
        for (rule, category) in expected {
            assert!(is_non_js_rule(rule), "{rule} should not map to JS harden");
            let actions = action_for(&unityfs, rule);
            let action = actions
                .iter()
                .find(|a| {
                    a.category == category
                        && a.command
                            .as_deref()
                            .unwrap_or("")
                            .contains("scan-unityfs.mjs")
                })
                .unwrap_or_else(|| panic!("missing {category} UnityFS action for {rule}"));
            assert!(!action.automated_by_nrea, "{rule} must stay advisory");
            assert!(
                !action
                    .rationale
                    .contains("No automated NREA action mapping"),
                "{rule} fell through to generic mapping: {}",
                action.rationale
            );
            assert!(
                !action
                    .rationale
                    .contains("No specific UnityFS action mapping"),
                "{rule} fell through to generic UnityFS mapping: {}",
                action.rationale
            );
        }
        let corrupt = action_for(&unityfs, "NREA-UNITYFS-003");
        let corrupt_action = corrupt
            .iter()
            .find(|a| {
                a.category == "manual-review"
                    && a.command
                        .as_deref()
                        .unwrap_or("")
                        .contains("scan-unityfs.mjs")
            })
            .unwrap();
        assert!(corrupt_action.rationale.contains("fails closed"));
        let unsafe_path = action_for(&unityfs, "NREA-UNITYFS-005");
        let unsafe_action = unsafe_path
            .iter()
            .find(|a| {
                a.category == "build-config"
                    && a.command
                        .as_deref()
                        .unwrap_or("")
                        .contains("scan-unityfs.mjs")
            })
            .unwrap();
        assert!(unsafe_action
            .rationale
            .contains("clean relative node paths"));
        assert!(unsafe_action.rationale.contains("does not rewrite bundles"));
    }

    #[test]
    fn cycle8_rules_map_to_truthful_actions() {
        let efuse = plan(
            &report(
                vec![
                    finding(
                        "NREA-EFUSE-001",
                        "high",
                        "electron-fuse",
                        "resources/electron.exe",
                    ),
                    finding(
                        "NREA-EFUSE-005",
                        "medium",
                        "electron-fuse",
                        "resources/electron.exe",
                    ),
                    finding(
                        "NREA-EFUSE-010",
                        "high",
                        "electron-fuse",
                        "resources/electron.exe",
                    ),
                    finding(
                        "NREA-EFUSE-013",
                        "high",
                        "electron-fuse",
                        "resources/electron.exe",
                    ),
                ],
                vec!["resources/electron.exe", "package.json"],
            ),
            "standard",
            "auto",
        );
        assert_eq!(efuse.platform.selected, "electron");
        let efuse_001 = action_for(&efuse, "NREA-EFUSE-001");
        assert!(efuse_001.iter().any(|a| a.category == "build-config"));
        let fuse_state = efuse_001
            .iter()
            .find(|a| a.category == "build-config")
            .unwrap();
        assert!(!fuse_state.automated_by_nrea);
        assert_eq!(fuse_state.priority, "P0");
        assert!(fuse_state_ok(fuse_state));
        assert!(efuse_001.iter().all(|a| !a.automated_by_nrea));
        let efuse_005 = efuse
            .actions
            .iter()
            .find(|a| {
                a.category == "build-config" && a.rule_ids.iter().any(|r| r == "NREA-EFUSE-005")
            })
            .unwrap();
        assert_eq!(efuse_005.priority, "P1");
        let efuse_010 = efuse
            .actions
            .iter()
            .find(|a| {
                a.category == "build-config" && a.rule_ids.iter().any(|r| r == "NREA-EFUSE-010")
            })
            .unwrap();
        assert!(efuse_010.title.contains("Repackage"));
        assert!(!efuse_010.automated_by_nrea);
        let efuse_013 = efuse
            .actions
            .iter()
            .find(|a| {
                a.category == "manual-review" && a.rule_ids.iter().any(|r| r == "NREA-EFUSE-013")
            })
            .unwrap();
        assert!(efuse_013
            .command
            .as_deref()
            .unwrap_or("")
            .contains("scan-fuses.mjs"));
        assert!(efuse_013
            .command
            .as_deref()
            .unwrap_or("")
            .contains("--max-binary-bytes"));
        assert!(efuse
            .next_commands
            .iter()
            .any(|c| c.contains("integrations/electron/scan-fuses.mjs")));
        assert!(efuse
            .next_commands
            .iter()
            .any(|c| c.contains("integrations/electron/scan-asar.mjs")));

        let dex = plan(
            &report(
                vec![
                    finding(
                        "NREA-DEX-001",
                        "high",
                        "debug-metadata-exposure",
                        "app.apk!classes.dex",
                    ),
                    finding(
                        "NREA-DEX-002",
                        "medium",
                        "source-metadata-exposure",
                        "app.apk!classes.dex",
                    ),
                    finding(
                        "NREA-DEX-003",
                        "high",
                        "build-path-exposure",
                        "app.apk!classes.dex",
                    ),
                    finding(
                        "NREA-DEX-004",
                        "high",
                        "audit-coverage",
                        "app.apk!classes.dex",
                    ),
                ],
                vec!["app.apk"],
            ),
            "standard",
            "auto",
        );
        assert_eq!(dex.platform.selected, "android");
        let dex_001 = action_for(&dex, "NREA-DEX-001")
            .into_iter()
            .find(|a| a.category == "strip-debug")
            .unwrap();
        assert!(!dex_001.automated_by_nrea);
        assert!(dex_001
            .snippet
            .as_deref()
            .unwrap_or("")
            .contains("minifyEnabled true"));
        assert!(dex_001.snippet.as_deref().unwrap_or("").contains("-g:none"));
        assert!(dex.actions.iter().any(|a| a.category == "server-isolation"
            && a.rule_ids.iter().any(|r| r == "NREA-DEX-001")
            && !a.automated_by_nrea));
        let dex_003 = action_for(&dex, "NREA-DEX-003")
            .into_iter()
            .find(|a| a.category == "build-config")
            .unwrap();
        assert!(dex_003.rationale.contains("absolute"));
        assert!(!dex_003.automated_by_nrea);
        let dex_004 = action_for(&dex, "NREA-DEX-004")
            .into_iter()
            .find(|a| a.category == "manual-review")
            .unwrap();
        assert!(dex_004
            .command
            .as_deref()
            .unwrap_or("")
            .contains("integrations/android/scan-apk.mjs"));
        assert!(dex
            .next_commands
            .iter()
            .any(|c| c.contains("integrations/android/scan-apk.mjs")));
        assert!(dex.actions.iter().all(|a| {
            if a.rule_ids.iter().any(|r| r.starts_with("NREA-DEX-")) {
                !a.automated_by_nrea
            } else {
                true
            }
        }));

        let iostore = plan(
            &report(
                vec![
                    finding(
                        "NREA-IOSTORE-001",
                        "medium",
                        "container-exposure",
                        "Game/Content/Paks/Game-Windows.utoc",
                    ),
                    finding(
                        "NREA-IOSTORE-002",
                        "info",
                        "container-encryption",
                        "Game/Content/Paks/Game-Windows.utoc",
                    ),
                    finding(
                        "NREA-IOSTORE-003",
                        "high",
                        "audit-coverage",
                        "Game/Content/Paks/Game-Windows.utoc",
                    ),
                ],
                vec!["Game/Content/Paks/Game-Windows.utoc"],
            ),
            "standard",
            "auto",
        );
        assert_eq!(iostore.platform.selected, "unreal");
        let io_001 = action_for(&iostore, "NREA-IOSTORE-001")
            .into_iter()
            .find(|a| a.category == "build-config")
            .unwrap();
        assert!(!io_001.automated_by_nrea);
        assert!(io_001.rationale.contains("encryption"));
        assert!(io_001.rationale.contains("server"));
        assert!(io_001.snippet.as_deref().unwrap_or("").contains("IoStore"));
        let io_003 = action_for(&iostore, "NREA-IOSTORE-003")
            .into_iter()
            .find(|a| a.category == "manual-review")
            .unwrap();
        assert!(io_003.title.contains("Rebuild") || io_003.title.contains("validate"));
        assert!(io_003
            .command
            .as_deref()
            .unwrap_or("")
            .contains("integrations/unreal/scan-unreal.mjs"));
        assert!(iostore
            .next_commands
            .iter()
            .any(|c| c.contains("integrations/unreal/scan-unreal.mjs")));
        assert!(iostore.actions.iter().all(|a| {
            if a.rule_ids.iter().any(|r| r.starts_with("NREA-IOSTORE-")) {
                !a.automated_by_nrea
            } else {
                true
            }
        }));

        let native = plan(
            &report(
                vec![
                    finding(
                        "NREA-NATIVE-006",
                        "low",
                        "debug-symbol-exposure",
                        "win/native-exports-pe.dll",
                    ),
                    finding(
                        "NREA-NATIVE-007",
                        "low",
                        "debug-symbol-exposure",
                        "linux/native-exports-elf.so",
                    ),
                ],
                vec!["win/native-exports-pe.dll", "linux/native-exports-elf.so"],
            ),
            "standard",
            "auto",
        );
        assert_eq!(native.platform.selected, "native");
        for rule in ["NREA-NATIVE-006", "NREA-NATIVE-007"] {
            let action = action_for(&native, rule)
                .into_iter()
                .find(|a| a.category == "build-config" && a.title.contains("exported"))
                .unwrap();
            assert_eq!(action.priority, "P2");
            assert!(!action.automated_by_nrea);
            assert!(action.title.contains("advisory") || action.rationale.contains("advisory"));
            assert!(action
                .snippet
                .as_deref()
                .unwrap_or("")
                .contains("-fvisibility=hidden"));
            assert!(action
                .snippet
                .as_deref()
                .unwrap_or("")
                .contains("__declspec(dllexport)"));
        }
        let hardened_native = plan(
            &report(
                vec![finding(
                    "NREA-NATIVE-006",
                    "low",
                    "debug-symbol-exposure",
                    "win/native-exports-pe.dll",
                )],
                vec!["win/native-exports-pe.dll"],
            ),
            "hardened",
            "auto",
        );
        let hardened_exports = hardened_native
            .actions
            .iter()
            .find(|a| {
                a.category == "build-config" && a.rule_ids.iter().any(|r| r == "NREA-NATIVE-006")
            })
            .unwrap();
        assert_eq!(hardened_exports.priority, "P1");

        let archa = plan(
            &report(
                vec![
                    finding(
                        "NREA-ARCHA-001",
                        "high",
                        "client-side-business-logic",
                        "client/pricing.js",
                    ),
                    finding(
                        "NREA-ARCHA-002",
                        "high",
                        "client-side-licensing-authority",
                        "client/licensing.js",
                    ),
                    finding(
                        "NREA-ARCHA-003",
                        "high",
                        "embedded-secret-material",
                        "client/config.js",
                    ),
                    finding(
                        "NREA-ARCHA-004",
                        "high",
                        "client-side-feature-gating",
                        "client/feature-gate.js",
                    ),
                    finding(
                        "NREA-ARCHA-005",
                        "low",
                        "client-side-obfuscation-note",
                        "client/min.js",
                    ),
                    finding(
                        "NREA-ARCHA-006",
                        "info",
                        "server-authority-evidence",
                        "server/quote-server.js",
                    ),
                ],
                vec![
                    "client/pricing.js",
                    "server/quote-server.js",
                    "package.json",
                ],
            ),
            "standard",
            "auto",
        );
        for rule in ["NREA-ARCHA-001", "NREA-ARCHA-002", "NREA-ARCHA-004"] {
            assert!(action_for(&archa, rule)
                .iter()
                .any(|a| a.category == "server-isolation" && !a.automated_by_nrea));
        }
        let secret = action_for(&archa, "NREA-ARCHA-003");
        assert!(secret
            .iter()
            .any(|a| a.category == "manual-review" && a.priority == "P0" && !a.automated_by_nrea));
        assert!(secret
            .iter()
            .any(|a| a.category == "server-isolation" && !a.automated_by_nrea));
        assert!(action_for(&archa, "NREA-ARCHA-005")
            .iter()
            .any(|a| a.category == "manual-review"));
        assert!(action_for(&archa, "NREA-ARCHA-006")
            .iter()
            .any(|a| a.category == "manual-review"));

        let positive_only = plan(
            &report(
                vec![finding(
                    "NREA-ARCHA-006",
                    "info",
                    "server-authority-evidence",
                    "server/quote-server.js",
                )],
                vec!["package.json", "server/quote-server.js"],
            ),
            "standard",
            "auto",
        );
        assert!(positive_only
            .actions
            .iter()
            .all(|a| a.category == "manual-review"
                || a.category == "verify"
                || a.category == "benchmark"));
        assert!(!positive_only
            .actions
            .iter()
            .any(|a| a.category == "harden" || a.category == "server-isolation"));

        let asset = plan(
            &report(
                vec![finding(
                    "NREA-ASSET-001",
                    "medium",
                    "asset-exposure",
                    "assets/private-design.dat",
                )],
                vec!["assets/private-design.dat", "package.json"],
            ),
            "standard",
            "auto",
        );
        assert!(asset.actions.iter().any(|a| a.category == "archive"
            && a.rule_ids.iter().any(|r| r == "NREA-ASSET-001")
            && a.automated_by_nrea));
        let keyring = asset
            .actions
            .iter()
            .find(|a| a.category == "build-config" && a.title.contains("key rotation"))
            .unwrap();
        assert!(!keyring.automated_by_nrea);
        let snippet = keyring.snippet.as_deref().unwrap_or("");
        for needle in [
            "nrea assets keygen",
            "nrea assets encrypt",
            "nrea assets rotate",
            "--keyring",
            "nrea assets manifest",
            "nrea assets verify",
        ] {
            assert!(snippet.contains(needle), "missing {needle} in {snippet}");
        }
        assert!(keyring.rationale.contains("does not revoke"));
        assert!(asset
            .limitations
            .iter()
            .any(|l| l.contains("copy-then-swap")));
    }

    fn action_for<'a>(plan: &'a ProtectionPlan, rule: &str) -> Vec<&'a PlanAction> {
        plan.actions
            .iter()
            .filter(|a| a.rule_ids.iter().any(|r| r == rule))
            .collect()
    }

    fn fuse_state_ok(a: &PlanAction) -> bool {
        a.title.contains("Electron fuses")
            && a.rationale.contains("code signing")
            && a.snippet.as_deref().unwrap_or("").contains("FuseV1Options")
    }

    #[test]
    fn cycle8_mappings_are_deterministic_and_sanitized() {
        let f1 = finding(
            "NREA-EFUSE-001",
            "high",
            "electron-fuse",
            "C:/example/Users/demo/release/resources/electron.exe",
        );
        let f2 = finding(
            "NREA-DEX-003",
            "high",
            "build-path-exposure",
            "/home/demo/release/app.apk!classes.dex",
        );
        let f3 = finding(
            "NREA-IOSTORE-001",
            "medium",
            "container-exposure",
            "C:\\example\\build\\Game\\Content\\Paks\\Game-Windows.utoc",
        );
        let a = report(
            vec![f1.clone(), f2.clone(), f3.clone()],
            vec!["resources/electron.exe", "app.apk", "Game-Windows.utoc"],
        );
        let b = report(
            vec![f3, f2, f1],
            vec!["Game-Windows.utoc", "app.apk", "resources/electron.exe"],
        );
        let pa = plan(&a, "standard", "auto");
        let pb = plan(&b, "standard", "auto");
        assert_eq!(pa.plan_id, pb.plan_id);
        assert_eq!(pa.actions, pb.actions);
        assert_eq!(
            serde_json::to_string(&pa).unwrap(),
            serde_json::to_string(&pb).unwrap()
        );
        let json_text = serde_json::to_string(&pa).unwrap();
        let md = render_markdown(&pa);
        for text in [&json_text, &md] {
            assert!(!text.contains("C:/example"), "drive path leaked");
            assert!(!text.contains("C:\\\\example"), "escaped drive path leaked");
            assert!(!text.contains("/home/demo"), "posix home path leaked");
            assert!(!text.contains("DO_NOT_ECHO"), "input evidence leaked");
        }
        let efuse = pa
            .actions
            .iter()
            .find(|a| a.rule_ids.iter().any(|r| r == "NREA-EFUSE-001"))
            .unwrap();
        assert!(efuse.targets.contains(&"electron.exe".to_string()));
        let dex = pa
            .actions
            .iter()
            .find(|a| a.rule_ids.iter().any(|r| r == "NREA-DEX-003"))
            .unwrap();
        assert!(dex.targets.contains(&"app.apk!classes.dex".to_string()));
        let io = pa
            .actions
            .iter()
            .find(|a| {
                a.category == "build-config" && a.rule_ids.iter().any(|r| r == "NREA-IOSTORE-001")
            })
            .unwrap();
        assert!(io.targets.contains(&"Game-Windows.utoc".to_string()));
    }

    #[test]
    fn platform_detection_covers_cycle10_signals() {
        type PlatformCase<'a> = (&'a str, Vec<&'a str>, Vec<(&'a str, &'a str)>, Platform);
        let cases: Vec<PlatformCase> = vec![
            (
                "tauri-release",
                vec!["src-tauri/tauri.conf.json", "frontend/index.html"],
                vec![],
                Platform::Tauri,
            ),
            ("release", vec!["tauri.conf.json"], vec![], Platform::Tauri),
            ("release", vec!["tauri.conf.json5"], vec![], Platform::Tauri),
            ("release", vec!["tauri.toml"], vec![], Platform::Tauri),
            (
                "release",
                vec!["tauri.windows.conf.json"],
                vec![],
                Platform::Tauri,
            ),
            (
                "release",
                vec!["src-tauri/capabilities/default.json"],
                vec![],
                Platform::Tauri,
            ),
            (
                "release",
                vec!["package.json", "frontend/index.html"],
                vec![("NREA-TAURI-001", "src-tauri/tauri.conf.json")],
                Platform::Tauri,
            ),
            (
                "tauri-release",
                vec!["package.json", "frontend/index.html"],
                vec![],
                Platform::Tauri,
            ),
            (
                "release",
                vec!["global-metadata.dat"],
                vec![],
                Platform::Unity,
            ),
            (
                "release",
                vec!["NreaUnityDemo_Data/il2cpp_data/Metadata/global-metadata.dat"],
                vec![],
                Platform::Unity,
            ),
            (
                "release",
                vec!["bundle.bin"],
                vec![("NREA-IL2CPP-004", "global-metadata.dat")],
                Platform::Unity,
            ),
        ];
        for (root, assets, findings, expected) in cases {
            let (detected, signals) = detect_platform(
                root,
                &findings
                    .iter()
                    .map(|(r, p)| (r.to_string(), p.to_string()))
                    .collect::<Vec<_>>(),
                &assets.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            );
            assert_eq!(
                detected, expected,
                "root={root} assets={assets:?} findings={findings:?}"
            );
            assert!(!signals.is_empty());
        }
        assert_eq!(parse_platform_hint("tauri").unwrap(), Some(Platform::Tauri));
        assert_eq!(Platform::Tauri.as_str(), "tauri");
        assert!(Platform::all_names().contains("tauri"));
    }

    #[test]
    fn tauri_rules_map_to_truthful_advisory_actions() {
        let rules: Vec<(&str, &str, &str, &str, &str)> = vec![
            (
                "NREA-TAURI-001",
                "high",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-002",
                "high",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-003",
                "high",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-004",
                "medium",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-005",
                "medium",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-006",
                "high",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-007",
                "high",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-008",
                "high",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-009",
                "high",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-010",
                "medium",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-011",
                "medium",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-012",
                "low",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-013",
                "low",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-014",
                "low",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-015",
                "low",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-016",
                "high",
                "configuration",
                "src-tauri/tauri.conf.json",
                "manual-review",
            ),
            (
                "NREA-TAURI-017",
                "medium",
                "configuration",
                "src-tauri/Tauri.toml",
                "manual-review",
            ),
            (
                "NREA-TAURI-018",
                "low",
                "configuration",
                "src-tauri/tauri.conf.json",
                "build-config",
            ),
            (
                "NREA-TAURI-030",
                "high",
                "capability",
                "src-tauri/capabilities/default.json",
                "build-config",
            ),
            (
                "NREA-TAURI-031",
                "high",
                "capability",
                "src-tauri/capabilities/default.json",
                "build-config",
            ),
            (
                "NREA-TAURI-032",
                "high",
                "capability",
                "src-tauri/capabilities/default.json",
                "build-config",
            ),
            (
                "NREA-TAURI-033",
                "low",
                "capability",
                "src-tauri/capabilities/default.json",
                "build-config",
            ),
            (
                "NREA-TAURI-034",
                "medium",
                "capability",
                "src-tauri/capabilities/default.json",
                "build-config",
            ),
            (
                "NREA-TAURI-035",
                "low",
                "capability",
                "src-tauri/capabilities/default.json",
                "build-config",
            ),
            (
                "NREA-TAURI-036",
                "medium",
                "capability",
                "src-tauri/capabilities/main.toml",
                "manual-review",
            ),
            (
                "NREA-TAURI-037",
                "high",
                "capability",
                "src-tauri/capabilities/default.json",
                "manual-review",
            ),
            (
                "NREA-TAURI-040",
                "medium",
                "exposure",
                "frontend/assets/app.js.map",
                "remove",
            ),
            (
                "NREA-TAURI-041",
                "high",
                "exposure",
                "frontend/assets/app.ts",
                "remove",
            ),
            (
                "NREA-TAURI-042",
                "high",
                "exposure",
                "src-tauri/local.env",
                "remove",
            ),
            (
                "NREA-TAURI-043",
                "medium",
                "exposure",
                "frontend/docs/dev-notes.md",
                "remove",
            ),
            (
                "NREA-TAURI-044",
                "high",
                "exposure",
                "src-tauri/src/main.rs",
                "remove",
            ),
            (
                "NREA-TAURI-045",
                "medium",
                "exposure",
                "src-tauri/Cargo.toml",
                "remove",
            ),
            (
                "NREA-TAURI-046",
                "medium",
                "exposure",
                "frontend/debug/app.pdb",
                "strip-debug",
            ),
            (
                "NREA-TAURI-060",
                "info",
                "fixture",
                "frontend/assets/app.js",
                "manual-review",
            ),
        ];
        for (rule, severity, category, path, expected_category) in rules {
            let p = plan(
                &report(vec![finding(rule, severity, category, path)], vec![path]),
                "standard",
                "auto",
            );
            assert_eq!(p.platform.selected, "tauri", "rule={rule}");
            assert_eq!(p.platform.detected, "tauri", "rule={rule}");
            assert!(is_non_js_rule(rule), "{rule} must not map to JS harden");
            let actions = action_for(&p, rule);
            let mapped = actions
                .iter()
                .find(|a| {
                    a.category == expected_category
                        && a.command
                            .as_deref()
                            .unwrap_or("")
                            .contains("integrations/tauri/scan-tauri.mjs")
                })
                .unwrap_or_else(|| {
                    panic!("missing {expected_category} Tauri action with scan command for {rule}")
                });
            assert!(!mapped.automated_by_nrea, "{rule} must stay advisory");
            assert!(
                actions.iter().all(
                    |a| !a.rationale.contains("No automated NREA action mapping")
                        && !a.rationale.contains("No specific Tauri action mapping")
                ),
                "{rule} fell through to a generic mapping"
            );
            assert!(
                actions.iter().all(|a| !a.automated_by_nrea),
                "{rule} has an automated action"
            );
            assert!(
                actions.iter().all(|a| a
                    .command
                    .as_deref()
                    .map(|c| c.contains("integrations/tauri/scan-tauri.mjs"))
                    .unwrap_or(true)),
                "{rule} has an action with a non-Tauri command"
            );
            assert!(p
                .next_commands
                .iter()
                .any(|c| c.contains("integrations/tauri/scan-tauri.mjs")));
            assert!(p
                .limitations
                .iter()
                .any(|l| l.contains("Tauri v2 auditing")));
            assert!(p
                .capabilities
                .iter()
                .any(|c| c.id == "platform-auditing-tauri" && c.status == "experimental"));
        }

        // Tauri secret findings are P0 rotation/manual-review, never automated.
        for rule in [
            "NREA-TAURI-047",
            "NREA-TAURI-048",
            "NREA-TAURI-049",
            "NREA-TAURI-050",
        ] {
            let p = plan(
                &report(
                    vec![finding(rule, "high", "secret", "src-tauri/local.env")],
                    vec!["src-tauri/local.env"],
                ),
                "standard",
                "auto",
            );
            assert_eq!(p.platform.selected, "tauri");
            let actions = action_for(&p, rule);
            let secret = actions
                .iter()
                .find(|a| a.category == "manual-review")
                .unwrap_or_else(|| panic!("missing secret manual-review action for {rule}"));
            assert_eq!(secret.priority, "P0");
            assert!(!secret.automated_by_nrea);
            assert!(actions
                .iter()
                .any(|a| a.category == "server-isolation" && !a.automated_by_nrea));
            assert!(actions.iter().all(|a| !a.automated_by_nrea));
        }

        // Hardened raises advisory config guidance one level; audit lowers it one level.
        let tauri_004 = report(
            vec![finding(
                "NREA-TAURI-004",
                "medium",
                "configuration",
                "src-tauri/tauri.conf.json",
            )],
            vec!["src-tauri/tauri.conf.json"],
        );
        let standard = plan(&tauri_004, "standard", "auto");
        let hardened = plan(&tauri_004, "hardened", "auto");
        let audit = plan(&tauri_004, "audit", "auto");
        let priority = |p: &ProtectionPlan| {
            p.actions
                .iter()
                .find(|a| {
                    a.category == "build-config" && a.rule_ids.iter().any(|r| r == "NREA-TAURI-004")
                })
                .unwrap()
                .priority
                .clone()
        };
        assert_eq!(priority(&standard), "P1");
        assert_eq!(priority(&hardened), "P0");
        assert_eq!(priority(&audit), "P2");
    }

    #[test]
    fn il2cpp_rules_map_to_truthful_advisory_actions() {
        let metadata_path = "NreaUnityDemo_Data/il2cpp_data/Metadata/global-metadata.dat";
        let layout_path = "NreaUnityDemo_BackUpThisFolder_ButDontShipItWithYourGame";
        let rules: Vec<(&str, &str, &str, &str, &str)> = vec![
            (
                "NREA-IL2CPP-001",
                "info",
                "metadata-exposure",
                metadata_path,
                "server-isolation",
            ),
            (
                "NREA-IL2CPP-002",
                "info",
                "metadata-summary",
                metadata_path,
                "manual-review",
            ),
            (
                "NREA-IL2CPP-003",
                "info",
                "string-literal-exposure",
                metadata_path,
                "server-isolation",
            ),
            (
                "NREA-IL2CPP-004",
                "high",
                "audit-coverage",
                metadata_path,
                "manual-review",
            ),
            (
                "NREA-IL2CPP-005",
                "high",
                "debug-source-exposure",
                layout_path,
                "strip-debug",
            ),
            (
                "NREA-IL2CPP-006",
                "medium",
                "mixed-scripting-layout",
                layout_path,
                "remove",
            ),
            (
                "NREA-IL2CPP-007",
                "low",
                "audit-coverage",
                layout_path,
                "manual-review",
            ),
            (
                "NREA-IL2CPP-008",
                "medium",
                "audit-coverage",
                layout_path,
                "manual-review",
            ),
        ];
        let findings: Vec<Value> = rules
            .iter()
            .map(|(rule, sev, cat, path, _)| finding(rule, sev, cat, path))
            .collect();
        let p = plan(
            &report(findings, vec![metadata_path, layout_path]),
            "standard",
            "auto",
        );
        assert_eq!(p.platform.selected, "unity");
        assert_eq!(p.platform.detected, "unity");
        for (rule, _severity, _category, _path, expected_category) in &rules {
            assert!(is_non_js_rule(rule), "{rule} must not map to JS harden");
            let actions = action_for(&p, rule);
            let mapped = actions
                .iter()
                .find(|a| {
                    a.category == *expected_category
                        && a.command
                            .as_deref()
                            .unwrap_or("")
                            .contains("integrations/unity/scan-il2cpp.mjs")
                })
                .unwrap_or_else(|| {
                    panic!("missing {expected_category} IL2CPP action with scan command for {rule}")
                });
            assert!(!mapped.automated_by_nrea, "{rule} must stay advisory");
            assert!(
                actions.iter().all(
                    |a| !a.rationale.contains("No automated NREA action mapping")
                        && !a.rationale.contains("No specific IL2CPP action mapping")
                ),
                "{rule} fell through to a generic mapping"
            );
            assert!(
                actions.iter().all(|a| !a.automated_by_nrea),
                "{rule} has an automated action"
            );
        }
        assert!(action_for(&p, "NREA-IL2CPP-001")
            .iter()
            .any(|a| a.rationale.contains("readable by design") && a.rationale.contains("server")));
        assert!(action_for(&p, "NREA-IL2CPP-003")
            .iter()
            .any(|a| a.rationale.contains("string literals") && a.rationale.contains("server")));
        for rule in ["NREA-IL2CPP-004", "NREA-IL2CPP-007", "NREA-IL2CPP-008"] {
            assert!(
                action_for(&p, rule)
                    .iter()
                    .any(|a| a.rationale.contains("fail-closed")),
                "{rule} must mention fail-closed"
            );
        }
        assert!(action_for(&p, "NREA-IL2CPP-005")
            .iter()
            .any(|a| a.rationale.contains("BackUpThisFolder")));
        assert!(action_for(&p, "NREA-IL2CPP-006")
            .iter()
            .any(|a| a.rationale.contains("Managed")));
        assert!(p
            .next_commands
            .iter()
            .any(|c| c.contains("integrations/unity/scan-il2cpp.mjs")));
        assert!(p.capabilities.iter().any(|c| {
            c.id == "platform-auditing-unity" && c.detail.contains("scan-il2cpp.mjs")
        }));
        assert!(p
            .limitations
            .iter()
            .any(|l| l.contains("IL2CPP metadata auditing") && l.contains("readable by design")));
        assert!(p.actions.iter().any(|a| {
            a.category == "manual-review"
                && a.rule_ids.iter().any(|r| r == "NREA-IL2CPP-001")
                && a.command
                    .as_deref()
                    .unwrap_or("")
                    .contains("integrations/unity/scan-il2cpp.mjs")
        }));

        // Hardened raises advisory IL2CPP guidance one level; audit lowers it one level.
        let il2cpp_008 = report(
            vec![finding(
                "NREA-IL2CPP-008",
                "medium",
                "audit-coverage",
                layout_path,
            )],
            vec![layout_path],
        );
        let standard = plan(&il2cpp_008, "standard", "auto");
        let hardened = plan(&il2cpp_008, "hardened", "auto");
        let audit = plan(&il2cpp_008, "audit", "auto");
        let priority = |p: &ProtectionPlan| {
            p.actions
                .iter()
                .find(|a| {
                    a.category == "manual-review"
                        && a.rule_ids.iter().any(|r| r == "NREA-IL2CPP-008")
                })
                .unwrap()
                .priority
                .clone()
        };
        assert_eq!(priority(&standard), "P1");
        assert_eq!(priority(&hardened), "P0");
        assert_eq!(priority(&audit), "P2");
    }
}
