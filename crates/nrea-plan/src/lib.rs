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
    let value: Value =
        serde_json::from_str(input).map_err(|e| format!("invalid scan report JSON: {e}"))?;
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

    let has_exposure = report
        .findings
        .iter()
        .any(|f| f.rule_id != "NREA-INT-001" && f.category != "integrity-missing");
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
        || f.rule_id.starts_with("NREA-SEC-")
        || f.rule_id == "NREA-EXT-GITLEAKS"
}

fn is_code_exposure(f: &InputFinding) -> bool {
    matches!(
        f.category.as_str(),
        "source-exposure"
            | "source-map-exposure"
            | "source-map-reference"
            | "secret-exposure"
            | "architecture-advisory"
    ) || f.rule_id.starts_with("NREA-ARCH-")
        || f.rule_id.starts_with("NREA-WEB-ARCH-")
}

fn is_in_archive(f: &InputFinding) -> bool {
    f.rule_id.starts_with("NREA-APK-")
        || f.rule_id.starts_with("NREA-IOS-")
        || f.rule_id.starts_with("NREA-ASAR-")
        || f.rule_id.starts_with("NREA-PAK-")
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
                    "Rebuild the archive without sensitive assets or serve them from an authenticated server-side channel; NREA does not rewrite archives.",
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
                        "nrea protect archives sensitive assets to a private sibling directory and records them in the action log; encrypted asset distribution is available through nrea assets.",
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
        "html-integrity-advisory" => DraftAction::new(
            p,
            "build-config",
            "Add Subresource Integrity to external scripts",
            "Add integrity and crossorigin attributes to external script tags, or self-host pinned scripts.",
        )
        .target(f.path.clone())
        .rule(rule.to_string())
        .automated(false),
        "html-csp-advisory" => DraftAction::new(
            p,
            "build-config",
            "Deploy a Content-Security-Policy",
            "Add a restrictive Content-Security-Policy (HTTP header preferred, meta tag fallback) for the web release.",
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

fn add_platform_actions(ctx: &PlanContext<'_>, drafts: &mut Vec<DraftAction>) {
    let rule_ids = ctx.all_rule_ids;
    let code_rules = ctx.code_rule_ids;
    let harden_rules: &[String] = if code_rules.is_empty() {
        rule_ids
    } else {
        code_rules
    };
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
                        "The Electron ASAR adapter (experimental) inspects archive entries read-only. NREA does not rewrite ASAR archives or inspect Electron/V8 bytecode; rebuild the archive without source maps, dev configs, docs, or sources.",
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
        Platform::Unity => {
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
                    "Scan Unreal pak with the Unreal adapter and rebuild without exposed artifacts",
                    "The Unreal adapter (experimental) inspects directory exposures and pak layouts read-only; NREA does not decrypt or rewrite pak files and does not parse IoStore .utoc/.ucas. Use Shipping packaging, exclude debug symbols, sources, staging directories, and editor configs.",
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
                    "The Android adapter (experimental) inspects APK/AAB archives and binary AndroidManifest read-only; NREA does not rewrite APKs or analyze DEX. Re-run the adapter after every build.",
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

            let mut build = push_rules(
                DraftAction::new(
                    policy_bump(if ctx.risk_level == "critical" || ctx.risk_level == "high" { 1 } else { 2 }, ctx.policy),
                    "build-config",
                    "Harden Android release builds (manifest, R8/ProGuard, native stripping)",
                    "Build release variants with debuggable disabled, cleartext traffic disabled, R8/ProGuard shrinking and obfuscation enabled, native .so libraries stripped, and never ship proguard/mapping.txt. NREA reports exposures only; it does not rewrite APKs or inspect DEX debug info.",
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
                    "NREA only audits PE/ELF debug metadata read-only and never rewrites native binaries. Rebuild with stripped symbols (for example the verified GCC flags in docs/native-hardening.md), remove loose .pdb/.debug files, and keep secrets and authoritative logic server-side. Mach-O parsing is not supported.",
                )
                .snippet("gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <binary> <source>\n# Windows/MSVC: rebuild Release without debug symbols and do not ship .pdb files.")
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
            "Electron/ASAR release auditing",
            "experimental",
            "ASAR auditing adapter integrations/electron/scan-asar.mjs; tested on a synthetic ASAR, no Electron runtime validation or ASAR rewriting.",
        ),
        Platform::Dotnet => (
            "platform-auditing-dotnet",
            ".NET release auditing",
            "supported",
            "Built-in release scanning plus nrea harden dotnet-obfuscar (Obfuscar required).",
        ),
        Platform::Unity => (
            "platform-auditing-unity",
            "Unity release auditing and build hook",
            "supported",
            "Unity Editor package and build hook verified; nrea scan audits build output; IL2CPP/stripping guidance only.",
        ),
        Platform::Unreal => (
            "platform-auditing-unreal",
            "Unreal Engine release auditing",
            "experimental",
            "Pak auditing adapter integrations/unreal/scan-unreal.mjs; synthetic pak fixture only, no pak rewriting.",
        ),
        Platform::Godot => (
            "platform-auditing-godot",
            "Godot PCK release auditing",
            "supported",
            "Built-in bounded PCK parser in nrea scan (format v1/v2); read-only auditing, no PCK rewriting.",
        ),
        Platform::Android => (
            "platform-auditing-android",
            "Android APK release auditing",
            "experimental",
            "APK auditing adapter integrations/android/scan-apk.mjs; synthetic APK fixture, read-only, no DEX analysis or APK rewriting.",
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
            "Native PE/ELF debug metadata auditing",
            "experimental",
            "Built-in bounded PE/ELF metadata auditing; no disassembly, Mach-O parsing, or binary rewriting.",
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
        name: "Native binary and archive rewriting".into(),
        status: "unsupported".into(),
        detail: "NREA never rewrites native binaries or packaged archives (JAR/WAR/APK/IPA/ASAR/PAK/PCK); rebuild them with the platform toolchain.".into(),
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
        Platform::Electron => Some("Electron ASAR auditing is experimental; NREA does not rewrite ASAR archives or inspect Electron/V8 bytecode."),
        Platform::Dotnet => Some(".NET trimming and Native AOT are not obfuscation; Obfuscar is incompatible with single-file publish."),
        Platform::Unity => Some("Unity IL2CPP requires the IL2CPP player module in the editor; managed stripping is not obfuscation."),
        Platform::Unreal => Some("Unreal pak auditing is experimental; no pak decryption, IoStore (.utoc/.ucas) support, or Blueprint/binary rewriting."),
        Platform::Godot => Some("Godot PCK auditing is read-only; NREA does not decrypt or rewrite PCK files."),
        Platform::Android => Some("Android APK auditing is experimental (synthetic fixture); no DEX/bytecode analysis, signing verification, or APK rewriting."),
        Platform::Ios => Some("iOS IPA auditing is experimental (synthetic fixture); no Mach-O disassembly, signing verification, or IPA rewriting."),
        Platform::Python => Some("Python bytecode is not secrecy and can be decompiled; NREA does not rewrite Python packages."),
        Platform::Web => Some("Web bundle auditing is heuristic; minification and obfuscation raise effort only."),
        Platform::Java => Some("NREA does not rewrite JAR/WAR archives; javac -g:none removes debug attributes only and logic remains inspectable."),
        Platform::Native => Some("Native auditing covers PE/ELF debug metadata only; Mach-O parsing is not supported and binaries are never rewritten."),
        Platform::Generic => None,
    };
    if let Some(n) = platform_note {
        out.push(n.into());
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
}
