use nrea_core::model::{
    BenchmarkResult, CompareReport, FunctionalTestResult, ProtectReport, ScanReport, Severity,
    VerificationReport,
};
use serde_json::Value;

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[derive(Default)]
pub struct DashboardExtras<'a> {
    pub protect: Option<&'a ProtectReport>,
    pub compare: Option<&'a CompareReport>,
    pub verification: Option<&'a VerificationReport>,
    pub benchmark: Option<&'a BenchmarkResult>,
    pub functional: Option<&'a FunctionalTestResult>,
    pub ai_benchmark: Option<&'a Value>,
    pub human_benchmark: Option<&'a Value>,
    pub sbom_status: Option<&'a str>,
    pub provenance_status: Option<&'a str>,
}

fn badge(sev: Severity) -> String {
    format!(
        "<span class=\"badge {}\">{}</span>",
        sev.as_str(),
        esc(sev.as_str())
    )
}

fn sev_bar(label: &str, count: usize, max: usize, class: &str) -> String {
    let pct = if max == 0 {
        0.0
    } else {
        (count as f64 / max as f64) * 100.0
    };
    format!(
        "<div class=\"bar-row\"><div class=\"bar-label\">{}</div><div class=\"bar-track\"><div class=\"bar-fill {}\" style=\"width:{:.1}%\"></div></div><div class=\"bar-count\">{}</div></div>",
        esc(label),
        class,
        pct,
        count
    )
}

pub fn render_dashboard(title: &str, scan: &ScanReport, extras: &DashboardExtras<'_>) -> String {
    let mut h = String::new();
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    h.push_str(&format!("<title>{}</title>", esc(title)));
    h.push_str(
        r#"<style>
:root{--bg:#0b1020;--panel:#131a2e;--panel2:#182138;--line:#26314d;--text:#e8edf7;--muted:#93a1bd;--accent:#4f8cff;--crit:#ff4d6d;--high:#ff8a4c;--med:#ffd166;--low:#63d2ff;--info:#8b9bb4;--ok:#3ddc97}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
header{padding:28px 32px;border-bottom:1px solid var(--line);background:linear-gradient(135deg,#101a36,#0b1020 60%)}
h1{margin:0 0 4px;font-size:26px;letter-spacing:.2px}h2{font-size:18px;margin:28px 0 10px;border-left:3px solid var(--accent);padding-left:10px}
h3{font-size:15px;margin:16px 0 8px;color:var(--muted)}main{padding:8px 32px 48px;max-width:1280px;margin:0 auto}
.tag{color:var(--muted);font-size:13px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:16px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.6px}.card .v{font-size:22px;font-weight:650;margin-top:4px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden;margin:8px 0 18px}
th,td{padding:9px 11px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:13px}th{background:var(--panel2);color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.4px}
tr:last-child td{border-bottom:none}code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.4px;color:#0b1020}
.badge.critical{background:var(--crit)}.badge.high{background:var(--high)}.badge.medium{background:var(--med)}.badge.low{background:var(--low)}.badge.info{background:var(--info)}
.ok{color:var(--ok);font-weight:700}.bad{color:var(--crit);font-weight:700}.warn{color:var(--med);font-weight:700}
.bar-row{display:grid;grid-template-columns:110px 1fr 44px;gap:10px;align-items:center;margin:5px 0}.bar-track{background:var(--panel2);height:12px;border-radius:6px;overflow:hidden}.bar-fill{height:100%;border-radius:6px}.bar-fill.critical{background:var(--crit)}.bar-fill.high{background:var(--high)}.bar-fill.medium{background:var(--med)}.bar-fill.low{background:var(--low)}.bar-fill.info{background:var(--info)}
.note{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--accent);border-radius:8px;padding:10px 14px;margin:8px 0;color:var(--muted);font-size:13px}
ul{margin:6px 0 12px 20px;padding:0}li{margin:3px 0}.pill{display:inline-block;padding:1px 7px;border:1px solid var(--line);border-radius:999px;font-size:11px;color:var(--muted);margin-right:4px}
footer{padding:20px 32px;color:var(--muted);border-top:1px solid var(--line);font-size:12px}
@media (max-width:720px){main,header,footer{padding-left:14px;padding-right:14px}table{display:block;overflow-x:auto}}
</style></head><body>"#,
    );
    h.push_str(&format!(
        "<header><h1>NREA — Protect. Verify. Prove.</h1><div class=\"tag\">{} · generated {} · nrea {} · profile {}</div></header><main>",
        esc(title),
        esc(&scan.generated_utc),
        esc(&scan.tool.version),
        esc(&scan.profile)
    ));

    // Artifact summary cards.
    h.push_str("<h2>Artifact summary</h2><div class=\"grid\">");
    let cards = [
        ("Artifact", scan.root_label.clone()),
        ("Files scanned", scan.files_scanned.to_string()),
        ("Bytes scanned", scan.total_bytes.to_string()),
        ("Findings", scan.summary.total.to_string()),
        (
            "Completeness",
            if scan.completeness.complete {
                "complete".into()
            } else {
                "INCOMPLETE".into()
            },
        ),
        ("Scan policy", scan.policy_name.clone()),
    ];
    for (k, v) in cards {
        h.push_str(&format!(
            "<div class=\"card\"><div class=\"k\">{}</div><div class=\"v\">{}</div></div>",
            esc(k),
            esc(&v)
        ));
    }
    h.push_str("</div>");

    // Severity distribution.
    h.push_str("<h2>Severity distribution</h2>");
    let maxc = scan
        .summary
        .critical
        .max(scan.summary.high)
        .max(scan.summary.medium)
        .max(scan.summary.low)
        .max(scan.summary.info)
        .max(1);
    h.push_str(&sev_bar(
        "Critical",
        scan.summary.critical,
        maxc,
        "critical",
    ));
    h.push_str(&sev_bar("High", scan.summary.high, maxc, "high"));
    h.push_str(&sev_bar("Medium", scan.summary.medium, maxc, "medium"));
    h.push_str(&sev_bar("Low", scan.summary.low, maxc, "low"));
    h.push_str(&sev_bar("Info", scan.summary.info, maxc, "info"));
    h.push_str("<div class=\"note\">NREA does not invent a universal security score. Findings are exposure indicators; counts are not a guarantee of protection. Severity reflects policy-defined exposure, not exploitability.</div>");

    // Findings.
    h.push_str("<h2>Exposure findings</h2>");
    if scan.findings.is_empty() {
        h.push_str("<div class=\"note ok\">No findings matched the configured policy. This means the scan was clean under this policy, not that the software is impossible to reverse engineer.</div>");
    } else {
        h.push_str("<table><thead><tr><th>Severity</th><th>Rule</th><th>Path</th><th>Title</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>");
        for f in &scan.findings {
            h.push_str(&format!(
                "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                badge(f.severity),
                esc(&f.rule_id),
                esc(&f.path),
                esc(&f.title),
                esc(&f.evidence),
                esc(&f.remediation)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // Protection actions.
    if let Some(p) = extras.protect {
        h.push_str("<h2>Protection actions</h2>");
        h.push_str(&format!(
            "<div class=\"note\">Profile <code>{}</code> · dry-run: <b>{}</b> · copied {} files ({} bytes) · removed {} · archived {} · manifest: {} · signed: {}<br>Rollback: {}</div>",
            esc(&p.profile),
            if p.dry_run { "yes (zero writes)" } else { "no" },
            p.files_copied,
            p.bytes_copied,
            p.files_removed,
            p.files_archived,
            if p.manifest_written { "written" } else { "not written" },
            if p.manifest_signed { "yes" } else { "no" },
            esc(&p.rollback)
        ));
        h.push_str("<table><thead><tr><th>Status</th><th>Action</th><th>Path</th><th>Purpose</th><th>Reversible</th><th>Destination</th></tr></thead><tbody>");
        for a in &p.actions {
            h.push_str(&format!(
                "<tr><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                esc(&a.status),
                esc(&a.kind),
                esc(&a.path),
                esc(&a.purpose),
                if a.reversible { "yes" } else { "no" },
                esc(a.destination.as_deref().unwrap_or("—"))
            ));
        }
        h.push_str("</tbody></table>");
        if !p.notes.is_empty() {
            h.push_str("<ul>");
            for n in &p.notes {
                h.push_str(&format!("<li>{}</li>", esc(n)));
            }
            h.push_str("</ul>");
        }
    }

    // Before/after comparison.
    if let Some(c) = extras.compare {
        h.push_str("<h2>Before / after comparison</h2><div class=\"grid\">");
        let ccards = [
            ("Left files", c.left_files.to_string()),
            ("Right files", c.right_files.to_string()),
            ("Left bytes", c.left_bytes.to_string()),
            ("Right bytes", c.right_bytes.to_string()),
            ("Byte delta", c.bytes_delta.to_string()),
            (
                "Findings",
                format!(
                    "{} → {} (resolved {}, remaining {})",
                    c.left_findings.total,
                    c.right_findings.total,
                    c.findings_resolved,
                    c.findings_remaining
                ),
            ),
        ];
        for (k, v) in ccards {
            h.push_str(&format!(
                "<div class=\"card\"><div class=\"k\">{}</div><div class=\"v\" style=\"font-size:16px\">{}</div></div>",
                esc(k),
                esc(&v)
            ));
        }
        h.push_str("</div>");
        if !c.removed_files.is_empty() {
            h.push_str("<h3>Files removed in protected release</h3><ul>");
            for f in &c.removed_files {
                h.push_str(&format!("<li class=\"mono\">{}</li>", esc(f)));
            }
            h.push_str("</ul>");
        }
        if !c.added_files.is_empty() {
            h.push_str("<h3>Files added in protected release</h3><ul>");
            for f in &c.added_files {
                h.push_str(&format!("<li class=\"mono\">{}</li>", esc(f)));
            }
            h.push_str("</ul>");
        }
        if !c.changed_files.is_empty() {
            h.push_str("<h3>Files changed</h3><ul>");
            for f in &c.changed_files {
                h.push_str(&format!("<li class=\"mono\">{}</li>", esc(f)));
            }
            h.push_str("</ul>");
        }
    }

    // Integrity verification.
    h.push_str("<h2>Integrity verification</h2>");
    if let Some(v) = extras.verification {
        let status = if v.ok {
            "<span class=\"ok\">VERIFIED</span>"
        } else {
            "<span class=\"bad\">FAILED</span>"
        };
        h.push_str(&format!(
            "<div class=\"note\">Artifact <code>{}</code>: {} · manifest present: {} · signature present: {} · signature ok: {} · trusted key supplied: {}<br>Expected {} files · verified {} · missing {} · modified {} · unexpected {}</div>",
            esc(&v.root_label),
            status,
            v.manifest_present,
            v.signature_present,
            v.signature_ok.map(|b| b.to_string()).unwrap_or_else(|| "n/a".into()),
            v.signature_trusted.map(|b| b.to_string()).unwrap_or_else(|| "not supplied".into()),
            v.files_expected,
            v.files_verified,
            v.files_missing,
            v.files_modified,
            v.files_unexpected
        ));
        if !v.issues.is_empty() {
            h.push_str(
                "<table><thead><tr><th>Kind</th><th>Path</th><th>Detail</th></tr></thead><tbody>",
            );
            for i in &v.issues {
                h.push_str(&format!(
                    "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                    esc(&i.kind),
                    esc(&i.path),
                    esc(&i.detail)
                ));
            }
            h.push_str("</tbody></table>");
        }
        if !v.notes.is_empty() {
            h.push_str("<ul>");
            for n in &v.notes {
                h.push_str(&format!("<li>{}</li>", esc(n)));
            }
            h.push_str("</ul>");
        }
    } else {
        h.push_str("<div class=\"note\">Not run in this report.</div>");
    }

    // SBOM / provenance.
    h.push_str("<h2>SBOM &amp; provenance</h2>");
    h.push_str(&format!(
        "<div class=\"note\">SBOM status: {}<br>Provenance status: {}</div>",
        esc(extras.sbom_status.unwrap_or("not run")),
        esc(extras
            .provenance_status
            .unwrap_or("not checked (no attestation verifier configured)"))
    ));

    // Functional + performance.
    h.push_str("<h2>Functional compatibility &amp; performance</h2>");
    if let Some(f) = extras.functional {
        h.push_str(&format!(
            "<div class=\"note\">Command <code>{}</code>: passed {}/{} runs · exit codes {:?} · min {} ms · median {} ms · max {} ms · measurement: <b>{}</b></div>",
            esc(&f.command),
            f.passed,
            f.runs,
            f.exit_codes,
            f.min_ms,
            f.median_ms,
            f.max_ms,
            esc(&f.measurement)
        ));
    } else if let Some(b) = extras.benchmark {
        if let Some(f) = &b.functional {
            h.push_str(&format!(
                "<div class=\"note\">Command <code>{}</code>: passed {}/{} · median {} ms · measurement: <b>{}</b></div>",
                esc(&f.command), f.passed, f.runs, f.median_ms, esc(&f.measurement)
            ));
        } else {
            h.push_str("<div class=\"note\">Functional test not run for this artifact.</div>");
        }
    } else {
        h.push_str("<div class=\"note\">Functional test not run in this report.</div>");
    }
    if let Some(b) = extras.benchmark {
        h.push_str(&format!(
            "<div class=\"note\">Artifact: {} files, {} bytes, sha256 <code>{}</code> · startup: {} ms ({}), memory peak: {} kB ({})</div>",
            b.artifact_files,
            b.artifact_bytes,
            esc(&b.artifact_sha256),
            b.startup_ms.map(|x| format!("{x:.2}")).unwrap_or_else(|| "n/a".into()),
            esc(&b.startup_measurement),
            b.memory_peak_kb.map(|x| x.to_string()).unwrap_or_else(|| "n/a".into()),
            esc(&b.memory_measurement)
        ));
    }

    // AI Shield benchmark.
    h.push_str("<h2>NREA AI Shield — reconstruction-resistance evaluation</h2>");
    if let Some(ai) = extras.ai_benchmark {
        render_ai_section(&mut h, ai);
    } else {
        h.push_str("<div class=\"note\">AI Shield benchmark not run for this report. Run <code>nrea ai benchmark &lt;fixture&gt; --protected &lt;protected&gt;</code> to produce baseline vs protected measurements.</div>");
    }

    h.push_str("<h2>Human benchmark</h2>");
    if let Some(hb) = extras.human_benchmark {
        h.push_str(&format!(
            "<div class=\"note\"><pre class=\"mono\">{}</pre></div>",
            esc(&hb.to_string())
        ));
    } else {
        h.push_str("<div class=\"note\">No human participant results recorded yet (NOT MEASURED). Equivalent task definitions are available in <code>benchmarks/tasks/</code>.</div>");
    }

    // Assets.
    h.push_str("<h2>Asset inventory</h2>");
    if scan.assets.is_empty() {
        h.push_str("<div class=\"note\">No assets classified.</div>");
    } else {
        h.push_str("<table><thead><tr><th>Path</th><th>Sensitivity</th><th>Bytes</th><th>SHA-256</th><th>Reason</th></tr></thead><tbody>");
        for a in &scan.assets {
            h.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                esc(&a.path),
                esc(&a.sensitivity),
                a.size,
                esc(&a.sha256),
                esc(&a.reason)
            ));
        }
        h.push_str("</tbody></table>");
    }

    // Capabilities / unsupported.
    h.push_str("<h2>Capabilities &amp; unsupported items</h2>");
    h.push_str(
        "<table><thead><tr><th>Capability</th><th>Status</th><th>Detail</th></tr></thead><tbody>",
    );
    for c in &scan.capabilities {
        h.push_str(&format!(
            "<tr><td>{}</td><td><span class=\"pill\">{}</span></td><td>{}</td></tr>",
            esc(&c.name),
            esc(&c.status),
            esc(&c.detail)
        ));
    }
    h.push_str("</tbody></table>");

    // Completeness.
    h.push_str("<h2>Scan completeness</h2>");
    h.push_str(&format!(
        "<div class=\"note\">Complete: <b>{}</b> · directories scanned: {} · skipped entries: {}</div>",
        scan.completeness.complete,
        scan.directories_scanned,
        scan.completeness.skipped.len()
    ));
    if !scan.completeness.skipped.is_empty() {
        h.push_str("<table><thead><tr><th>Skipped path</th><th>Reason</th></tr></thead><tbody>");
        for s in &scan.completeness.skipped {
            h.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td>{}</td></tr>",
                esc(&s.path),
                esc(&s.reason)
            ));
        }
        h.push_str("</tbody></table>");
    }
    if !scan.completeness.notes.is_empty() {
        h.push_str("<ul>");
        for n in &scan.completeness.notes {
            h.push_str(&format!("<li>{}</li>", esc(n)));
        }
        h.push_str("</ul>");
    }

    // Limitations.
    h.push_str("<h2>Known limitations</h2><ul>");
    for l in &scan.limitations {
        h.push_str(&format!("<li>{}</li>", esc(l)));
    }
    h.push_str("</ul>");
    h.push_str("</main><footer>Generated locally by NREA. No telemetry, no cloud upload. Protect. Verify. Prove.</footer></body></html>\n");
    h
}

fn render_ai_section(h: &mut String, ai: &Value) {
    let summary = ai.get("summary").cloned().unwrap_or(Value::Null);
    if !summary.is_null() {
        let baseline_rate = summary
            .get("baseline_success_rate")
            .and_then(|v| v.as_f64())
            .map(|v| format!("{:.1}%", v * 100.0))
            .unwrap_or_else(|| "n/a".into());
        let protected_rate = summary
            .get("protected_success_rate")
            .and_then(|v| v.as_f64())
            .map(|v| format!("{:.1}%", v * 100.0))
            .unwrap_or_else(|| "n/a".into());
        h.push_str(&format!(
            "<div class=\"grid\"><div class=\"card\"><div class=\"k\">Baseline task exposure</div><div class=\"v\">{}</div></div><div class=\"card\"><div class=\"k\">Protected task exposure</div><div class=\"v\">{}</div></div><div class=\"card\"><div class=\"k\">Measurement</div><div class=\"v\" style=\"font-size:15px\">{}</div></div></div>",
            esc(&baseline_rate),
            esc(&protected_rate),
            esc(summary.get("measurement").and_then(|v| v.as_str()).unwrap_or("NOT MEASURED"))
        ));
    }
    if let Some(tasks) = ai.get("tasks").and_then(|v| v.as_array()) {
        h.push_str("<table><thead><tr><th>Task</th><th>Description</th><th>Baseline exposed</th><th>Protected exposed</th></tr></thead><tbody>");
        for t in tasks {
            let id = t.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let desc = t.get("description").and_then(|v| v.as_str()).unwrap_or("");
            let b = t
                .get("baseline")
                .and_then(|v| v.get("exposed"))
                .and_then(|v| v.as_bool());
            let p = t
                .get("protected")
                .and_then(|v| v.get("exposed"))
                .and_then(|v| v.as_bool());
            let fmt = |x: Option<bool>| match x {
                Some(true) => "<span class=\"bad\">exposed</span>".to_string(),
                Some(false) => "<span class=\"ok\">not exposed</span>".to_string(),
                None => "<span class=\"warn\">not run</span>".to_string(),
            };
            h.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(id),
                esc(desc),
                fmt(b),
                fmt(p)
            ));
        }
        h.push_str("</tbody></table>");
    }
    if let Some(notes) = ai.get("notes").and_then(|v| v.as_array()) {
        h.push_str("<ul>");
        for n in notes {
            h.push_str(&format!(
                "<li>{}</li>",
                esc(n.as_str().unwrap_or(&n.to_string()))
            ));
        }
        h.push_str("</ul>");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_metacharacters() {
        assert_eq!(
            esc("<script>alert('x') & \"y\"</script>"),
            "&lt;script&gt;alert(&#39;x&#39;) &amp; &quot;y&quot;&lt;/script&gt;"
        );
    }
}
