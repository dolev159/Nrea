use nrea_core::model::{
    BenchmarkResult, CompareReport, FunctionalTestResult, ProtectReport, ScanReport, Severity,
    SeverityCounts, VerificationReport,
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
            '`' => out.push_str("&#96;"),
            c if c.is_control() && c != '\n' && c != '\r' && c != '\t' => {
                out.push_str(&format!("&#{};", c as u32));
            }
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
    /// Combined LLM benchmark bundle: `{"baseline": <run>, "protected": <run>}`.
    pub llm: Option<&'a Value>,
    pub sbom_status: Option<&'a str>,
    pub provenance_status: Option<&'a str>,
}

const CSS: &str = r##"
:root{--bg:#05070B;--panel:rgba(16,20,29,.82);--panel2:rgba(22,28,40,.9);--line:rgba(255,255,255,.07);--line2:rgba(255,255,255,.14);--text:#F5F7FB;--muted:#9AA6B8;--accent:#64D2FF;--crit:#FF375F;--high:#FF9F0A;--med:#FFD60A;--low:#64D2FF;--info:#38BDF8;--ok:#30D158;--ok2:#00E599;--radius:18px;--shadow:0 18px 50px rgba(0,0,0,.38);--btn:#071018;--nav-bg:rgba(9,11,16,.78);--hero-glow:rgba(255,55,95,.16);--card-bg:linear-gradient(180deg,rgba(22,27,38,.92),rgba(16,20,29,.82));--pill-bg:rgba(255,255,255,.05);--code-bg:rgba(255,255,255,.06);--track:rgba(255,255,255,.06);--specular:inset 0 1px 0 rgba(255,255,255,.06);--scroll:rgba(255,255,255,.18)}
html[data-theme="light"]{--bg:#F5F5F7;--panel:#FFFFFF;--panel2:#F2F2F7;--line:rgba(0,0,0,.08);--line2:rgba(0,0,0,.14);--text:#1D1D1F;--muted:#6E6E73;--accent:#0057B8;--crit:#D70015;--high:#C93400;--med:#7A6000;--low:#0055D4;--info:#0071A4;--ok:#1B7A34;--ok2:#1B7A34;--shadow:0 12px 32px rgba(0,0,0,.08);--btn:#FFFFFF;--nav-bg:rgba(245,245,247,.78);--hero-glow:rgba(255,45,85,.08);--card-bg:#FFFFFF;--pill-bg:#F2F2F7;--code-bg:#F2F2F7;--track:#E8E8ED;--specular:inset 0 1px 0 rgba(255,255,255,.9);--scroll:rgba(0,0,0,.22)}
*{box-sizing:border-box}
html{scroll-behavior:smooth;scrollbar-width:thin;scrollbar-color:var(--scroll) transparent}
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--scroll);border-radius:999px;border:2px solid transparent;background-clip:padding-box}
body{margin:0;background:radial-gradient(900px 420px at 8% -8%,rgba(0,229,153,.14),transparent 58%),radial-gradient(820px 380px at 92% -4%,rgba(56,189,248,.12),transparent 55%),radial-gradient(640px 280px at 86% 18%,var(--hero-glow),transparent 62%),var(--bg);color:var(--text);font:14px/1.55 -apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","Inter",system-ui,sans-serif;font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased}
body.risk-clean,body.risk-low{--hero-glow:rgba(0,229,153,.16)}
body.risk-medium{--hero-glow:rgba(255,214,10,.14)}
body.risk-high{--hero-glow:rgba(255,159,10,.18)}
body.risk-critical,body.risk-incomplete{--hero-glow:rgba(255,55,95,.2)}
[hidden]{display:none!important}
a{color:var(--accent)}
.skip-link{position:absolute;left:-9999px;top:8px;z-index:100;background:var(--accent);color:#fff;padding:8px 14px;border-radius:8px;font-weight:700;text-decoration:none}
.skip-link:focus{left:8px}
.topnav{position:sticky;top:0;z-index:50;background:var(--nav-bg);backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px);border-bottom:1px solid rgba(255,255,255,.08)}
html[data-theme="light"] .topnav{border-bottom-color:rgba(0,0,0,.08)}
.topnav-inner{max-width:1280px;margin:0 auto;padding:10px 28px;display:grid;grid-template-columns:auto 1fr auto;align-items:center;gap:18px}
.brand{display:inline-flex;align-items:center;gap:10px;color:var(--text);text-decoration:none;white-space:nowrap}
.brand svg{width:28px;height:28px;flex:0 0 auto;filter:drop-shadow(0 0 10px rgba(0,229,153,.35))}
.brand-name{font-weight:700;letter-spacing:.16em;font-size:13px}
.brand-ver{display:inline-flex;align-items:center;padding:2px 8px;border-radius:999px;border:1px solid var(--line);background:var(--pill-bg);color:var(--muted);font-size:11px;font-weight:700;letter-spacing:.04em}
.theme-toggle{cursor:pointer;display:inline-flex;align-items:center;gap:8px;background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:999px;padding:5px 6px 5px 12px;font:inherit;font-size:12px;font-weight:650;white-space:nowrap;box-shadow:var(--specular)}
.theme-toggle .knob{width:28px;height:18px;border-radius:999px;background:linear-gradient(90deg,#1c2433,#0d121b);position:relative;box-shadow:inset 0 0 0 1px rgba(255,255,255,.08)}
.theme-toggle .knob:after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:#F5F7FB;box-shadow:0 1px 4px rgba(0,0,0,.35);transition:transform .18s ease}
html[data-theme="light"] .theme-toggle .knob{background:linear-gradient(90deg,#dbe7f5,#f5f5f7)}
html[data-theme="light"] .theme-toggle .knob:after{transform:translateX(10px);background:#1D1D1F}
.theme-toggle:focus-visible,.export-btn:focus-visible,.nav-links a:focus-visible,.filter-btn:focus-visible,.cat-btn:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.export-row{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0 4px}
.export-btn{cursor:pointer;background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:999px;padding:8px 14px;font:inherit;font-size:12px;font-weight:700}
.nav-links{display:flex;flex-wrap:nowrap;justify-content:center;gap:2px;min-width:0;overflow-x:auto;scrollbar-width:none}
.nav-links::-webkit-scrollbar{display:none}
.nav-links a{color:var(--muted);text-decoration:none;font-size:13px;font-weight:600;padding:7px 12px;border-radius:999px;white-space:nowrap;transition:background .15s,color .15s}
.nav-links a:hover,.nav-links a:focus-visible{color:var(--text);background:rgba(255,255,255,.06)}
html[data-theme="light"] .nav-links a:hover,html[data-theme="light"] .nav-links a:focus-visible{background:rgba(0,0,0,.05)}
.hero{padding:22px 28px 8px}
.hero-inner{max-width:1280px;margin:0 auto}
.hero-top{display:flex;justify-content:space-between;align-items:flex-start;gap:18px}
.eyebrow{margin:0 0 6px;color:var(--ok2);font-size:11px;font-weight:700;letter-spacing:.16em;text-transform:uppercase}
h1{margin:0 0 10px;font-size:clamp(26px,3.4vw,36px);line-height:1.12;letter-spacing:-.025em;font-weight:700;overflow-wrap:anywhere}
.meta{display:flex;flex-wrap:wrap;gap:8px}
.verdict{min-width:228px;max-width:320px;background:var(--panel);border:1px solid var(--line);border-radius:20px;padding:14px 16px;box-shadow:var(--shadow),var(--specular);backdrop-filter:blur(16px)}
.verdict .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.1em;font-weight:700}
.verdict .label{font-size:20px;font-weight:750;letter-spacing:-.02em;margin-top:4px}
.verdict .detail{color:var(--muted);font-size:12.5px;margin-top:6px}
.verdict.clean,.verdict.low{border-color:rgba(48,209,88,.45);box-shadow:0 0 0 1px rgba(48,209,88,.18),0 0 28px rgba(0,229,153,.18),var(--specular)}
.verdict.clean .label,.verdict.low .label{color:var(--ok)}
.verdict.medium{border-color:rgba(255,214,10,.45);box-shadow:0 0 28px rgba(255,214,10,.16),var(--specular)}
.verdict.medium .label{color:var(--med)}
.verdict.high{border-color:rgba(255,159,10,.5);box-shadow:0 0 32px rgba(255,107,53,.22),var(--specular)}
.verdict.high .label{color:var(--high)}
.verdict.critical,.verdict.incomplete{border-color:rgba(255,55,95,.5);box-shadow:0 0 32px rgba(255,55,95,.22),var(--specular)}
.verdict.critical .label,.verdict.incomplete .label{color:var(--crit)}
.stack-bar{display:flex;height:10px;border-radius:999px;overflow:hidden;background:var(--track);margin:12px 0 0}
.stack-seg{height:100%}
.stack-seg.critical,.stack-seg.exposed{background:linear-gradient(90deg,#FF375F,#FF6B35)}
.stack-seg.high{background:linear-gradient(90deg,#FF6B35,#FF9F0A)}
.stack-seg.medium{background:linear-gradient(90deg,#FFD60A,#FFE58A)}
.stack-seg.low,.stack-seg.info{background:linear-gradient(90deg,#38BDF8,#64D2FF)}
.stack-seg.clean{background:linear-gradient(90deg,#00E599,#30D158)}
.finding-cards{display:grid;gap:10px;margin:12px 0 16px}
.finding-card{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--info);border-radius:16px;padding:0;box-shadow:var(--specular)}
.finding-card.critical{border-left-color:var(--crit)}
.finding-card.high{border-left-color:var(--high)}
.finding-card.medium{border-left-color:var(--med)}
.finding-card.low{border-left-color:var(--low)}
.finding-card.info{border-left-color:var(--info)}
.finding-card summary{cursor:pointer;list-style:none;display:grid;grid-template-columns:auto 1fr;gap:10px 12px;padding:14px 16px;align-items:start}
.finding-card summary::-webkit-details-marker{display:none}
.finding-card .finding-title{font-weight:700;overflow-wrap:anywhere;letter-spacing:-.01em}
.finding-card .finding-meta{color:var(--muted);font-size:12px;overflow-wrap:anywhere;margin-top:4px}
.finding-card .chip{display:inline-flex;align-items:center;padding:1px 7px;border-radius:999px;background:var(--code-bg);border:1px solid var(--line);font-family:ui-monospace,"SF Mono","JetBrains Mono",monospace;font-size:11px}
.finding-card .finding-body{padding:0 16px 16px;border-top:1px solid var(--line)}
.finding-card .finding-body h3{margin:12px 0 6px}
.sort-label{color:var(--muted);font-size:12px;font-weight:700}
#findings-sort{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:999px;padding:7px 12px;font:inherit;font-size:12px}
main{max-width:1280px;margin:0 auto;padding:8px 28px 56px}
main:focus{outline:none}
section,.fold{scroll-margin-top:76px;padding-top:8px}
h2{font-size:13px;margin:18px 0 10px;color:var(--muted);letter-spacing:.12em;text-transform:uppercase;font-weight:700;line-height:1.3;overflow-wrap:anywhere}
h3{font-size:14px;margin:16px 0 8px;color:var(--muted);letter-spacing:.02em}
p{margin:8px 0}
.bento-kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin:8px 0 14px}
.bento-charts{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin:0 0 8px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin:14px 0 18px}
.card,.kpi,.chart-card{background:var(--card-bg);border:1px solid var(--line);border-radius:var(--radius);padding:18px 18px 16px;box-shadow:var(--shadow),var(--specular);backdrop-filter:blur(16px)}
.card{padding:14px 16px}
.card:hover,.kpi:hover,.chart-card:hover{border-color:var(--line2)}
.card .k,.kpi .k,.chart-card .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.1em;font-weight:700}
.card .v{font-size:22px;font-weight:700;margin-top:5px;overflow-wrap:anywhere;line-height:1.3;letter-spacing:-.02em}
.card .v.small{font-size:15px;font-weight:650}
.kpi .v{font-size:40px;font-weight:700;margin-top:8px;letter-spacing:-.025em;line-height:1;font-variant-numeric:tabular-nums}
.kpi .sub{color:var(--muted);font-size:12.5px;margin-top:8px}
.kpi .micro{margin-top:12px;height:6px;border-radius:999px;background:var(--track);overflow:hidden}
.kpi .micro>span{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,#00E599,#30D158)}
.kpi.risk .v{color:var(--high)}
.kpi.risk.hot .v{color:var(--crit)}
.kpi.risk.calm .v{color:var(--ok)}
.risk-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:var(--ok);box-shadow:0 0 10px var(--ok)}
.kpi.risk .risk-dot{background:var(--high);box-shadow:0 0 10px var(--high)}
.kpi.risk.hot .risk-dot{background:var(--crit);box-shadow:0 0 10px var(--crit)}
.mini-pills{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.mini-pills span{font-size:11px;font-weight:700;padding:2px 7px;border-radius:999px;background:var(--pill-bg);border:1px solid var(--line)}
.mini-pills .critical{color:var(--crit)}
.mini-pills .high{color:var(--high)}
.mini-pills .medium{color:var(--med)}
.mini-pills .low{color:var(--low)}
.complete-badge{display:inline-flex;align-items:center;gap:6px;margin-top:10px;padding:5px 10px;border-radius:999px;background:rgba(48,209,88,.12);color:var(--ok);font-weight:750;font-size:13px}
.complete-badge.bad{background:rgba(255,55,95,.12);color:var(--crit)}
.chart-head{display:flex;justify-content:space-between;align-items:baseline;gap:10px;margin-bottom:8px}
.chart-head h2{margin:0}
.chart-body{display:grid;grid-template-columns:minmax(150px,190px) 1fr;gap:16px;align-items:center}
.donut-wrap{display:flex;justify-content:center}
.donut{width:100%;max-width:188px;height:auto;display:block;filter:drop-shadow(0 0 16px rgba(56,189,248,.18))}
.donut-track{fill:none;stroke:var(--track);stroke-width:16}
.donut-seg{fill:none;stroke-width:16;stroke-linecap:butt}
.donut-total{fill:var(--text);font-size:28px;font-weight:750;text-anchor:middle;letter-spacing:-.03em;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display",system-ui,sans-serif}
.donut-sub{fill:var(--muted);font-size:9px;letter-spacing:1.4px;text-anchor:middle;text-transform:uppercase;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif}
.legend{min-width:0}
.legend-row{display:grid;grid-template-columns:78px 1fr 54px;gap:8px;align-items:center;margin:7px 0}
.legend-label{color:var(--muted);font-size:12.5px;font-weight:600}
.legend-track{background:var(--track);height:7px;border-radius:999px;overflow:hidden}
.legend-fill{height:100%;border-radius:999px}
.legend-fill.critical{background:linear-gradient(90deg,#FF375F,#FF6B81)}
.legend-fill.high{background:linear-gradient(90deg,#FF6B35,#FF9F0A)}
.legend-fill.medium{background:linear-gradient(90deg,#FFD60A,#FFE58A)}
.legend-fill.low,.legend-fill.info{background:linear-gradient(90deg,#38BDF8,#64D2FF)}
.legend-count{text-align:right;font-variant-numeric:tabular-nums;font-weight:700;font-size:12.5px}
.legend-count small{display:block;color:var(--muted);font-weight:600;font-size:10.5px}
.cat-chart{width:100%;height:auto;display:block}
.cat-chart text{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif}
.cat-chart .cat-label{fill:var(--muted)}
.cat-chart .cat-count{fill:var(--text)}
.cat-chart .cat-track{fill:var(--track)}
.exposure-meta{display:flex;justify-content:space-between;gap:10px;color:var(--muted);font-size:12px;margin-top:8px}
.exposure-meta b{color:var(--text)}
.pill{display:inline-flex;align-items:center;padding:3px 9px;border:1px solid var(--line);background:var(--pill-bg);border-radius:999px;font-size:11.5px;color:var(--text);white-space:nowrap}
.meta .pill{white-space:normal;overflow-wrap:anywhere}
.note{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:11px 14px;margin:10px 0;color:var(--muted);font-size:13px;overflow-wrap:anywhere;box-shadow:var(--specular)}
.note.ok{color:var(--ok)}
.note b{color:var(--text)}
.note code{color:var(--text)}
code,.mono{font-family:ui-monospace,"SF Mono","JetBrains Mono",monospace;font-size:12px}
code{background:var(--code-bg);padding:1px 5px;border-radius:5px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:10.5px;font-weight:800;text-transform:uppercase;letter-spacing:.05em;color:#071021;white-space:nowrap}
.badge.critical{background:var(--crit);color:#fff}
.badge.high{background:var(--high)}
.badge.medium{background:var(--med)}
.badge.low{background:var(--low)}
.badge.info{background:var(--info)}
html[data-theme="light"] .badge.high,html[data-theme="light"] .badge.medium,html[data-theme="light"] .badge.low,html[data-theme="light"] .badge.info{color:#fff}
.ok{color:var(--ok);font-weight:700}
.bad{color:var(--crit);font-weight:700}
.warn{color:var(--med);font-weight:700}
ul{margin:6px 0 14px 20px;padding:0}
li{margin:4px 0;overflow-wrap:anywhere}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:var(--radius);margin:10px 0 18px;background:var(--panel);box-shadow:var(--specular)}
.js .findings-table-wrap{display:none}
table{width:100%;border-collapse:collapse;margin:0;min-width:720px}
th,td{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:13px;overflow-wrap:break-word;word-break:normal}
th{background:var(--panel2);color:var(--muted);font-weight:700;font-size:11px;text-transform:uppercase;letter-spacing:.06em;white-space:nowrap}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover td{background:rgba(100,210,255,.04)}
td.mono{font-size:12px;word-break:break-word}
.cell-details summary{cursor:pointer;color:var(--accent);font-weight:600;list-style:none;display:inline}
.cell-details summary::-webkit-details-marker{display:none}
.cell-details summary::after{content:" ▾"}
.cell-details[open] summary::after{content:" ▴"}
.cell-details .full{margin-top:6px;color:var(--text);white-space:pre-wrap}
.findings-tools{display:none;flex-wrap:wrap;gap:10px;align-items:center;margin:10px 0 12px}
.js .findings-tools{display:flex}
.search-label{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
#findings-search,#file-search{flex:1 1 240px;min-width:190px;background:var(--panel);border:1px solid var(--line);border-radius:999px;padding:9px 14px;color:var(--text);font:inherit;font-size:13px;outline:none}
#findings-search:focus,#file-search:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(100,210,255,.22)}
.filter-group{display:flex;flex-wrap:wrap;gap:6px}
.filter-btn{cursor:pointer;background:var(--panel);color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:6px 11px;font:inherit;font-size:12px;font-weight:700;transition:background .15s,color .15s,border-color .15s}
.filter-btn:hover{color:var(--text);border-color:var(--accent)}
.filter-btn.active,.cat-btn.active{background:rgba(100,210,255,.16);border-color:rgba(100,210,255,.45);color:var(--text)}
.cat-btn{cursor:pointer;background:var(--panel);color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:6px 11px;font:inherit;font-size:12px;font-weight:700}
.cat-btn:hover{color:var(--text);border-color:var(--accent)}
.filter-count{color:var(--muted);font-size:12px;margin-left:auto;font-variant-numeric:tabular-nums}
.json-block{margin:0;white-space:pre-wrap;word-break:break-word;color:var(--text)}
.fold{background:var(--panel);border:1px solid var(--line);border-radius:20px;margin:12px 0;box-shadow:var(--shadow),var(--specular);overflow:hidden}
.fold>summary{cursor:pointer;list-style:none;padding:16px 18px;font-weight:700;letter-spacing:-.01em;display:flex;justify-content:space-between;align-items:center}
.fold>summary::-webkit-details-marker{display:none}
.fold>summary:after{content:"＋";color:var(--muted);font-weight:500}
.fold[open]>summary:after{content:"–"}
.fold .fold-body{padding:0 18px 16px;border-top:1px solid var(--line)}
.fold h2{margin-top:16px}
.inventory-line{color:var(--muted);font-size:12.5px;margin:0 0 8px}
footer{border-top:1px solid var(--line);padding:22px 28px;color:var(--muted);font-size:12px}
.footer-inner{max-width:1280px;margin:0 auto;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.top-link{color:var(--accent);text-decoration:none;font-weight:700}
.top-link:hover{text-decoration:underline}
@media (max-width:980px){
.bento-kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
.bento-charts,.chart-body{grid-template-columns:1fr}
.hero-top{flex-wrap:wrap}
.verdict{max-width:none;width:100%}
}
@media (max-width:760px){
.topnav-inner,.hero,main,footer{padding-left:16px;padding-right:16px}
.topnav-inner{grid-template-columns:1fr auto;grid-template-areas:"brand toggle" "nav nav";gap:8px 10px;padding-top:8px;padding-bottom:8px}
.brand{grid-area:brand}
.theme-toggle{grid-area:toggle}
.nav-links{grid-area:nav;justify-content:flex-start;flex-wrap:wrap;overflow:visible}
.nav-links a{padding:6px 9px;font-size:12.5px}
table{min-width:640px}
.hero{padding-top:18px}
.finding-card summary{grid-template-columns:1fr}
main{padding-bottom:44px}
.bento-kpis{grid-template-columns:1fr}
.legend-row{grid-template-columns:72px 1fr 44px}
.filter-count{margin-left:0;width:100%}
.kpi .v{font-size:34px}
}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important}}
@media print{
:root{--bg:#fff;--panel:#fff;--panel2:#f2f4f8;--line:#c7cfdd;--line2:#aeb8ca;--text:#111;--muted:#4a5568;--accent:#1d4ed8;--crit:#b91c1c;--high:#c2410c;--med:#a16207;--low:#0369a1;--info:#4b5563;--ok:#15803d}
body{background:#fff;color:#111;font-size:10.5pt}
.topnav,.skip-link,.findings-tools,.hero .meta{display:none!important}
.findings-table-wrap{display:block!important}
.finding-card details,.fold{display:block}
.finding-card .finding-body,.fold .fold-body{display:block}
.hero{padding:0 0 10px;background:none}
main{max-width:none;padding:0}
section{scroll-margin-top:0}
.card,.kpi,.chart-card,.note,.table-wrap,.fold{box-shadow:none}
.card,.kpi,.chart-card,.note,.table-wrap,tr{break-inside:avoid}
.table-wrap{overflow:visible}
footer{padding:12px 0 0}
.top-link{display:none}
a{color:inherit;text-decoration:none}
.badge{color:#111;background:#fff!important;border:1px solid #888}
.donut-track{stroke:#e5e7eb}
.cell-details summary::after{content:""}
@page{margin:12mm}
}
"##;

const SCRIPT: &str = r##"
(function () {
  document.documentElement.classList.add('js');
  var root = document.documentElement;
  var themeBtn = document.getElementById('theme-toggle');
  function applyTheme(theme) {
    root.setAttribute('data-theme', theme);
    if (themeBtn) {
      themeBtn.setAttribute('aria-pressed', theme === 'light' ? 'true' : 'false');
      themeBtn.setAttribute('aria-label', theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
      themeBtn.setAttribute('data-mode', theme);
    }
  }
  var stored = null;
  try { stored = window.localStorage.getItem('nrea-theme'); } catch (e) {}
  applyTheme(stored === 'light' ? 'light' : 'dark');
  if (themeBtn) themeBtn.addEventListener('click', function () {
    var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    applyTheme(next);
    try { window.localStorage.setItem('nrea-theme', next); } catch (e) {}
  });
  document.addEventListener('keydown', function (ev) {
    if (ev.key === 't' && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
      var tag = (ev.target && ev.target.tagName) || '';
      if (tag !== 'INPUT' && tag !== 'TEXTAREA') themeBtn && themeBtn.click();
    }
  });
  function download(name, text, type) {
    var blob = new Blob([text], { type: type });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }
  var jsonBtn = document.getElementById('export-json');
  var csvBtn = document.getElementById('export-csv');
  var jsonSrc = document.getElementById('nrea-export-json');
  var csvSrc = document.getElementById('nrea-export-csv');
  if (jsonBtn && jsonSrc) jsonBtn.addEventListener('click', function () {
    download('nrea-scan.json', jsonSrc.textContent || '', 'application/json');
  });
  if (csvBtn && csvSrc) csvBtn.addEventListener('click', function () {
    download('nrea-findings.csv', csvSrc.textContent || '', 'text/csv');
  });
  var fileSearch = document.getElementById('file-search');
  var fileTable = document.getElementById('file-table');
  if (fileSearch && fileTable && fileTable.tBodies.length) {
    var fileRows = Array.prototype.slice.call(fileTable.tBodies[0].rows);
    fileSearch.addEventListener('input', function () {
      var q = fileSearch.value.trim().toLowerCase();
      fileRows.forEach(function (row) {
        row.hidden = q && (row.textContent || '').toLowerCase().indexOf(q) === -1;
      });
    });
  }
  function openHashTarget() {
    var id = (location.hash || '').replace('#', '');
    if (!id) return;
    var el = document.getElementById(id);
    if (!el) return;
    if (el.tagName === 'DETAILS') el.open = true;
    var parent = el.closest('details');
    if (parent) parent.open = true;
  }
  window.addEventListener('hashchange', openHashTarget);
  Array.prototype.slice.call(document.querySelectorAll('.nav-links a')).forEach(function (link) {
    link.addEventListener('click', function () { setTimeout(openHashTarget, 0); });
  });
  openHashTarget();
  window.addEventListener('beforeprint', function () {
    var details = document.querySelectorAll('details');
    for (var i = 0; i < details.length; i++) details[i].open = true;
  });
  var table = document.getElementById('findings-table');
  var cardsRoot = document.getElementById('finding-cards');
  if ((!table || !table.tBodies || !table.tBodies.length) && !cardsRoot) return;
  var rows = table && table.tBodies.length ? Array.prototype.slice.call(table.tBodies[0].rows) : [];
  var cards = cardsRoot ? Array.prototype.slice.call(cardsRoot.querySelectorAll('.finding-card')) : [];
  var search = document.getElementById('findings-search');
  var buttons = Array.prototype.slice.call(document.querySelectorAll('.filter-btn'));
  var catButtons = Array.prototype.slice.call(document.querySelectorAll('.cat-btn'));
  var sortSel = document.getElementById('findings-sort');
  var count = document.getElementById('findings-count');
  var noMatch = document.getElementById('findings-no-match');
  var total = Math.max(rows.length, cards.length);
  var active = 'all';
  var activeCat = 'all';
  var sevRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  function cmp(a, b, mode) {
    if (mode === 'path') return (a.getAttribute('data-path') || '').localeCompare(b.getAttribute('data-path') || '');
    if (mode === 'rule') return (a.getAttribute('data-rule') || '').localeCompare(b.getAttribute('data-rule') || '');
    if (mode === 'category') return (a.getAttribute('data-category') || '').localeCompare(b.getAttribute('data-category') || '');
    var ra = sevRank[a.getAttribute('data-severity') || ''] ;
    var rb = sevRank[b.getAttribute('data-severity') || ''];
    if (ra == null) ra = 9;
    if (rb == null) rb = 9;
    if (ra !== rb) return ra - rb;
    return (a.getAttribute('data-path') || '').localeCompare(b.getAttribute('data-path') || '');
  }
  function sortNodes(list, parent, mode) {
    if (!parent) return;
    list.sort(function (a, b) { return cmp(a, b, mode); });
    list.forEach(function (node) { parent.appendChild(node); });
  }
  function apply() {
    var q = search ? search.value.trim().toLowerCase() : '';
    var shown = 0;
    function matchNode(node) {
      var sev = node.getAttribute('data-severity') || '';
      var cat = node.getAttribute('data-category') || '';
      var matchSev = active === 'all' || sev === active;
      var matchCat = activeCat === 'all' || cat === activeCat;
      var matchText = !q || (node.textContent || '').toLowerCase().indexOf(q) !== -1;
      return matchSev && matchCat && matchText;
    }
    rows.forEach(function (row) {
      var show = matchNode(row);
      row.hidden = !show;
      if (show) shown++;
    });
    cards.forEach(function (card) {
      card.hidden = !matchNode(card);
    });
    if (!rows.length) {
      shown = 0;
      cards.forEach(function (card) { if (!card.hidden) shown++; });
    }
    if (count) count.textContent = 'Showing ' + shown + ' of ' + total + ' findings';
    if (noMatch) noMatch.hidden = shown !== 0;
    buttons.forEach(function (btn) {
      var on = btn.getAttribute('data-filter') === active;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    catButtons.forEach(function (btn) {
      var on = btn.getAttribute('data-category-filter') === activeCat;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
  }
  function applySort() {
    var mode = sortSel ? sortSel.value : 'severity';
    if (table && table.tBodies.length) sortNodes(rows, table.tBodies[0], mode);
    if (cardsRoot) sortNodes(cards, cardsRoot, mode);
    apply();
  }
  if (search) search.addEventListener('input', apply);
  if (sortSel) sortSel.addEventListener('change', applySort);
  buttons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      active = btn.getAttribute('data-filter') || 'all';
      apply();
    });
  });
  catButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      activeCat = btn.getAttribute('data-category-filter') || 'all';
      apply();
    });
  });
  applySort();
})();
"##;

fn badge(sev: Severity) -> String {
    format!(
        "<span class=\"badge {}\">{}</span>",
        sev.as_str(),
        esc(sev.as_str())
    )
}

fn fmt_u64(n: u64) -> String {
    let raw = n.to_string();
    let mut out = String::new();
    for (i, c) in raw.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out.chars().rev().collect()
}

fn fmt_usize(n: usize) -> String {
    fmt_u64(n as u64)
}

fn short_version(version: &str) -> String {
    let mut parts = version.split('.');
    match (parts.next(), parts.next()) {
        (Some(maj), Some(min)) if !maj.is_empty() && !min.is_empty() => format!("v{maj}.{min}"),
        _ => format!("v{version}"),
    }
}

fn shield_mark() -> &'static str {
    "<svg viewBox=\"0 0 32 32\" aria-hidden=\"true\" focusable=\"false\"><defs><linearGradient id=\"nrea-shield\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#64D2FF\"/><stop offset=\"1\" stop-color=\"#00E599\"/></linearGradient></defs><path d=\"M16 3.2 26.4 7v8.1c0 6.3-4.2 10.8-10.4 13.1C9.8 25.9 5.6 21.4 5.6 15.1V7L16 3.2z\" fill=\"none\" stroke=\"url(#nrea-shield)\" stroke-width=\"1.8\" stroke-linejoin=\"round\"/><path d=\"M11.2 16.1 14.4 19.2 21 12.4\" fill=\"none\" stroke=\"url(#nrea-shield)\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>"
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn findings_csv(scan: &ScanReport) -> String {
    let mut out = String::from("id,rule_id,severity,category,path,title,evidence,remediation\n");
    for f in &scan.findings {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            csv_escape(&f.id),
            csv_escape(&f.rule_id),
            csv_escape(f.severity.as_str()),
            csv_escape(&f.category),
            csv_escape(&f.path),
            csv_escape(&f.title),
            csv_escape(&f.evidence),
            csv_escape(&f.remediation)
        ));
    }
    out
}

fn verdict(scan: &ScanReport) -> (&'static str, &'static str, &'static str) {
    if !scan.completeness.complete {
        (
            "incomplete",
            "INCOMPLETE SCAN",
            "The scan did not finish. Treat these results as partial.",
        )
    } else if scan.summary.critical > 0 {
        (
            "critical",
            "CRITICAL EXPOSURE",
            "Critical findings should be removed before this artifact ships.",
        )
    } else if scan.summary.high > 0 {
        (
            "high",
            "HIGH RISK",
            "High-severity exposures are present in this artifact.",
        )
    } else if scan.summary.medium > 0 {
        (
            "medium",
            "REVIEW REQUIRED",
            "Medium-severity exposures should be reviewed before release.",
        )
    } else if scan.summary.total > 0 {
        (
            "low",
            "LOW EXPOSURE",
            "Only low or informational findings were recorded under this policy.",
        )
    } else {
        (
            "clean",
            "CLEAN UNDER POLICY",
            "No findings matched this policy. This is not proof of reverse-engineering resistance.",
        )
    }
}

fn stacked_severity_bar(summary: &SeverityCounts) -> String {
    let parts = [
        (summary.critical, "critical"),
        (summary.high, "high"),
        (summary.medium, "medium"),
        (summary.low, "low"),
        (summary.info, "info"),
    ];
    let total: usize = parts.iter().map(|p| p.0).sum();
    let mut out = String::from(
        "<div class=\"stack-bar\" role=\"img\" aria-label=\"Stacked severity distribution\">",
    );
    if total == 0 {
        out.push_str("<div class=\"stack-seg clean\" style=\"width:100%\"></div>");
    } else {
        for (count, class) in parts {
            if count == 0 {
                continue;
            }
            let pct = (count as f64 / total as f64) * 100.0;
            out.push_str(&format!(
                "<div class=\"stack-seg {class}\" style=\"width:{pct:.2}%\" title=\"{class}: {count}\"></div>"
            ));
        }
    }
    out.push_str("</div>");
    out
}

fn finding_cards(scan: &ScanReport) -> String {
    let mut out = String::from("<div class=\"finding-cards\" id=\"finding-cards\">");
    for (idx, f) in scan.findings.iter().enumerate() {
        out.push_str(&format!(
            "<article class=\"finding-card {}\" data-severity=\"{}\" data-category=\"{}\" data-path=\"{}\" data-rule=\"{}\" data-index=\"{}\"><details><summary>{}<div><div class=\"finding-title\">{}</div><div class=\"finding-meta\"><span class=\"chip\">{}</span> · <span class=\"chip\">{}</span> · {}</div></div></summary><div class=\"finding-body\"><h3>Evidence</h3><p>{}</p><h3>Remediation</h3><p>{}</p></div></details></article>",
            esc(f.severity.as_str()),
            esc(f.severity.as_str()),
            esc(&f.category),
            esc(&f.path),
            esc(&f.rule_id),
            idx,
            badge(f.severity),
            esc(&f.title),
            esc(&f.rule_id),
            esc(&f.path),
            esc(&f.category),
            esc(&f.evidence),
            esc(&f.remediation)
        ));
    }
    out.push_str("</div>");
    out
}

fn donut_chart(summary: &SeverityCounts) -> String {
    let parts = [
        ("Critical", summary.critical, "critical", "g-crit"),
        ("High", summary.high, "high", "g-high"),
        ("Medium", summary.medium, "medium", "g-med"),
        ("Low", summary.low, "low", "g-low"),
        ("Info", summary.info, "info", "g-info"),
    ];
    let total: usize = parts.iter().map(|p| p.1).sum();
    let circumference = 2.0 * std::f64::consts::PI * 54.0;
    let mut segs = String::new();
    let mut offset = 0.0_f64;
    if total > 0 {
        for (label, count, class, grad) in parts {
            if count == 0 {
                continue;
            }
            let frac = count as f64 / total as f64;
            let len = frac * circumference;
            let draw = if len > 3.0 { len - 1.5 } else { len };
            let gap = (circumference - draw).max(0.0);
            segs.push_str(&format!(
                "<circle class=\"donut-seg {}\" cx=\"80\" cy=\"80\" r=\"54\" stroke=\"url(#{})\" stroke-dasharray=\"{:.2} {:.2}\" stroke-dashoffset=\"{:.2}\" transform=\"rotate(-90 80 80)\" filter=\"url(#glow)\"><title>{}: {}</title></circle>",
                class,
                grad,
                draw,
                gap,
                -offset,
                esc(label),
                count
            ));
            offset += len;
        }
    } else {
        segs.push_str("<circle class=\"donut-seg\" cx=\"80\" cy=\"80\" r=\"54\" stroke=\"url(#g-clean)\" stroke-dasharray=\"339.29 0\" transform=\"rotate(-90 80 80)\" filter=\"url(#glow)\"><title>No findings</title></circle>");
    }
    format!(
        "<svg class=\"donut\" viewBox=\"0 0 160 160\" role=\"img\" aria-label=\"Severity distribution donut chart: {} total findings\"><defs><linearGradient id=\"g-crit\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#FF375F\"/><stop offset=\"1\" stop-color=\"#FF6B81\"/></linearGradient><linearGradient id=\"g-high\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#FF6B35\"/><stop offset=\"1\" stop-color=\"#FF9F0A\"/></linearGradient><linearGradient id=\"g-med\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#FFD60A\"/><stop offset=\"1\" stop-color=\"#FFE58A\"/></linearGradient><linearGradient id=\"g-low\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#38BDF8\"/><stop offset=\"1\" stop-color=\"#64D2FF\"/></linearGradient><linearGradient id=\"g-info\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#64D2FF\"/><stop offset=\"1\" stop-color=\"#A5E8FF\"/></linearGradient><linearGradient id=\"g-clean\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#00E599\"/><stop offset=\"1\" stop-color=\"#30D158\"/></linearGradient><filter id=\"glow\" x=\"-40%\" y=\"-40%\" width=\"180%\" height=\"180%\"><feGaussianBlur stdDeviation=\"2.4\" result=\"b\"/><feMerge><feMergeNode in=\"b\"/><feMergeNode in=\"SourceGraphic\"/></feMerge></filter></defs><circle class=\"donut-track\" cx=\"80\" cy=\"80\" r=\"54\"/><g>{}</g><text class=\"donut-total\" x=\"80\" y=\"82\">{}</text><text class=\"donut-sub\" x=\"80\" y=\"98\">findings</text></svg>",
        total, segs, total
    )
}

fn severity_legend(summary: &SeverityCounts) -> String {
    let rows = [
        ("Critical", summary.critical, "critical"),
        ("High", summary.high, "high"),
        ("Medium", summary.medium, "medium"),
        ("Low", summary.low, "low"),
        ("Info", summary.info, "info"),
    ];
    let total = summary.total.max(rows.iter().map(|r| r.1).sum());
    let max = rows.iter().map(|r| r.1).max().unwrap_or(0).max(1);
    let mut out = String::from("<div class=\"legend\">");
    for (label, count, class) in rows {
        let pct = if total == 0 {
            0.0
        } else {
            (count as f64 / total as f64) * 100.0
        };
        let width = (count as f64 / max as f64) * 100.0;
        out.push_str(&format!(
            "<div class=\"legend-row\"><div class=\"legend-label\">{}</div><div class=\"legend-track\"><div class=\"legend-fill {}\" style=\"width:{:.1}%\"></div></div><div class=\"legend-count\">{}<small>{:.1}%</small></div></div>",
            esc(label),
            class,
            width,
            count,
            pct
        ));
    }
    out.push_str("</div>");
    out
}

fn category_rank(scan: &ScanReport, category: &str) -> u8 {
    let mut rank = 4u8;
    for f in &scan.findings {
        if f.category == category {
            rank = rank.min(match f.severity {
                Severity::Critical => 0,
                Severity::High => 1,
                Severity::Medium => 2,
                Severity::Low => 3,
                Severity::Info => 4,
            });
        }
    }
    rank
}

fn category_chart(scan: &ScanReport) -> String {
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for f in &scan.findings {
        *counts.entry(f.category.as_str()).or_insert(0) += 1;
    }
    if counts.is_empty() {
        return "<div class=\"note ok\">No finding categories in this scan.</div>".into();
    }
    let max = counts.values().copied().max().unwrap_or(1).max(1);
    let row_h = 28.0;
    let height = 8.0 + counts.len() as f64 * row_h;
    let mut out = format!(
        "<svg class=\"cat-chart\" viewBox=\"0 0 520 {height:.0}\" role=\"img\" aria-label=\"Findings by category\"><defs><linearGradient id=\"c-crit\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"0\"><stop offset=\"0\" stop-color=\"#FF375F\"/><stop offset=\"1\" stop-color=\"#FF6B81\"/></linearGradient><linearGradient id=\"c-high\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"0\"><stop offset=\"0\" stop-color=\"#FF6B35\"/><stop offset=\"1\" stop-color=\"#FF9F0A\"/></linearGradient><linearGradient id=\"c-med\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"0\"><stop offset=\"0\" stop-color=\"#FFD60A\"/><stop offset=\"1\" stop-color=\"#FFE58A\"/></linearGradient><linearGradient id=\"c-low\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"0\"><stop offset=\"0\" stop-color=\"#38BDF8\"/><stop offset=\"1\" stop-color=\"#64D2FF\"/></linearGradient></defs>"
    );
    for (i, (category, count)) in counts.iter().enumerate() {
        let y = 6.0 + i as f64 * row_h;
        let width = (*count as f64 / max as f64) * 250.0;
        let grad = match category_rank(scan, category) {
            0 => "c-crit",
            1 => "c-high",
            2 => "c-med",
            _ => "c-low",
        };
        out.push_str(&format!(
            "<text class=\"cat-label\" x=\"0\" y=\"{:.1}\" font-size=\"11\">{}</text><rect class=\"cat-track\" x=\"168\" y=\"{:.1}\" width=\"250\" height=\"10\" rx=\"5\"/><rect x=\"168\" y=\"{:.1}\" width=\"{:.1}\" height=\"10\" rx=\"5\" fill=\"url(#{})\"><title>{}: {}</title></rect><text class=\"cat-count\" x=\"430\" y=\"{:.1}\" font-size=\"12\" font-weight=\"700\">{}</text>",
            y + 12.0,
            esc(category),
            y + 4.0,
            y + 4.0,
            width.max(if *count > 0 { 8.0 } else { 0.0 }),
            grad,
            esc(category),
            count,
            y + 12.0,
            count
        ));
    }
    out.push_str("</svg>");
    out
}

fn exposure_split(scan: &ScanReport) -> (usize, usize, usize) {
    let asset_paths: std::collections::BTreeSet<&str> =
        scan.assets.iter().map(|a| a.path.as_str()).collect();
    let mut exposed = std::collections::BTreeSet::new();
    let mut artifact = 0usize;
    for f in &scan.findings {
        if asset_paths.contains(f.path.as_str())
            || (scan.assets.is_empty() && f.path != "." && !f.path.is_empty())
        {
            exposed.insert(f.path.as_str());
        } else {
            artifact += 1;
        }
    }
    let exposed_n = exposed.len().min(scan.files_scanned);
    let clean = scan.files_scanned.saturating_sub(exposed_n);
    (clean, exposed_n, artifact)
}

fn exposure_bar(scan: &ScanReport) -> String {
    let (clean, exposed, artifact) = exposure_split(scan);
    let total = scan.files_scanned.max(1);
    let clean_pct = (clean as f64 / total as f64) * 100.0;
    let exposed_pct = (exposed as f64 / total as f64) * 100.0;
    let exposed_class = if scan.summary.critical > 0 || scan.summary.high > 0 {
        "exposed"
    } else if scan.summary.medium > 0 {
        "high"
    } else {
        "low"
    };
    format!(
        "<div class=\"stack-bar\" role=\"img\" aria-label=\"Clean versus exposed files\"><div class=\"stack-seg clean\" style=\"width:{clean_pct:.2}%\" title=\"files without findings: {clean}\"></div><div class=\"stack-seg {exposed_class}\" style=\"width:{exposed_pct:.2}%\" title=\"files with findings: {exposed}\"></div></div><div class=\"exposure-meta\"><span><b>{}</b> files without findings</span><span><b>{}</b> files with findings</span><span><b>{}</b> artifact-level finding(s)</span></div>",
        fmt_usize(clean),
        fmt_usize(exposed),
        fmt_usize(artifact)
    )
}

fn cell_detail(text: &str) -> String {
    let mut chars = text.chars();
    let preview: String = chars.by_ref().take(90).collect();
    if chars.next().is_none() {
        return esc(text);
    }
    format!(
        "<details class=\"cell-details\"><summary title=\"Expand full text\">{}…</summary><div class=\"full\">{}</div></details>",
        esc(&preview),
        esc(text)
    )
}

fn coverage_label(scan: &ScanReport) -> String {
    let skipped = scan.completeness.skipped.len();
    let denom = scan.files_scanned + skipped;
    if !scan.completeness.complete {
        return format!("{} file(s), {} skipped", scan.files_scanned, skipped);
    }
    if denom == 0 {
        "0 file(s), 0 skipped".into()
    } else {
        let pct = ((scan.files_scanned as f64 / denom as f64) * 100.0).round() as usize;
        format!(
            "{pct}% coverage · {} file(s), {} skipped",
            scan.files_scanned, skipped
        )
    }
}

pub fn render_dashboard(title: &str, scan: &ScanReport, extras: &DashboardExtras<'_>) -> String {
    let mut h = String::with_capacity(28_000);
    let (verdict_class, verdict_label, verdict_detail) = verdict(scan);
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    h.push_str("<meta name=\"color-scheme\" content=\"dark light\">");
    h.push_str(&format!("<title>{}</title>", esc(title)));
    h.push_str("<style>");
    h.push_str(CSS);
    h.push_str("</style></head>");
    h.push_str(&format!("<body id=\"top\" class=\"risk-{verdict_class}\">"));
    h.push_str("<a class=\"skip-link\" href=\"#main\">Skip to report content</a>");

    h.push_str("<nav class=\"topnav\" aria-label=\"Report sections\"><div class=\"topnav-inner\"><a class=\"brand\" href=\"#top\">");
    h.push_str(shield_mark());
    h.push_str("<span class=\"brand-name\">NREA</span>");
    h.push_str(&format!(
        "<span class=\"brand-ver\">{}</span></a>",
        esc(&short_version(&scan.tool.version))
    ));
    h.push_str("<div class=\"nav-links\">");
    h.push_str("<a href=\"#summary\">Overview</a><a href=\"#severity\">Analytics</a><a href=\"#findings\">Findings</a><a href=\"#files\">Files</a><a href=\"#security\">Security</a><a href=\"#export\">Export</a>");
    h.push_str("</div><button type=\"button\" class=\"theme-toggle\" id=\"theme-toggle\" aria-pressed=\"false\" aria-label=\"Switch to light theme\"><span>Appearance</span><span class=\"knob\" aria-hidden=\"true\"></span></button></div></nav>");

    h.push_str("<header class=\"hero\"><div class=\"hero-inner\"><div class=\"hero-top\"><div>");
    h.push_str("<p class=\"eyebrow\">Protect. Verify. Prove.</p>");
    h.push_str(&format!("<h1>{}</h1>", esc(title)));
    h.push_str(&format!(
        "<div class=\"meta\"><span class=\"pill\">generated {}</span><span class=\"pill\">nrea {}</span><span class=\"pill\">profile {}</span><span class=\"pill\">target {}</span><span class=\"pill\">policy {}</span></div>",
        esc(&scan.generated_utc),
        esc(&scan.tool.version),
        esc(&scan.profile),
        esc(&scan.root_label),
        esc(&scan.policy_name)
    ));
    h.push_str("</div>");
    h.push_str(&format!(
        "<aside class=\"verdict {}\" aria-label=\"Scan verdict\"><div class=\"k\">Verdict</div><div class=\"label\">{}</div><div class=\"detail\">{}</div></aside>",
        verdict_class,
        esc(verdict_label),
        esc(verdict_detail)
    ));
    h.push_str("</div></div></header><main id=\"main\" tabindex=\"-1\">");

    let crit_high = scan.summary.critical + scan.summary.high;
    let risk_class = if scan.summary.critical > 0 {
        "kpi risk hot"
    } else if crit_high > 0 {
        "kpi risk"
    } else {
        "kpi risk calm"
    };
    let complete_badge = if scan.completeness.complete && scan.completeness.skipped.is_empty() {
        "<div class=\"complete-badge\">100% Complete</div>"
    } else if scan.completeness.complete {
        "<div class=\"complete-badge\">Complete</div>"
    } else {
        "<div class=\"complete-badge bad\">INCOMPLETE</div>"
    };
    h.push_str("<section id=\"summary\" aria-labelledby=\"h-summary\"><h2 id=\"h-summary\">Executive summary</h2>");
    h.push_str("<div class=\"bento-kpis\">");
    h.push_str(&format!(
        "<article class=\"kpi\"><div class=\"k\">Files Scanned</div><div class=\"v\">{}</div><div class=\"sub\">{} directories · {} bytes</div><div class=\"micro\"><span style=\"width:100%\"></span></div></article>",
        fmt_usize(scan.files_scanned),
        fmt_usize(scan.directories_scanned),
        fmt_u64(scan.total_bytes)
    ));
    h.push_str(&format!(
        "<article class=\"kpi\"><div class=\"k\">Total Findings</div><div class=\"v\">{}</div><div class=\"mini-pills\"><span class=\"critical\">C {}</span><span class=\"high\">H {}</span><span class=\"medium\">M {}</span><span class=\"low\">L {}</span></div></article>",
        fmt_usize(scan.summary.total),
        scan.summary.critical,
        scan.summary.high,
        scan.summary.medium,
        scan.summary.low
    ));
    h.push_str(&format!(
        "<article class=\"{}\"><div class=\"k\">Critical / High</div><div class=\"v\">{} / {}</div><div class=\"sub\"><span class=\"risk-dot\"></span>{}</div></article>",
        risk_class,
        scan.summary.critical,
        scan.summary.high,
        if crit_high == 0 {
            "No critical or high findings"
        } else {
            "Review before release"
        }
    ));
    h.push_str(&format!(
        "<article class=\"kpi\"><div class=\"k\">Completeness</div>{}<div class=\"sub\">{}</div></article>",
        complete_badge,
        esc(&coverage_label(scan))
    ));
    h.push_str("</div>");
    h.push_str(&format!(
        "<p class=\"inventory-line\" id=\"inventory\">Release inventory · {} file(s), {} director(y/ies), {} bytes scanned under policy <code>{}</code>. Counts come from this scan report.</p>",
        scan.files_scanned,
        scan.directories_scanned,
        scan.total_bytes,
        esc(&scan.policy_name)
    ));
    h.push_str("</section>");

    h.push_str(
        "<section id=\"severity\" aria-labelledby=\"h-severity\"><div class=\"bento-charts\">",
    );
    h.push_str("<article class=\"chart-card\"><div class=\"chart-head\"><h2 id=\"h-severity\">Findings by severity</h2></div><div class=\"chart-body\"><div class=\"donut-wrap\">");
    h.push_str(&donut_chart(&scan.summary));
    h.push_str("</div>");
    h.push_str(&severity_legend(&scan.summary));
    h.push_str("</div>");
    h.push_str(&stacked_severity_bar(&scan.summary));
    h.push_str("</article>");
    h.push_str("<article class=\"chart-card\" id=\"categories\"><div class=\"chart-head\"><h2 id=\"h-categories\">Findings by category</h2></div>");
    h.push_str(&category_chart(scan));
    h.push_str("<h3>Exposure distribution</h3>");
    h.push_str(&exposure_bar(scan));
    h.push_str("</article></div>");
    h.push_str("<p class=\"inventory-line\">NREA does not invent a universal security score. Findings are exposure indicators; counts are not a guarantee of protection.</p></section>");

    h.push_str("<section id=\"findings\" aria-labelledby=\"h-findings\"><h2 id=\"h-findings\">Exposure findings</h2>");
    if scan.findings.is_empty() {
        h.push_str("<div class=\"note ok\">No findings matched the configured policy. This means the scan was clean under this policy, not that the software is impossible to reverse engineer.</div>");
    } else {
        let mut counts = [0usize; 5];
        for f in &scan.findings {
            let idx = match f.severity {
                Severity::Critical => 0,
                Severity::High => 1,
                Severity::Medium => 2,
                Severity::Low => 3,
                Severity::Info => 4,
            };
            counts[idx] += 1;
        }
        let total = scan.findings.len();
        h.push_str("<div class=\"findings-tools\">");
        h.push_str("<label class=\"search-label\" for=\"findings-search\">Search findings</label>");
        h.push_str("<input type=\"search\" id=\"findings-search\" placeholder=\"Search rule, path, title, evidence…\" autocomplete=\"off\" spellcheck=\"false\">");
        h.push_str("<div class=\"filter-group\" role=\"group\" aria-label=\"Filter findings by severity\">");
        let filters = [
            ("all", "All", total),
            ("critical", "Critical", counts[0]),
            ("high", "High", counts[1]),
            ("medium", "Medium", counts[2]),
            ("low", "Low", counts[3]),
            ("info", "Info", counts[4]),
        ];
        for (value, label, count) in filters {
            let active = value == "all";
            h.push_str(&format!(
                "<button type=\"button\" class=\"filter-btn{}\" data-filter=\"{}\" aria-pressed=\"{}\">{} ({})</button>",
                if active { " active" } else { "" },
                value,
                if active { "true" } else { "false" },
                label,
                count
            ));
        }
        h.push_str("</div>");
        let mut categories: std::collections::BTreeMap<&str, usize> =
            std::collections::BTreeMap::new();
        for f in &scan.findings {
            *categories.entry(f.category.as_str()).or_insert(0) += 1;
        }
        h.push_str("<div class=\"filter-group\" role=\"group\" aria-label=\"Filter findings by category\">");
        h.push_str(&format!(
            "<button type=\"button\" class=\"cat-btn active\" data-category-filter=\"all\" aria-pressed=\"true\">All categories ({})</button>",
            total
        ));
        for (category, count) in &categories {
            h.push_str(&format!(
                "<button type=\"button\" class=\"cat-btn\" data-category-filter=\"{}\" aria-pressed=\"false\">{} ({})</button>",
                esc(category),
                esc(category),
                count
            ));
        }
        h.push_str("</div>");
        h.push_str("<label class=\"sort-label\" for=\"findings-sort\">Sort</label>");
        h.push_str("<select id=\"findings-sort\" aria-label=\"Sort findings\"><option value=\"severity\">Severity</option><option value=\"path\">Path</option><option value=\"rule\">Rule</option><option value=\"category\">Category</option></select>");
        h.push_str(&format!(
            "<span class=\"filter-count\" id=\"findings-count\" role=\"status\" aria-live=\"polite\">Showing {total} of {total} findings</span>"
        ));
        h.push_str("</div>");
        h.push_str(&finding_cards(scan));
        h.push_str("<div class=\"table-wrap findings-table-wrap\"><table id=\"findings-table\"><thead><tr><th scope=\"col\">Severity</th><th scope=\"col\">Rule</th><th scope=\"col\">Path</th><th scope=\"col\">Title</th><th scope=\"col\">Evidence</th><th scope=\"col\">Remediation</th></tr></thead><tbody>");
        for f in &scan.findings {
            h.push_str(&format!(
                "<tr data-severity=\"{}\" data-category=\"{}\" data-path=\"{}\" data-rule=\"{}\"><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(f.severity.as_str()),
                esc(&f.category),
                esc(&f.path),
                esc(&f.rule_id),
                badge(f.severity),
                esc(&f.rule_id),
                esc(&f.path),
                esc(&f.title),
                cell_detail(&f.evidence),
                cell_detail(&f.remediation)
            ));
        }
        h.push_str("</tbody></table></div>");
        h.push_str("<div class=\"note\" id=\"findings-no-match\" hidden>No findings match the current search or severity filter.</div>");
    }
    h.push_str("</section>");

    h.push_str("<section id=\"remediation\" aria-labelledby=\"h-remediation\"><h2 id=\"h-remediation\">Remediation recommendations</h2>");
    if scan.findings.is_empty() {
        h.push_str("<div class=\"note ok\">No remediations required for the current policy findings.</div>");
    } else {
        h.push_str("<ul>");
        let mut seen = std::collections::BTreeSet::new();
        for f in &scan.findings {
            let key = format!("{}:{}", f.rule_id, f.remediation);
            if seen.insert(key) {
                h.push_str(&format!(
                    "<li><code>{}</code> — {}</li>",
                    esc(&f.rule_id),
                    esc(&f.remediation)
                ));
            }
        }
        h.push_str("</ul>");
    }
    h.push_str("</section>");

    h.push_str("<details class=\"fold\" id=\"files\" open><summary>Inventory &amp; Files</summary><div class=\"fold-body\">");
    h.push_str("<section aria-labelledby=\"h-files\"><h2 id=\"h-files\">File explorer</h2>");
    h.push_str("<div class=\"findings-tools\"><label class=\"search-label\" for=\"file-search\">Search files</label>");
    h.push_str("<input type=\"search\" id=\"file-search\" placeholder=\"Search path, sensitivity, reason…\" autocomplete=\"off\" spellcheck=\"false\"></div>");
    if scan.assets.is_empty() {
        h.push_str("<div class=\"note\">No files classified.</div>");
    } else {
        h.push_str("<div class=\"table-wrap\"><table id=\"file-table\"><thead><tr><th scope=\"col\">Path</th><th scope=\"col\">Sensitivity</th><th scope=\"col\">Bytes</th><th scope=\"col\">SHA-256</th></tr></thead><tbody>");
        for a in &scan.assets {
            h.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                esc(&a.path),
                esc(&a.sensitivity),
                a.size,
                esc(&a.sha256)
            ));
        }
        h.push_str("</tbody></table></div>");
    }
    h.push_str("</section>");
    h.push_str("<section id=\"assets\" aria-labelledby=\"h-assets\"><h2 id=\"h-assets\">Asset inventory</h2>");
    if scan.assets.is_empty() {
        h.push_str("<div class=\"note\">No assets classified.</div>");
    } else {
        h.push_str("<div class=\"table-wrap\"><table><thead><tr><th scope=\"col\">Path</th><th scope=\"col\">Sensitivity</th><th scope=\"col\">Bytes</th><th scope=\"col\">SHA-256</th><th scope=\"col\">Reason</th></tr></thead><tbody>");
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
        h.push_str("</tbody></table></div>");
    }
    h.push_str("</section></div></details>");

    h.push_str("<details class=\"fold\" id=\"security\"><summary>Integrity &amp; SBOM</summary><div class=\"fold-body\">");
    if let Some(p) = extras.protect {
        h.push_str("<section id=\"protection\" aria-labelledby=\"h-protection\"><h2 id=\"h-protection\">Protection actions</h2>");
        h.push_str(&format!(
            "<div class=\"note\">Profile <code>{}</code> · dry-run: <b>{}</b> · copied {} files ({} bytes) · removed {} · archived {} · manifest: {} · signed: {}<br>Rollback: {}</div>",
            esc(&p.profile),
            if p.dry_run { "yes (zero output/archive writes)" } else { "no" },
            p.files_copied,
            p.bytes_copied,
            p.files_removed,
            p.files_archived,
            if p.manifest_written { "written" } else { "not written" },
            if p.manifest_signed { "yes" } else { "no" },
            esc(&p.rollback)
        ));
        h.push_str("<div class=\"table-wrap\"><table><thead><tr><th scope=\"col\">Status</th><th scope=\"col\">Action</th><th scope=\"col\">Path</th><th scope=\"col\">Purpose</th><th scope=\"col\">Reversible</th><th scope=\"col\">Destination</th></tr></thead><tbody>");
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
        h.push_str("</tbody></table></div>");
        if !p.notes.is_empty() {
            h.push_str("<ul>");
            for n in &p.notes {
                h.push_str(&format!("<li>{}</li>", esc(n)));
            }
            h.push_str("</ul>");
        }
        h.push_str("</section>");
    }

    if let Some(c) = extras.compare {
        h.push_str("<section id=\"compare\" aria-labelledby=\"h-compare\"><h2 id=\"h-compare\">Before/after comparison</h2><div class=\"grid\">");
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
                "<div class=\"card\"><div class=\"k\">{}</div><div class=\"v small\">{}</div></div>",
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
        h.push_str("</section>");
    }

    h.push_str("<section id=\"integrity\" aria-labelledby=\"h-integrity\"><h2 id=\"h-integrity\">Artifact integrity</h2>");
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
                "<div class=\"table-wrap\"><table><thead><tr><th scope=\"col\">Kind</th><th scope=\"col\">Path</th><th scope=\"col\">Detail</th></tr></thead><tbody>",
            );
            for i in &v.issues {
                h.push_str(&format!(
                    "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                    esc(&i.kind),
                    esc(&i.path),
                    esc(&i.detail)
                ));
            }
            h.push_str("</tbody></table></div>");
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
    h.push_str("</section>");

    h.push_str(
        "<section id=\"sbom\" aria-labelledby=\"h-sbom\"><h2 id=\"h-sbom\">SBOM overview</h2>",
    );
    h.push_str(&format!(
        "<div class=\"note\">SBOM status: {}<br>Provenance status: {}</div>",
        esc(extras.sbom_status.unwrap_or("not run")),
        esc(extras
            .provenance_status
            .unwrap_or("not checked (no attestation verifier configured)"))
    ));
    if let Some(sbom) = &scan.external_sbom {
        h.push_str(&format!(
            "<div class=\"note\">External SBOM: {} CycloneDX spec {} ({} component(s)); SBOM not embedded.</div>",
            esc(&sbom.tool),
            esc(&sbom.spec_version),
            sbom.component_count
        ));
    }
    h.push_str("</section></div></details>");

    h.push_str("<details class=\"fold\" id=\"runtime\"><summary>Performance &amp; AI Shield</summary><div class=\"fold-body\">");
    h.push_str("<section id=\"performance\" aria-labelledby=\"h-performance\"><h2 id=\"h-performance\">Performance measurements</h2>");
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
    h.push_str("</section>");

    h.push_str("<section id=\"ai-shield\" aria-labelledby=\"h-ai-shield\"><h2 id=\"h-ai-shield\">NREA AI Shield — reconstruction-resistance evaluation</h2>");
    if let Some(ai) = extras.ai_benchmark {
        render_ai_section(&mut h, ai);
    } else {
        h.push_str("<div class=\"note\">AI Shield benchmark not run for this report. Run <code>nrea ai benchmark &lt;fixture&gt; --protected &lt;protected&gt;</code> to produce baseline vs protected measurements.</div>");
    }
    if let Some(llm) = extras.llm {
        render_llm_section(&mut h, llm);
    } else {
        h.push_str("<h3>LLM reconstruction benchmark</h3><div class=\"note\">LLM model benchmark runs are not attached to this report (NOT MEASURED). Pass <code>--llm-dir</code> or <code>--llm-baseline</code>/<code>--llm-protected</code> to <code>nrea report</code> to include measured runs.</div>");
    }
    h.push_str("</section>");

    h.push_str("<section id=\"human-benchmark\" aria-labelledby=\"h-human-benchmark\"><h2 id=\"h-human-benchmark\">Human benchmark</h2>");
    if let Some(hb) = extras.human_benchmark {
        h.push_str(&format!(
            "<div class=\"note\"><pre class=\"mono json-block\">{}</pre></div>",
            esc(&hb.to_string())
        ));
    } else {
        h.push_str("<div class=\"note\">No human participant results recorded yet (NOT MEASURED). Equivalent task definitions are available in <code>benchmarks/tasks/</code>.</div>");
    }
    h.push_str("</section></div></details>");

    h.push_str("<details class=\"fold\" id=\"assurance\"><summary>Capabilities, Completeness &amp; Limitations</summary><div class=\"fold-body\">");
    h.push_str("<section id=\"capabilities\" aria-labelledby=\"h-capabilities\"><h2 id=\"h-capabilities\">Capabilities &amp; unsupported items</h2>");
    h.push_str(
        "<div class=\"table-wrap\"><table><thead><tr><th scope=\"col\">Capability</th><th scope=\"col\">Status</th><th scope=\"col\">Detail</th></tr></thead><tbody>",
    );
    for c in &scan.capabilities {
        h.push_str(&format!(
            "<tr><td>{}</td><td><span class=\"pill\">{}</span></td><td>{}</td></tr>",
            esc(&c.name),
            esc(&c.status),
            esc(&c.detail)
        ));
    }
    h.push_str("</tbody></table></div></section>");

    h.push_str("<section id=\"completeness\" aria-labelledby=\"h-completeness\"><h2 id=\"h-completeness\">Scan completeness</h2>");
    h.push_str(&format!(
        "<div class=\"note\">Complete: <b>{}</b> · directories scanned: {} · skipped entries: {}</div>",
        scan.completeness.complete,
        scan.directories_scanned,
        scan.completeness.skipped.len()
    ));
    if !scan.completeness.skipped.is_empty() {
        h.push_str("<div class=\"table-wrap\"><table><thead><tr><th scope=\"col\">Skipped path</th><th scope=\"col\">Reason</th></tr></thead><tbody>");
        for s in &scan.completeness.skipped {
            h.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td>{}</td></tr>",
                esc(&s.path),
                esc(&s.reason)
            ));
        }
        h.push_str("</tbody></table></div>");
    }
    if !scan.completeness.notes.is_empty() {
        h.push_str("<ul>");
        for n in &scan.completeness.notes {
            h.push_str(&format!("<li>{}</li>", esc(n)));
        }
        h.push_str("</ul>");
    }
    h.push_str("</section>");

    h.push_str("<section id=\"limitations\" aria-labelledby=\"h-limitations\"><h2 id=\"h-limitations\">Known limitations</h2><ul>");
    for l in &scan.limitations {
        h.push_str(&format!("<li>{}</li>", esc(l)));
    }
    h.push_str("</ul></section></div></details>");

    let export_json = serde_json::to_string_pretty(scan).unwrap_or_else(|_| "{}".into());
    let export_csv = findings_csv(scan);
    h.push_str("<section id=\"export\" aria-labelledby=\"h-export\"><h2 id=\"h-export\">Export JSON and CSV</h2>");
    h.push_str("<div class=\"export-row\"><button type=\"button\" class=\"export-btn\" id=\"export-json\">Export JSON</button>");
    h.push_str(
        "<button type=\"button\" class=\"export-btn\" id=\"export-csv\">Export CSV</button></div>",
    );
    h.push_str("<div class=\"note\">Exports are generated from this report in the browser. Nothing is uploaded.</div>");
    h.push_str(&format!(
        "<pre id=\"nrea-export-json\" hidden>{}</pre><pre id=\"nrea-export-csv\" hidden>{}</pre>",
        esc(&export_json),
        esc(&export_csv)
    ));
    h.push_str("</section>");
    h.push_str("</main><footer><div class=\"footer-inner\"><span>Generated locally by NREA. No telemetry, no cloud upload. Protect. Verify. Prove.</span><a class=\"top-link\" href=\"#top\">Back to top ↑</a></div></footer>");
    h.push_str("<script>");
    h.push_str(SCRIPT);
    h.push_str("</script></body></html>\n");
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
            "<div class=\"grid\"><div class=\"card\"><div class=\"k\">Baseline task exposure</div><div class=\"v\">{}</div></div><div class=\"card\"><div class=\"k\">Protected task exposure</div><div class=\"v\">{}</div></div><div class=\"card\"><div class=\"k\">Measurement</div><div class=\"v small\">{}</div></div></div>",
            esc(&baseline_rate),
            esc(&protected_rate),
            esc(summary.get("measurement").and_then(|v| v.as_str()).unwrap_or("NOT MEASURED"))
        ));
    }
    if let Some(tasks) = ai.get("tasks").and_then(|v| v.as_array()) {
        h.push_str("<div class=\"table-wrap\"><table><thead><tr><th scope=\"col\">Task</th><th scope=\"col\">Description</th><th scope=\"col\">Baseline exposed</th><th scope=\"col\">Protected exposed</th></tr></thead><tbody>");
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
        h.push_str("</tbody></table></div>");
    }
    if let Some(notes) = ai.get("notes").and_then(|v| v.as_array()) {
        h.push_str("<ul>");
        for n in notes {
            let text = n
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| n.to_string());
            h.push_str(&format!("<li>{}</li>", esc(&text)));
        }
        h.push_str("</ul>");
    }
}

fn llm_text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => "n/a".into(),
        Some(other) => other.to_string(),
    }
}

fn llm_number(v: &Value, key: &str) -> Option<f64> {
    v.get(key).and_then(|x| x.as_f64())
}

fn llm_passed_total(run: &Value) -> Option<(u64, u64)> {
    match (
        run.get("passed").and_then(|v| v.as_u64()),
        run.get("total_tasks").and_then(|v| v.as_u64()),
    ) {
        (Some(p), Some(t)) => Some((p, t)),
        _ => None,
    }
}

fn llm_rate(run: &Value) -> Option<f64> {
    run.get("success_rate").and_then(|v| v.as_f64())
}

fn llm_observed_models(run: &Value) -> Vec<String> {
    run.get("observed_models")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| x.to_string())
                })
                .collect()
        })
        .unwrap_or_default()
}

fn llm_budget(run: &Value) -> String {
    match run.get("budget") {
        Some(b) if !b.is_null() => format!(
            "temperature {}, max_output_tokens {}",
            llm_text(b, "temperature"),
            llm_text(b, "max_output_tokens")
        ),
        _ => "n/a".into(),
    }
}

fn render_llm_tasks(h: &mut String, label: &str, run: Option<&Value>) {
    h.push_str(&format!("<h3>{} — LLM per-task results</h3>", esc(label)));
    let Some(r) = run else {
        h.push_str("<div class=\"note\">Run not attached.</div>");
        return;
    };
    let results = r.get("results").and_then(|v| v.as_array());
    let Some(results) = results else {
        h.push_str("<div class=\"note\">No per-task results recorded.</div>");
        return;
    };
    if results.is_empty() {
        h.push_str("<div class=\"note\">No per-task results recorded.</div>");
        return;
    }
    h.push_str("<div class=\"table-wrap\"><table><thead><tr><th scope=\"col\">Task</th><th scope=\"col\">Description</th><th scope=\"col\">Ground truth present</th><th scope=\"col\">Verdict</th><th scope=\"col\">Success</th><th scope=\"col\">Error</th><th scope=\"col\">Answer</th></tr></thead><tbody>");
    for t in results {
        let gt = match t.get("ground_truth_present").and_then(|v| v.as_bool()) {
            Some(true) => "yes".to_string(),
            Some(false) => "no".to_string(),
            None => "n/a".to_string(),
        };
        let success = match t.get("success").and_then(|v| v.as_bool()) {
            Some(true) => "<span class=\"ok\">pass</span>".to_string(),
            Some(false) => "<span class=\"bad\">fail</span>".to_string(),
            None => "<span class=\"warn\">n/a</span>".to_string(),
        };
        let error = match t.get("error") {
            Some(Value::String(s)) if !s.is_empty() => cell_detail(s),
            Some(Value::String(_)) | Some(Value::Null) | None => "—".into(),
            Some(other) => cell_detail(&other.to_string()),
        };
        let answer = match t.get("answer") {
            Some(Value::String(s)) if !s.is_empty() => cell_detail(s),
            Some(Value::String(_)) | Some(Value::Null) | None => "—".into(),
            Some(other) => cell_detail(&other.to_string()),
        };
        h.push_str(&format!(
            "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&llm_text(t, "id")),
            esc(&llm_text(t, "description")),
            esc(&gt),
            esc(&llm_text(t, "verdict")),
            success,
            error,
            answer,
        ));
    }
    h.push_str("</tbody></table></div>");
}

fn render_llm_section(h: &mut String, llm: &Value) {
    let baseline = llm.get("baseline").filter(|v| !v.is_null());
    let protected = llm.get("protected").filter(|v| !v.is_null());
    if baseline.is_none() && protected.is_none() {
        h.push_str("<h3>LLM reconstruction benchmark</h3><div class=\"note\">LLM model benchmark runs are not attached to this report (NOT MEASURED).</div>");
        return;
    }
    h.push_str("<h3>LLM reconstruction benchmark (MEASURED)</h3>");

    let pass_card = |run: Option<&Value>| -> String {
        match run {
            Some(r) => match llm_passed_total(r) {
                Some((p, t)) => {
                    let rate = llm_rate(r)
                        .map(|x| format!("{:.1}%", x * 100.0))
                        .unwrap_or_else(|| "n/a".into());
                    format!("{p}/{t} ({rate})")
                }
                None => "n/a".into(),
            },
            None => "not attached".into(),
        }
    };
    let provider_model = |run: Option<&Value>| -> String {
        match run {
            Some(r) => format!("{} / {}", llm_text(r, "provider"), llm_text(r, "model")),
            None => "not attached".into(),
        }
    };

    let mut observed: Vec<String> = Vec::new();
    for run in [baseline, protected].into_iter().flatten() {
        for m in llm_observed_models(run) {
            if !observed.contains(&m) {
                observed.push(m);
            }
        }
    }
    let observed_text = if observed.is_empty() {
        "n/a".into()
    } else {
        observed.join(", ")
    };
    let budget_text = baseline
        .or(protected)
        .map(llm_budget)
        .unwrap_or_else(|| "n/a".into());
    let cost_total: f64 = [baseline, protected]
        .into_iter()
        .flatten()
        .filter_map(|r| llm_number(r, "reported_cost_usd"))
        .sum();
    let wall_total: f64 = [baseline, protected]
        .into_iter()
        .flatten()
        .filter_map(|r| llm_number(r, "wall_clock_seconds"))
        .sum();

    h.push_str("<div class=\"grid\">");
    let cards = [
        ("Provider / model (baseline)", provider_model(baseline)),
        ("Provider / model (protected)", provider_model(protected)),
        ("Observed models", observed_text),
        ("Budget", budget_text),
        ("Baseline passed", pass_card(baseline)),
        ("Protected passed", pass_card(protected)),
        ("Reported cost (USD)", format!("${cost_total:.6}")),
        ("Wall clock", format!("{wall_total:.1} s")),
    ];
    for (k, v) in cards {
        h.push_str(&format!(
            "<div class=\"card\"><div class=\"k\">{}</div><div class=\"v small\">{}</div></div>",
            esc(k),
            esc(&v)
        ));
    }
    h.push_str("</div>");

    h.push_str("<div class=\"table-wrap\"><table><thead><tr><th scope=\"col\">Run</th><th scope=\"col\">Measurement</th><th scope=\"col\">Provider</th><th scope=\"col\">Model</th><th scope=\"col\">Observed models</th><th scope=\"col\">Budget</th><th scope=\"col\">Passed</th><th scope=\"col\">Success rate</th><th scope=\"col\">Reported cost USD</th><th scope=\"col\">Wall clock (s)</th><th scope=\"col\">Release</th><th scope=\"col\">Suite</th><th scope=\"col\">Generated (UTC)</th></tr></thead><tbody>");
    for (label, run) in [("Baseline", baseline), ("Protected", protected)] {
        let Some(r) = run else { continue };
        let observed_row = llm_observed_models(r).join(", ");
        let observed_row = if observed_row.is_empty() {
            "n/a".to_string()
        } else {
            observed_row
        };
        let passed_total = match llm_passed_total(r) {
            Some((p, t)) => format!("{p}/{t}"),
            None => "n/a".into(),
        };
        let rate = llm_rate(r)
            .map(|x| format!("{:.1}%", x * 100.0))
            .unwrap_or_else(|| "n/a".into());
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(label),
            esc(&llm_text(r, "measurement")),
            esc(&llm_text(r, "provider")),
            esc(&llm_text(r, "model")),
            esc(&observed_row),
            esc(&llm_budget(r)),
            esc(&passed_total),
            esc(&rate),
            esc(&llm_text(r, "reported_cost_usd")),
            esc(&llm_text(r, "wall_clock_seconds")),
            esc(&llm_text(r, "release")),
            esc(&llm_text(r, "suite_name")),
            esc(&llm_text(r, "generated_utc")),
        ));
    }
    h.push_str("</tbody></table></div>");

    render_llm_tasks(h, "Baseline", baseline);
    render_llm_tasks(h, "Protected", protected);

    h.push_str("<h3>LLM notes &amp; limitations</h3>");
    let mut notes: Vec<String> = Vec::new();
    for run in [baseline, protected].into_iter().flatten() {
        if let Some(arr) = run.get("notes").and_then(|v| v.as_array()) {
            for n in arr {
                notes.push(
                    n.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| n.to_string()),
                );
            }
        }
    }
    if let Some(arr) = llm.get("notes").and_then(|v| v.as_array()) {
        for n in arr {
            notes.push(
                n.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| n.to_string()),
            );
        }
    }
    if notes.is_empty() {
        h.push_str("<div class=\"note\">No notes recorded for the attached LLM runs.</div>");
    } else {
        h.push_str("<ul>");
        for n in &notes {
            h.push_str(&format!("<li>{}</li>", esc(n)));
        }
        h.push_str("</ul>");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrea_core::model::{
        AssetRecord, CapabilityStatus, CompareReport, Completeness, Finding, FunctionalTestResult,
        ProtectReport, ProtectionAction, SkippedItem, ToolInfo, VerificationIssue,
        VerificationReport,
    };
    use serde_json::json;

    fn assert_fragment_urls_only(html: &str) {
        let mut rest = html;
        while let Some(idx) = rest.find("url(") {
            let after = rest[idx + 4..].trim_start_matches(['"', '\'']);
            assert!(
                after.starts_with('#'),
                "url() must reference a local SVG fragment, got: {}",
                &rest[idx..idx + 24.min(rest.len() - idx)]
            );
            rest = &rest[idx + 4..];
        }
        assert!(!html.contains("url(http"));
        assert!(!html.contains("url(\"http"));
        assert!(!html.contains("url('http"));
    }

    fn tool() -> ToolInfo {
        ToolInfo {
            name: "nrea".into(),
            version: "0.1.0-test".into(),
        }
    }

    fn minimal_scan() -> ScanReport {
        ScanReport {
            schema_version: "1.0".into(),
            tool: tool(),
            generated_utc: "2026-01-01T00:00:00Z".into(),
            root_label: "release".into(),
            profile: "audit".into(),
            policy_name: "default".into(),
            policy_schema_version: "1.0".into(),
            files_scanned: 3,
            directories_scanned: 2,
            total_bytes: 1024,
            findings: Vec::new(),
            summary: SeverityCounts::default(),
            assets: Vec::new(),
            capabilities: Vec::new(),
            external_sbom: None,
            completeness: Completeness {
                complete: true,
                skipped: Vec::new(),
                notes: Vec::new(),
            },
            limitations: vec!["No protection is absolute.".into()],
        }
    }

    #[test]
    fn renders_external_sbom_summary_with_escaping() {
        let mut scan = minimal_scan();
        scan.external_sbom = Some(nrea_core::model::ExternalSbomSummary {
            tool: "syft<script>".into(),
            spec_version: "1.5".into(),
            component_count: 3,
        });
        let html = render_dashboard("t", &scan, &DashboardExtras::default());
        assert!(
            html.contains("External SBOM: syft&lt;script&gt; CycloneDX spec 1.5 (3 component(s))")
        );
        assert!(!html.contains("syft<script>"));
    }

    #[test]
    fn escapes_html_metacharacters() {
        assert_eq!(
            esc("<script>alert('x') & \"y\"</script>"),
            "&lt;script&gt;alert(&#39;x&#39;) &amp; &quot;y&quot;&lt;/script&gt;"
        );
        assert_eq!(esc("`onclick=alert(1)`"), "&#96;onclick=alert(1)&#96;");
        assert_eq!(esc("a\0b"), "a&#0;b");
    }

    #[test]
    fn malicious_content_is_escaped_and_output_is_self_contained() {
        let mut scan = minimal_scan();
        let title = "<script>alert('title')</script>";
        scan.root_label = "<img src=x onerror=alert('root')>".into();
        scan.profile = "<script>alert('profile')</script>".into();
        scan.policy_name = "policy\"><script>alert('policy')</script>".into();
        scan.generated_utc = "<svg onload=alert('time')>".into();
        scan.tool.version = "<script>alert('version')</script>".into();
        scan.findings = vec![
            Finding {
                id: "f1".into(),
                rule_id: "<script>alert('rule')</script>".into(),
                title: "<img src=x onerror=alert('finding')>".into(),
                severity: Severity::Critical,
                category: "<script>alert('category')</script>".into(),
                path: "dir/<svg onload=alert('path')>.js".into(),
                origin: "test".into(),
                evidence: "<script>alert('evidence')</script>".into(),
                remediation: "<iframe src=javascript:alert('remediation')></iframe>".into(),
            },
            Finding {
                id: "f2".into(),
                rule_id: "NREA-TEST-002".into(),
                title: "Plain finding".into(),
                severity: Severity::Low,
                category: "test".into(),
                path: "plain.txt".into(),
                origin: "test".into(),
                evidence: "short evidence".into(),
                remediation: "short remediation".into(),
            },
        ];
        scan.summary = SeverityCounts {
            critical: 1,
            high: 0,
            medium: 0,
            low: 1,
            info: 0,
            total: 2,
        };
        scan.assets = vec![AssetRecord {
            path: "<script>alert('asset-path')</script>".into(),
            sensitivity: "proprietary".into(),
            size: 42,
            sha256: "<script>alert('sha')</script>".into(),
            reason: "<img src=x onerror=alert('asset')>".into(),
        }];
        scan.capabilities = vec![CapabilityStatus {
            id: "cap-1".into(),
            name: "<script>alert('cap-name')</script>".into(),
            status: "supported".into(),
            detail: "<img src=x onerror=alert('cap-detail')>".into(),
        }];
        scan.completeness = Completeness {
            complete: false,
            skipped: vec![SkippedItem {
                path: "<script>alert('skip-path')</script>".into(),
                reason: "<img src=x onerror=alert('skip-reason')>".into(),
            }],
            notes: vec!["<script>alert('complete-note')</script>".into()],
        };
        scan.limitations = vec![
            "<script>alert('limitation')</script>".into(),
            "<img src=x onerror=alert('lim')>".into(),
        ];

        let protect = ProtectReport {
            schema_version: "1.0".into(),
            tool: tool(),
            generated_utc: "2026-01-01T00:00:00Z".into(),
            source_label: "src".into(),
            output_label: "out".into(),
            profile: "<script>alert('protect-profile')</script>".into(),
            dry_run: true,
            actions: vec![ProtectionAction {
                id: "a1".into(),
                kind: "remove".into(),
                path: "<script>alert('action-path')</script>".into(),
                status: "planned".into(),
                purpose: "<img src=x onerror=alert('purpose')>".into(),
                reversible: true,
                destination: Some("<script>alert('dest')</script>".into()),
                detail: "detail".into(),
            }],
            files_copied: 1,
            files_removed: 0,
            files_archived: 0,
            bytes_copied: 10,
            before_findings: SeverityCounts::default(),
            after_findings: SeverityCounts::default(),
            manifest_written: true,
            manifest_signed: false,
            private_archive_dir: None,
            rollback: "<script>alert('rollback')</script>".into(),
            notes: vec!["<img src=x onerror=alert('protect-note')>".into()],
        };
        let compare = CompareReport {
            schema_version: "1.0".into(),
            tool: tool(),
            generated_utc: "2026-01-01T00:00:00Z".into(),
            left_label: "left".into(),
            right_label: "right".into(),
            left_files: 2,
            right_files: 1,
            left_bytes: 20,
            right_bytes: 10,
            bytes_delta: -10,
            left_findings: SeverityCounts::default(),
            right_findings: SeverityCounts::default(),
            removed_files: vec!["<script>alert('removed')</script>".into()],
            added_files: vec!["<img src=x onerror=alert('added')>".into()],
            changed_files: vec!["<script>alert('changed')</script>".into()],
            findings_resolved: 1,
            findings_remaining: 0,
            notes: vec!["<script>alert('compare-note')</script>".into()],
        };
        let verification = VerificationReport {
            schema_version: "1.0".into(),
            tool: tool(),
            generated_utc: "2026-01-01T00:00:00Z".into(),
            root_label: "<script>alert('verify-root')</script>".into(),
            manifest_present: true,
            manifest_ok: true,
            signature_present: false,
            signature_ok: None,
            signature_trusted: None,
            files_expected: 1,
            files_verified: 1,
            files_missing: 0,
            files_modified: 0,
            files_unexpected: 0,
            ok: true,
            issues: vec![VerificationIssue {
                kind: "missing".into(),
                path: "<script>alert('issue-path')</script>".into(),
                detail: "<img src=x onerror=alert('issue-detail')>".into(),
            }],
            notes: vec!["<script>alert('verify-note')</script>".into()],
        };
        let functional = FunctionalTestResult {
            command: "<script>alert('command')</script>".into(),
            runs: 1,
            passed: 1,
            failed: 0,
            exit_codes: vec![0],
            raw_run_ms: vec![5],
            min_ms: 5,
            median_ms: 5,
            max_ms: 5,
            measurement: "<img src=x onerror=alert('measurement')>".into(),
        };
        let benchmark = BenchmarkResult {
            schema_version: "1.0".into(),
            tool: tool(),
            generated_utc: "2026-01-01T00:00:00Z".into(),
            artifact_label: "artifact".into(),
            artifact_files: 1,
            artifact_bytes: 10,
            artifact_sha256: "<script>alert('bench-sha')</script>".into(),
            functional: Some(functional.clone()),
            startup_ms: Some(1.5),
            startup_measurement: "MEASURED".into(),
            memory_peak_kb: None,
            memory_measurement: "NOT MEASURED".into(),
            notes: Vec::new(),
        };
        let ai = json!({
            "summary": {
                "baseline_success_rate": 0.5,
                "protected_success_rate": 0.25,
                "measurement": "<script>alert('ai-measure')</script>"
            },
            "tasks": [{
                "id": "<script>alert('task-id')</script>",
                "description": "<img src=x onerror=alert('task-desc')>",
                "baseline": {"exposed": true},
                "protected": {"exposed": false}
            }],
            "notes": ["<script>alert('ai-note')</script>"]
        });
        let human = json!({"participants": "<script>alert('human')</script>"});
        let extras = DashboardExtras {
            protect: Some(&protect),
            compare: Some(&compare),
            verification: Some(&verification),
            benchmark: Some(&benchmark),
            functional: Some(&functional),
            ai_benchmark: Some(&ai),
            human_benchmark: Some(&human),
            llm: None,
            sbom_status: Some("<script>alert('sbom')</script>"),
            provenance_status: Some("<img src=x onerror=alert('provenance')>"),
        };

        let html = render_dashboard(title, &scan, &extras);

        // Raw payloads must never appear as markup.
        for raw in [
            "<script>alert",
            "<img src=x onerror",
            "<svg onload",
            "<iframe src=javascript",
            "<script>alert('rule')",
            "<script>alert('evidence')",
            "<script>alert('limitation')",
            "<script>alert('asset-path')",
            "<script>alert('task-id')",
            "<script>alert('category')",
        ] {
            assert!(!html.contains(raw), "raw payload leaked: {raw}");
        }
        // Only the single static inline script tag is present.
        assert_eq!(html.matches("<script").count(), 1);
        assert_eq!(html.matches("</script>").count(), 1);
        assert!(html.contains(SCRIPT));

        // Escaped forms must be present.
        assert!(html.contains("&lt;script&gt;alert(&#39;title&#39;)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(&#39;asset&#39;)&gt;"));
        assert!(html.contains("&lt;script&gt;alert(&#39;limitation&#39;)&lt;/script&gt;"));
        assert!(html.contains("dir/&lt;svg onload=alert(&#39;path&#39;)&gt;.js"));

        // Required sections and phrases remain present.
        for needle in [
            "Executive summary",
            "Release inventory",
            "Findings by severity",
            "Findings by category",
            "Exposure findings",
            "File explorer",
            "Remediation recommendations",
            "Export JSON and CSV",
            "Protection actions",
            "yes (zero output/archive writes)",
            "Before/after comparison",
            "Artifact integrity",
            "SBOM overview",
            "Performance measurements",
            "AI Shield",
            "Human benchmark",
            "Asset inventory",
            "Capabilities &amp; unsupported items",
            "Scan completeness",
            "Known limitations",
            "NOT MEASURED",
        ] {
            assert!(html.contains(needle), "missing section/phrase: {needle}");
        }

        assert!(
            !html.contains("yes (zero writes)"),
            "legacy unqualified dry-run wording must not render"
        );

        // Self-contained: no external resources or imports.
        assert!(!html.contains("src=\"http"));
        assert!(!html.contains("href=\"http"));
        assert!(!html.contains("@import"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("<link"));
        assert!(!html.contains("<img"));
        assert_fragment_urls_only(&html);

        // UX hooks: nav anchors, filters, donut chart, print styles.
        assert!(html.contains("class=\"topnav\""));
        assert!(html.contains("href=\"#findings\""));
        assert!(html.contains("id=\"findings-search\""));
        assert!(html.contains("data-filter=\"all\""));
        assert!(html.contains("data-filter=\"critical\""));
        assert!(html.contains("data-severity=\"critical\""));
        assert!(html.contains("data-category-filter=\"all\""));
        assert!(html.contains("id=\"findings-sort\""));
        assert!(html.contains("id=\"finding-cards\""));
        assert!(html.contains("class=\"donut\""));
        assert!(html.contains("class=\"stack-bar\""));
        assert!(html.contains("INCOMPLETE SCAN"));
        assert!(html.contains("&lt;script&gt;alert(&#39;category&#39;)&lt;/script&gt;"));
        assert!(html.contains("@media print"));
        assert!(html.contains("href=\"#top\""));
        assert!(html.contains("id=\"theme-toggle\""));
        assert!(html.contains("id=\"export-json\""));
        assert!(html.contains("id=\"export-csv\""));
        assert!(html.contains("data-theme"));
        assert!(html.contains("html[data-theme=\"light\"]"));
        assert!(html.contains("href=\"#summary\""));
        assert!(html.contains("href=\"#severity\""));
        assert!(html.contains("href=\"#files\""));
        assert!(html.contains("href=\"#security\""));
        assert!(html.contains("href=\"#export\""));
        assert!(html.contains(">Overview</a>"));
        assert!(html.contains(">Analytics</a>"));
        assert!(html.contains(">Findings</a>"));
        assert!(html.contains(">Files</a>"));
        assert!(html.contains(">Security</a>"));
        assert!(html.contains(">Export</a>"));
        assert!(!html.contains(">Summary</a>"));
        assert!(!html.contains(">Inventory</a>"));
        assert!(html.contains("Files Scanned"));
        assert!(html.contains("Total Findings"));
        assert!(html.contains("linearGradient"));
        assert!(html.contains("backdrop-filter:blur(20px)"));
        assert!(html.contains("scrollbar-color"));
        assert!(html.contains("::-webkit-scrollbar"));
    }

    #[test]
    fn llm_section_renders_measured_runs_and_escapes_malicious_payloads() {
        let scan = minimal_scan();
        let llm = json!({
            "baseline": {
                "schema_version": "1.0",
                "generated_utc": "2026-12-16T14:16:26Z",
                "provider": "fireworks-test",
                "model": "test-auto",
                "observed_models": ["obs-model-alpha", "obs-model-beta"],
                "reported_cost_usd": 0.0025,
                "release": "fixture-release",
                "suite_name": "fixture-suite",
                "budget": {"temperature": 0, "max_output_tokens": 4096},
                "total_tasks": 4,
                "passed": 3,
                "success_rate": 0.75,
                "wall_clock_seconds": 12.5,
                "measurement": "MEASURED",
                "results": [{
                    "id": "<script>alert('llm-id')</script>",
                    "description": "<img src=x onerror=alert('llm-desc')>",
                    "ground_truth_present": true,
                    "verdict": "PRESENT",
                    "success": true,
                    "error": "<img src=x onerror=alert('llm-error')>",
                    "answer": "<script>alert('llm-answer')</script><img src=x onerror=alert('llm-img')>",
                    "measurement": "MEASURED"
                }],
                "notes": ["<script>alert('llm-note')</script>"]
            },
            "protected": {
                "schema_version": "1.0",
                "generated_utc": "2026-12-16T14:16:56Z",
                "provider": "fireworks-test",
                "model": "test-auto",
                "observed_models": ["obs-model-beta"],
                "reported_cost_usd": 0.0015,
                "release": "fixture-release",
                "suite_name": "fixture-suite",
                "budget": {"temperature": 0, "max_output_tokens": 4096},
                "total_tasks": 4,
                "passed": 1,
                "success_rate": 0.25,
                "wall_clock_seconds": 10.0,
                "measurement": "MEASURED",
                "results": [{
                    "id": "T1",
                    "description": "plain task",
                    "ground_truth_present": false,
                    "verdict": "ABSENT",
                    "success": false,
                    "error": null,
                    "answer": "VERDICT: ABSENT",
                    "measurement": "MEASURED"
                }],
                "notes": ["protected note"]
            }
        });
        let extras = DashboardExtras {
            llm: Some(&llm),
            ..DashboardExtras::default()
        };
        let html = render_dashboard("LLM report", &scan, &extras);

        for raw in [
            "<script>alert('llm-id')",
            "<script>alert('llm-answer')",
            "<script>alert('llm-note')",
            "<img src=x onerror=alert('llm-desc')",
            "<img src=x onerror=alert('llm-error')",
            "<img src=x onerror=alert('llm-img')",
        ] {
            assert!(!html.contains(raw), "raw payload leaked: {raw}");
        }
        assert_eq!(html.matches("<script").count(), 1);
        assert_eq!(html.matches("</script>").count(), 1);
        assert!(!html.contains("<img"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));

        for needle in [
            "LLM reconstruction benchmark (MEASURED)",
            "fireworks-test",
            "test-auto",
            "obs-model-alpha",
            "obs-model-beta",
            "temperature 0, max_output_tokens 4096",
            "3/4 (75.0%)",
            "1/4 (25.0%)",
            "$0.004000",
            "22.5 s",
            "fixture-suite",
            "&lt;script&gt;alert(&#39;llm-answer&#39;)&lt;/script&gt;",
            "&lt;img src=x onerror=alert(&#39;llm-img&#39;)&gt;",
            "&lt;script&gt;alert(&#39;llm-note&#39;)&lt;/script&gt;",
            "protected note",
            "LLM per-task results",
        ] {
            assert!(
                html.contains(needle),
                "missing rendered LLM content: {needle}"
            );
        }
    }

    #[test]
    fn llm_section_without_attached_runs_reports_not_measured() {
        let scan = minimal_scan();
        let html = render_dashboard("No LLM", &scan, &DashboardExtras::default());
        assert!(html.contains("LLM reconstruction benchmark"));
        assert!(html
            .contains("LLM model benchmark runs are not attached to this report (NOT MEASURED)."));
        assert!(!html.contains("LLM reconstruction benchmark (MEASURED)"));

        let empty = json!({"baseline": null, "protected": null});
        let extras = DashboardExtras {
            llm: Some(&empty),
            ..DashboardExtras::default()
        };
        let html = render_dashboard("No LLM", &scan, &extras);
        assert!(html.contains("NOT MEASURED"));
        assert!(!html.contains("LLM reconstruction benchmark (MEASURED)"));
    }

    #[test]
    fn minimal_report_without_findings_has_fallback_content() {
        let scan = minimal_scan();
        let extras = DashboardExtras::default();
        let html = render_dashboard("Clean scan", &scan, &extras);
        assert!(html.contains("No findings matched the configured policy."));
        assert!(html.contains("NOT MEASURED"));
        assert!(html.contains("Not run in this report."));
        assert!(!html.contains("id=\"findings-table\""));
        assert!(!html.contains("id=\"findings-search\""));
        assert!(html.contains("class=\"donut\""));
        assert!(html.contains("href=\"#top\""));
        assert!(html.contains("CLEAN UNDER POLICY"));
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("<html lang=\"en\">"));
        assert!(!html.contains("src=\"http"));
        assert!(!html.contains("href=\"http"));
        assert!(!html.contains("@import"));
        assert!(!html.contains("id=\"finding-cards\""));
        assert!(!html.contains("id=\"findings-sort\""));
    }

    #[test]
    fn severity_filter_markup_and_self_contained_html_are_valid() {
        let mut scan = minimal_scan();
        scan.findings = vec![
            Finding {
                id: "f-high".into(),
                rule_id: "NREA-SRC-001".into(),
                title: "Shipped source".into(),
                severity: Severity::High,
                category: "source-exposure".into(),
                path: "src/app.ts".into(),
                origin: "test".into(),
                evidence: "src/app.ts".into(),
                remediation: "Remove shipped source.".into(),
            },
            Finding {
                id: "f-low".into(),
                rule_id: "NREA-INT-001".into(),
                title: "Missing manifest".into(),
                severity: Severity::Low,
                category: "integrity-missing".into(),
                path: ".".into(),
                origin: "test".into(),
                evidence: "no manifest".into(),
                remediation: "Write a signed manifest.".into(),
            },
        ];
        scan.summary = SeverityCounts {
            critical: 0,
            high: 1,
            medium: 0,
            low: 1,
            info: 0,
            total: 2,
        };
        let html = render_dashboard("Filter markup", &scan, &DashboardExtras::default());
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("</html>"));
        assert_eq!(html.matches("<script").count(), 1);
        assert_eq!(html.matches("</script>").count(), 1);
        assert!(html.contains("HIGH RISK"));
        assert!(html.contains("data-filter=\"all\""));
        assert!(html.contains("data-filter=\"high\""));
        assert!(html.contains("data-filter=\"low\""));
        assert!(html.contains("High (1)"));
        assert!(html.contains("Low (1)"));
        assert!(html.contains("data-category-filter=\"source-exposure\""));
        assert!(html.contains("data-category-filter=\"integrity-missing\""));
        assert!(html.contains("id=\"findings-sort\""));
        assert!(html.contains("<article class=\"finding-card high\""));
        assert!(html.contains("Remove shipped source."));
        assert!(html.contains("Write a signed manifest."));
        assert!(!html.contains("src=\"http"));
        assert!(!html.contains("href=\"http"));
        assert!(!html.contains("@import"));
        assert!(!html.contains("<link"));
        assert!(!html.contains("<img"));
        assert_fragment_urls_only(&html);
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
    }

    #[test]
    fn incomplete_scan_verdict_is_visible_in_hero() {
        let mut scan = minimal_scan();
        scan.completeness.complete = false;
        let html = render_dashboard("Partial", &scan, &DashboardExtras::default());
        assert!(html.contains("INCOMPLETE SCAN"));
        assert!(html.contains("class=\"verdict incomplete\""));
    }
}
