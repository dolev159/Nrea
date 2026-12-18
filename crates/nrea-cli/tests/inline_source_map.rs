//! Inline `data:` source maps: `scan` reports them (NREA-MAP-002) and
//! `protect` strips them from the staged copy, archives the original privately
//! and leaves a manifest that still verifies.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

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
            "nrea-inline-map-{tag}-{}-{nanos}",
            std::process::id()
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

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nrea"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run nrea")
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

// {"version":3,"sources":["a.ts"],"sourcesContent":["secret()"],"mappings":""}
const MAP: &str = "eyJ2ZXJzaW9uIjozLCJzb3VyY2VzIjpbImEudHMiXSwic291cmNlc0NvbnRlbnQiOlsic2VjcmV0KCkiXSwibWFwcGluZ3MiOiIifQ==";

#[test]
fn protect_strips_inline_source_maps_and_verifies() {
    let t = TempDir::new("protect");
    let rel = t.path.join("release");
    fs::create_dir_all(rel.join("css")).unwrap();
    let js = format!("console.log(1);\n//# sourceMappingURL=data:application/json;base64,{MAP}\n");
    let css =
        format!("a{{color:red}}\n/*# sourceMappingURL=data:application/json;base64,{MAP} */\n");
    fs::write(rel.join("app.js"), &js).unwrap();
    fs::write(rel.join("css/site.css"), &css).unwrap();
    fs::write(rel.join("plain.js"), "console.log(2);\n").unwrap();
    // A real inline map that is not the last thing in the file, and a minified
    // one-liner whose comment marker sits inside a string literal: both must be
    // reported but shipped byte-for-byte unchanged.
    let mid = format!("a();\n//# sourceMappingURL=data:application/json;base64,{MAP}\nb();\n");
    let literal =
        format!("var c=\"\\n//# sourceMappingURL=data:application/json;base64,{MAP}\";run(c);\n");
    fs::write(rel.join("mid.js"), &mid).unwrap();
    fs::write(rel.join("literal.js"), &literal).unwrap();

    let scan_json = t.path.join("scan.json");
    let out = run(
        &t.path,
        &["--no-config", "scan", s(&rel), "--json", s(&scan_json)],
    );
    assert!(
        out.status.code().unwrap_or(2) <= 1,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&scan_json).unwrap()).unwrap();
    let mut flagged: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "NREA-MAP-002")
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    flagged.sort();
    assert_eq!(
        flagged,
        vec!["app.js", "css/site.css", "literal.js", "mid.js"]
    );

    let staged = t.path.join("out");
    let out = run(
        &t.path,
        &["--no-config", "protect", s(&rel), "--output", s(&staged)],
    );
    assert!(
        out.status.code().unwrap_or(2) <= 1,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(staged.join("app.js")).unwrap(),
        "console.log(1);\n\n"
    );
    assert_eq!(
        fs::read_to_string(staged.join("css/site.css")).unwrap(),
        "a{color:red}\n\n"
    );
    assert_eq!(
        fs::read_to_string(staged.join("plain.js")).unwrap(),
        "console.log(2);\n"
    );
    assert_eq!(fs::read_to_string(staged.join("mid.js")).unwrap(), mid);
    assert_eq!(
        fs::read_to_string(staged.join("literal.js")).unwrap(),
        literal
    );
    // Originals are untouched and a private copy keeps the map for symbolication.
    assert_eq!(fs::read_to_string(rel.join("app.js")).unwrap(), js);
    let private = t.path.join("out-private");
    assert_eq!(fs::read_to_string(private.join("app.js")).unwrap(), js);

    let out = run(&t.path, &["--no-config", "verify", s(&staged)]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let after = t.path.join("after.json");
    run(
        &t.path,
        &["--no-config", "scan", s(&staged), "--json", s(&after)],
    );
    let after: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&after).unwrap()).unwrap();
    let mut left: Vec<&str> = after["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "NREA-MAP-002")
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    left.sort();
    // Only the two files that could not be stripped safely still carry a map.
    assert_eq!(left, vec!["literal.js", "mid.js"]);
}
