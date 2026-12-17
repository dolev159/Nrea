use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn nrea_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nrea"))
}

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
            "nrea-harden-it-{}-{}-{}",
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

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn run(args: &[&str]) -> Output {
    Command::new(nrea_bin())
        .args(args)
        .output()
        .expect("run nrea")
}

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn node_available() -> bool {
    Command::new("node")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn make_js_fixture(root: &Path) {
    write_file(
        &root.join("app.js"),
        "'use strict';\nfunction add(a,b){return a+b;}\nmodule.exports={add:add};\n",
    );
    write_file(&root.join("index.html"), "<html><body>demo</body></html>");
}

fn make_mock_tool_dir(dir: &Path, name: &str, version: &str) {
    fs::create_dir_all(dir).unwrap();
    let script = format!(
        "import {{ readFileSync, writeFileSync }} from 'node:fs';\n\
         const [, , input, output] = process.argv;\n\
         const code = readFileSync(input, 'utf8');\n\
         writeFileSync(output, '/*{name}-mock*/' + code, 'utf8');\n\
         console.log(JSON.stringify({{tool:'{name}',version:'{version}',bytes_in:code.length,bytes_out:code.length}}));\n"
    );
    write_file(&dir.join("nrea-js-terser.mjs"), &script);
    write_file(&dir.join("nrea-js-obfuscator.mjs"), &script);
}

#[test]
fn js_harden_dry_run_no_writes_and_missing_tool_fails() {
    let t = TempDir::new("dryrun");
    let rel = t.path.join("release");
    make_js_fixture(&rel);
    let before = fs::read(rel.join("app.js")).unwrap();
    let tool_dir = t.path.join("tools");
    make_mock_tool_dir(&tool_dir, "mock-terser", "0.0.1");

    if node_available() {
        let out_dir = t.path.join("out");
        let out = run(&[
            "harden",
            rel.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--adapter",
            "js-terser",
            "--target",
            "app.js",
            "--tool-dir",
            tool_dir.to_str().unwrap(),
            "--dry-run",
        ]);
        assert_eq!(out.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("zero output/mapping writes") && stdout.contains("OS temp files"),
            "unexpected harden dry-run wording: {stdout}"
        );
        assert!(!out_dir.exists(), "dry-run created output dir");
        assert_eq!(before, fs::read(rel.join("app.js")).unwrap());
    }

    // Missing tool directory must fail explicitly (exit 2), not silently succeed.
    let out_bad = t.path.join("out-bad");
    let empty_tools = t.path.join("empty-tools");
    fs::create_dir_all(&empty_tools).unwrap();
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_bad.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        empty_tools.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!out_bad.exists());
}

#[test]
fn js_harden_with_mock_tool_rewrites_verifies_and_supports_signing() {
    if !node_available() {
        return;
    }
    let t = TempDir::new("mock");
    let rel = t.path.join("release");
    make_js_fixture(&rel);
    let before = fs::read(rel.join("app.js")).unwrap();
    let tool_dir = t.path.join("tools");
    make_mock_tool_dir(&tool_dir, "mock-terser", "0.0.1");
    let out_dir = t.path.join("out");
    let report_json = t.path.join("harden.json");
    let key = t.path.join("key.json");
    let pubkey = t.path.join("pub.json");
    assert_eq!(
        run(&[
            "keygen",
            "--out",
            key.to_str().unwrap(),
            "--public-out",
            pubkey.to_str().unwrap()
        ])
        .status
        .code(),
        Some(0)
    );
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
        "--sign-key",
        key.to_str().unwrap(),
        "--json",
        report_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(before, fs::read(rel.join("app.js")).unwrap());
    let hardened = fs::read_to_string(out_dir.join("app.js")).unwrap();
    assert!(hardened.starts_with("/*mock-terser-mock*/"));
    assert_eq!(
        hardened,
        format!("/*mock-terser-mock*/{}", String::from_utf8_lossy(&before))
    );
    let report = load_json(&report_json);
    assert_eq!(report["adapter"], "js-terser");
    assert_eq!(report["adapter_version"], "0.0.1");
    let tool_command = report["tool_command"].as_str().unwrap();
    assert_eq!(tool_command, "node nrea-js-terser.mjs");
    assert!(!tool_command.contains(&tool_dir.to_string_lossy().to_string()));
    assert_eq!(report["manifest_written"], true);
    assert_eq!(report["manifest_signed"], true);
    assert_eq!(report["changes"][0]["status"], "rewritten");
    assert_eq!(report["changes"][0]["path"], "app.js");
    assert_ne!(
        report["changes"][0]["before_sha256"],
        report["changes"][0]["after_sha256"]
    );
    assert!(out_dir.join("nrea-manifest.json").is_file());
    assert!(out_dir.join("nrea-manifest.sig.json").is_file());
    assert!(out_dir.join("nrea-harden.json").is_file());
    // Public output must not contain mapping/temp artifacts.
    assert!(!out_dir.join("Mapping.txt").exists());
    // Verify with trusted key succeeds (metadata file nrea-harden.json ignored).
    let vj = t.path.join("verify.json");
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(load_json(&vj)["ok"], true);

    // js-obfuscator mock adapter works too.
    let out2 = t.path.join("out2");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out2.to_str().unwrap(),
        "--adapter",
        "js-obfuscator",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(fs::read_to_string(out2.join("app.js"))
        .unwrap()
        .starts_with("/*mock-terser-mock*/"));
}

#[test]
fn harden_rejects_unsafe_boundaries_targets_and_adapters() {
    let t = TempDir::new("bounds");
    let rel = t.path.join("release");
    make_js_fixture(&rel);
    let tool_dir = t.path.join("tools");
    make_mock_tool_dir(&tool_dir, "mock-terser", "0.0.1");

    // Unknown adapter.
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        t.path.join("o0").to_str().unwrap(),
        "--adapter",
        "unknown",
        "--target",
        "app.js",
    ]);
    assert_eq!(out.status.code(), Some(2));

    // Output inside source.
    let inside = rel.join("staged");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        inside.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!inside.exists());

    // Non-empty output refused.
    let nonempty = t.path.join("nonempty");
    write_file(&nonempty.join("keep.txt"), "keep");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        nonempty.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        fs::read_to_string(nonempty.join("keep.txt")).unwrap(),
        "keep"
    );

    // Mapping dir inside output refused.
    let out_dir = t.path.join("outmap");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
        "--mapping-dir",
        out_dir.join("private").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!out_dir.exists());

    // Traversal target and missing target.
    for target in ["../escape.js", "missing.js"] {
        let out = run(&[
            "harden",
            rel.to_str().unwrap(),
            "--output",
            t.path.join("obad").to_str().unwrap(),
            "--adapter",
            "js-terser",
            "--target",
            target,
            "--tool-dir",
            tool_dir.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(2), "target {target}");
    }

    // Excluded-directory target (.git) must be rejected.
    write_file(&rel.join(".git/hook.js"), "console.log('x');\n");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        t.path.join("oexcluded").to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        ".git/hook.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!t.path.join("oexcluded").exists());

    // Windows case-insensitive mapping-dir boundary bypass must be refused.
    #[cfg(windows)]
    {
        let out_dir = t.path.join("outcase");
        let mapping_case = t.path.join("OUTCASE").join("private");
        let out = run(&[
            "harden",
            rel.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--adapter",
            "js-terser",
            "--target",
            "app.js",
            "--tool-dir",
            tool_dir.to_str().unwrap(),
            "--mapping-dir",
            mapping_case.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(2));
        assert!(!out_dir.exists());
    }

    // Missing dotnet-obfuscar tool fails explicitly.
    let empty = t.path.join("empty");
    fs::create_dir_all(&empty).unwrap();
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        t.path.join("od").to_str().unwrap(),
        "--adapter",
        "dotnet-obfuscar",
        "--target",
        "app.js",
        "--tool-dir",
        empty.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!t.path.join("od").exists());
}
