use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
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
            "nrea-harden-sec-{}-{}-{}",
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

/// Run nrea and return the output together with the child PID so tests can assert
/// that per-process private temp directories were cleaned up.
fn run_with_pid(args: &[&str]) -> (Output, u32) {
    let child = Command::new(nrea_bin())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nrea");
    let pid = child.id();
    let output = child.wait_with_output().expect("wait nrea");
    (output, pid)
}

fn load_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn node_available() -> bool {
    Command::new("node")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn snapshot_files(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    fn walk(dir: &Path, root: &Path, map: &mut BTreeMap<String, String>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let meta = fs::symlink_metadata(&p).unwrap();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if meta.is_dir() {
                walk(&p, root, map);
            } else if meta.is_file() {
                let bytes = fs::read(&p).unwrap();
                map.insert(
                    rel,
                    format!(
                        "{}:{}",
                        bytes.len(),
                        nrea_core::fsutil::sha256_bytes(&bytes)
                    ),
                );
            }
        }
    }
    walk(root, root, &mut map);
    map
}

fn count_regular_files(root: &Path) -> usize {
    fn walk(dir: &Path) -> usize {
        let mut count = 0;
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let meta = fs::symlink_metadata(e.path()).unwrap();
            if meta.is_dir() {
                count += walk(&e.path());
            } else if meta.is_file() {
                count += 1;
            }
        }
        count
    }
    walk(root)
}

fn make_js_fixture(root: &Path) {
    write_file(
        &root.join("app.js"),
        "'use strict';\nfunction add(a,b){return a+b;}\nmodule.exports={add:add};\n",
    );
    write_file(&root.join("index.html"), "<html><body>demo</body></html>");
}

fn make_multi_js_fixture(root: &Path) {
    make_js_fixture(root);
    write_file(
        &root.join("lib.js"),
        "'use strict';\nfunction mul(a,b){return a*b;}\nmodule.exports={mul:mul};\n",
    );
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

fn write_mock_script(dir: &Path, script_name: &str, body: &str) {
    fs::create_dir_all(dir).unwrap();
    write_file(&dir.join(script_name), body);
}

fn write_policy(path: &Path, policy: &nrea_core::policy::Policy) {
    write_file(path, &policy.to_pretty_json());
}

fn assert_no_process_temp_dirs(pid: u32) {
    let prefix = format!("nrea-js-harden-{pid}-");
    let leftovers: Vec<String> = fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(&prefix))
        .collect();
    assert!(
        leftovers.is_empty(),
        "private temp dirs leaked for pid {pid}: {leftovers:?}"
    );
}

#[cfg(windows)]
fn make_dir_link(link: &Path, target: &Path) -> bool {
    Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            link.to_str().unwrap(),
            target.to_str().unwrap(),
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn make_dir_link(link: &Path, target: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn remove_dir_link(link: &Path) {
    let _ = fs::remove_dir(link);
}

#[cfg(not(windows))]
fn remove_dir_link(link: &Path) {
    let _ = fs::remove_file(link);
}

#[cfg(windows)]
fn make_file_link(link: &Path, target: &Path) -> bool {
    std::os::windows::fs::symlink_file(target, link).is_ok()
}

#[cfg(not(windows))]
fn make_file_link(link: &Path, target: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

fn collect_json_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                collect_json_strings(v, out);
            }
        }
        _ => {}
    }
}

#[test]
fn harden_dry_run_zero_writes_and_input_validation_errors() {
    let t = TempDir::new("dryrun");
    let rel = t.path.join("release");
    make_js_fixture(&rel);
    let tool_dir = t.path.join("tools");
    make_mock_tool_dir(&tool_dir, "mock-terser", "0.0.1");
    let before = snapshot_files(&rel);

    if node_available() {
        let out_dir = t.path.join("dry-out");
        let mapping_dir = t.path.join("dry-map");
        let report_json = t.path.join("dry-report.json");
        let (out, pid) = run_with_pid(&[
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
            mapping_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
            report_json.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
        assert!(!out_dir.exists(), "dry-run created output dir");
        assert!(!mapping_dir.exists(), "dry-run created mapping dir");
        assert_eq!(before, snapshot_files(&rel), "dry-run modified source");
        assert_no_process_temp_dirs(pid);
        let report = load_json(&report_json);
        assert_eq!(report["dry_run"], true);
        assert_eq!(report["manifest_written"], false);
        assert_eq!(report["manifest_signed"], false);
        assert_eq!(report["mapping_archive"], Value::Null);
        assert_eq!(report["changes"].as_array().unwrap().len(), 0);
        assert_eq!(report["targets"], serde_json::json!(["app.js"]));
        assert_eq!(report["tool_command"], "node nrea-js-terser.mjs");
        assert!(
            report["rollback"]
                .as_str()
                .unwrap()
                .contains("optional external scanner adapters"),
            "harden dry-run rollback must include temp-file caveat: {}",
            report["rollback"]
        );
    }

    // Missing tool directory (path does not exist) fails with exit 2.
    let out_missing = t.path.join("out-missing");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_missing.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        t.path.join("no-such-tools").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!out_missing.exists());

    // Tool directory exists but lacks the adapter script.
    let empty_tools = t.path.join("empty-tools");
    fs::create_dir_all(&empty_tools).unwrap();
    let out_empty = t.path.join("out-empty-tools");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_empty.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        empty_tools.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!out_empty.exists());

    // Missing node on PATH fails explicitly with exit 2.
    let out_nonode = t.path.join("out-nonode");
    let out = Command::new(nrea_bin())
        .current_dir(&t.path)
        .env("PATH", "")
        .env_remove("NREA_JS_HARDENING_DIR")
        .args([
            "harden",
            rel.to_str().unwrap(),
            "--output",
            out_nonode.to_str().unwrap(),
            "--adapter",
            "js-terser",
            "--target",
            "app.js",
            "--tool-dir",
            tool_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run nrea");
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr_of(&out));
    assert!(
        stderr_of(&out).to_lowercase().contains("node"),
        "stderr: {}",
        stderr_of(&out)
    );
    assert!(!out_nonode.exists());

    // Unknown adapter fails with exit 2.
    let out_unknown = t.path.join("out-unknown");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_unknown.to_str().unwrap(),
        "--adapter",
        "unknown-adapter",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_of(&out).contains("unknown harden adapter"));
    assert!(!out_unknown.exists());

    // Empty target list fails with exit 2.
    let out_notargets = t.path.join("out-notargets");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_notargets.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!out_notargets.exists());

    assert_eq!(before, snapshot_files(&rel), "source changed after errors");
}

#[test]
fn harden_boundary_and_target_security_regressions() {
    let t = TempDir::new("bounds");
    let rel = t.path.join("release");
    make_js_fixture(&rel);
    fs::create_dir_all(rel.join("assets")).unwrap();
    write_file(&rel.join("assets/keep.txt"), "keep");
    let tool_dir = t.path.join("tools");
    make_mock_tool_dir(&tool_dir, "mock-terser", "0.0.1");
    let app_before = fs::read(rel.join("app.js")).unwrap();
    let index_before = fs::read(rel.join("index.html")).unwrap();

    // Relative --output from inside the source directory must be refused.
    let out = Command::new(nrea_bin())
        .current_dir(&rel)
        .args([
            "harden",
            ".",
            "--output",
            "out",
            "--adapter",
            "js-terser",
            "--target",
            "app.js",
            "--tool-dir",
            tool_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run nrea");
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr_of(&out));
    assert!(!rel.join("out").exists());
    assert!(!rel.join("out-private").exists());

    // Relative --mapping-dir that resolves inside an absolute --output must be refused.
    let out_rel_map = t.path.join("out-rel-map");
    let out = Command::new(nrea_bin())
        .current_dir(&t.path)
        .args([
            "harden",
            rel.to_str().unwrap(),
            "--output",
            out_rel_map.to_str().unwrap(),
            "--adapter",
            "js-terser",
            "--target",
            "app.js",
            "--tool-dir",
            tool_dir.to_str().unwrap(),
            "--mapping-dir",
            "out-rel-map/private",
        ])
        .output()
        .expect("run nrea");
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr_of(&out));
    assert!(!out_rel_map.exists());
    assert!(!t.path.join("out-rel-map/private").exists());

    // Private mapping dir inside the source artifact must be refused.
    let out_map_src = t.path.join("out-map-src");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_map_src.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
        "--mapping-dir",
        rel.join("private-map").to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr_of(&out));
    assert!(!out_map_src.exists());
    assert!(!rel.join("private-map").exists());

    // Output equal to source must be refused.
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        rel.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(app_before, fs::read(rel.join("app.js")).unwrap());

    // Output that contains the source artifact must be refused.
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        t.path.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(app_before, fs::read(rel.join("app.js")).unwrap());

    // Metadata target, traversal, missing target and directory target are refused.
    for (idx, target) in [
        "nrea-manifest.json",
        "nrea-harden.json",
        "../escape.js",
        "missing.js",
        "assets",
    ]
    .iter()
    .enumerate()
    {
        let out_dir = t.path.join(format!("bad-{idx}"));
        let out = run(&[
            "harden",
            rel.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--adapter",
            "js-terser",
            "--target",
            target,
            "--tool-dir",
            tool_dir.to_str().unwrap(),
        ]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "target {target} should be refused, stdout: {} stderr: {}",
            stdout_of(&out),
            stderr_of(&out)
        );
        assert!(!out_dir.exists(), "target {target} created output dir");
    }

    // Junction/symlink targets are refused.
    let outside = t.path.join("outside");
    write_file(&outside.join("secret.txt"), "outside");
    let link_dir = rel.join("linked-dir");
    if make_dir_link(&link_dir, &outside) {
        let out_dir = t.path.join("bad-linkdir");
        let out = run(&[
            "harden",
            rel.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--adapter",
            "js-terser",
            "--target",
            "linked-dir",
            "--tool-dir",
            tool_dir.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr_of(&out));
        assert!(!out_dir.exists());
        remove_dir_link(&link_dir);
    }
    let link_file = rel.join("link.js");
    if make_file_link(&link_file, &rel.join("app.js")) {
        let out_dir = t.path.join("bad-linkfile");
        let out = run(&[
            "harden",
            rel.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--adapter",
            "js-terser",
            "--target",
            "link.js",
            "--tool-dir",
            tool_dir.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr_of(&out));
        assert!(!out_dir.exists());
        let _ = fs::remove_file(&link_file);
    }

    assert_eq!(app_before, fs::read(rel.join("app.js")).unwrap());
    assert_eq!(index_before, fs::read(rel.join("index.html")).unwrap());
}

#[test]
fn signed_harden_verify_tamper_and_policy_requires_signature() {
    if !node_available() {
        return;
    }
    let t = TempDir::new("signed");
    let rel = t.path.join("release");
    make_js_fixture(&rel);
    let tool_dir = t.path.join("tools");
    make_mock_tool_dir(&tool_dir, "mock-terser", "0.0.1");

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
    let hardened_policy =
        nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Hardened);
    assert!(hardened_policy.verification.require_signature);
    let policy_path = t.path.join("policy-hardened.json");
    write_policy(&policy_path, &hardened_policy);

    // Hardened profile requires signing: without --sign-key harden fails before
    // creating any output directory.
    let out_nokey = t.path.join("out-nokey");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_nokey.to_str().unwrap(),
        "--profile",
        "hardened",
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("signed manifest"),
        "stderr: {}",
        stderr_of(&out)
    );
    assert!(!out_nokey.exists());
    assert!(!t.path.join("out-nokey-private").exists());

    // With --sign-key the hardened profile succeeds and verifies under the same policy.
    let out_dir = t.path.join("out-signed");
    let report_json = t.path.join("report.json");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--profile",
        "hardened",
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
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let report = load_json(&report_json);
    assert_eq!(report["manifest_written"], true);
    assert_eq!(report["manifest_signed"], true);
    assert!(out_dir.join("nrea-manifest.json").is_file());
    assert!(out_dir.join("nrea-manifest.sig.json").is_file());

    let vj = t.path.join("verify.json");
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let v = load_json(&vj);
    assert_eq!(v["ok"], true);
    assert_eq!(v["manifest_ok"], true);
    assert_eq!(v["signature_ok"], true);
    assert_eq!(v["signature_trusted"], true);
    assert_eq!(v["files_modified"], 0);

    // Tampering with a hardened file must fail verification as modified.
    let hardened_path = out_dir.join("app.js");
    let mut bytes = fs::read(&hardened_path).unwrap();
    bytes.extend_from_slice(b"\n// tampered after hardening\n");
    fs::write(&hardened_path, bytes).unwrap();
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--public-key",
        pubkey.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert_eq!(v["files_modified"], 1);
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| { i["kind"] == "modified" && i["path"] == "app.js" }));

    // Unsigned hardened output fails closed under a require_signature policy.
    let out_unsigned = t.path.join("out-unsigned");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_unsigned.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let out = run(&[
        "verify",
        out_unsigned.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["kind"] == "unsigned"));
}

#[test]
fn harden_failure_atomicity_cleanup_and_unchanged_output() {
    if !node_available() {
        return;
    }
    let t = TempDir::new("atomic");
    let rel = t.path.join("release");
    make_multi_js_fixture(&rel);
    let before = snapshot_files(&rel);

    // Tool exits non-zero: output dir removed, source unchanged, temp cleaned.
    let tool_exit = t.path.join("tool-exit");
    write_mock_script(
        &tool_exit,
        "nrea-js-terser.mjs",
        "console.error('mock failure'); process.exit(1);\n",
    );
    let out_exit = t.path.join("out-exit");
    let (out, pid) = run_with_pid(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_exit.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_exit.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2), "stdout: {}", stdout_of(&out));
    assert!(stderr_of(&out).contains("exited with code 1"));
    assert!(!out_exit.exists(), "failed harden left output dir behind");
    assert!(!t.path.join("out-exit-private").exists());
    assert_eq!(before, snapshot_files(&rel));
    assert_no_process_temp_dirs(pid);

    // Tool reports success but writes no output file: fail and clean up.
    let tool_noout = t.path.join("tool-noout");
    write_mock_script(&tool_noout, "nrea-js-terser.mjs", "process.exit(0);\n");
    let out_noout = t.path.join("out-noout");
    let (out, pid) = run_with_pid(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_noout.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_noout.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr_of(&out).contains("wrote no output"),
        "stderr: {}",
        stderr_of(&out)
    );
    assert!(!out_noout.exists());
    assert_eq!(before, snapshot_files(&rel));
    assert_no_process_temp_dirs(pid);

    // Second target fails after the first was transformed: whole output removed.
    let tool_partial = t.path.join("tool-partial");
    write_mock_script(
        &tool_partial,
        "nrea-js-terser.mjs",
        r#"import { readFileSync, writeFileSync } from 'node:fs';
const [, , input, output] = process.argv;
const base = input.replace(/\\/g, '/').split('/').pop();
if (base === 'lib.js') {
  console.error('mock failure on lib.js');
  process.exit(1);
}
const code = readFileSync(input, 'utf8');
writeFileSync(output, '/*partial*/' + code, 'utf8');
console.log(JSON.stringify({ tool: 'mock-partial', version: '0.0.4' }));
"#,
    );
    let out_partial = t.path.join("out-partial");
    let (out, pid) = run_with_pid(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_partial.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--target",
        "lib.js",
        "--tool-dir",
        tool_partial.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_of(&out).contains("lib.js"));
    assert!(!out_partial.exists());
    assert_eq!(before, snapshot_files(&rel));
    assert_no_process_temp_dirs(pid);

    // Tool copies input unchanged: report status "unchanged" + note, verify OK.
    let tool_unchanged = t.path.join("tool-unchanged");
    write_mock_script(
        &tool_unchanged,
        "nrea-js-terser.mjs",
        r#"import { readFileSync, writeFileSync } from 'node:fs';
const [, , input, output] = process.argv;
const code = readFileSync(input, 'utf8');
writeFileSync(output, code, 'utf8');
console.log(JSON.stringify({ tool: 'mock-copy', version: '0.0.2', bytes_in: code.length, bytes_out: code.length }));
"#,
    );
    let out_unchanged = t.path.join("out-unchanged");
    let report_unchanged = t.path.join("report-unchanged.json");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_unchanged.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_unchanged.to_str().unwrap(),
        "--json",
        report_unchanged.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let report = load_json(&report_unchanged);
    assert_eq!(report["changes"][0]["status"], "unchanged");
    assert_eq!(
        report["changes"][0]["before_sha256"],
        report["changes"][0]["after_sha256"]
    );
    assert!(report["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n.as_str().unwrap_or("").contains("byte-identical")));
    assert_eq!(
        fs::read(out_unchanged.join("app.js")).unwrap(),
        fs::read(rel.join("app.js")).unwrap()
    );
    let vj = t.path.join("verify-unchanged.json");
    let out = run(&[
        "verify",
        out_unchanged.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    assert_eq!(load_json(&vj)["ok"], true);

    // Tool writes an empty file: treated as rewritten (0 bytes) and still verifies.
    let tool_empty = t.path.join("tool-empty");
    write_mock_script(
        &tool_empty,
        "nrea-js-terser.mjs",
        r#"import { writeFileSync } from 'node:fs';
const [, , , output] = process.argv;
writeFileSync(output, '', 'utf8');
console.log(JSON.stringify({ tool: 'mock-empty', version: '0.0.3' }));
"#,
    );
    let out_empty = t.path.join("out-empty");
    let report_empty = t.path.join("report-empty.json");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_empty.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_empty.to_str().unwrap(),
        "--json",
        report_empty.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let report = load_json(&report_empty);
    assert_eq!(report["changes"][0]["status"], "rewritten");
    assert_eq!(report["changes"][0]["after_size"], 0);
    assert!(report["changes"][0]["before_size"].as_u64().unwrap() > 0);
    assert_eq!(fs::read(out_empty.join("app.js")).unwrap().len(), 0);
    let vj = t.path.join("verify-empty.json");
    let out = run(&[
        "verify",
        out_empty.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq_ok(&out, &vj);
}

fn assert_eq_ok(out: &Output, vj: &Path) {
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(out));
    assert_eq!(load_json(vj)["ok"], true);
}

#[test]
fn harden_multiple_js_targets_and_manifest_lists_both() {
    if !node_available() {
        return;
    }
    let t = TempDir::new("multi");
    let rel = t.path.join("release");
    make_multi_js_fixture(&rel);
    let app_before = fs::read(rel.join("app.js")).unwrap();
    let lib_before = fs::read(rel.join("lib.js")).unwrap();
    let tool_dir = t.path.join("tools");
    make_mock_tool_dir(&tool_dir, "mock-terser", "0.0.1");
    let out_dir = t.path.join("out");
    let report_json = t.path.join("report.json");

    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_dir.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--target",
        "lib.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
        "--json",
        report_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let report = load_json(&report_json);
    let changes = report["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 2);
    assert_eq!(changes[0]["path"], "app.js");
    assert_eq!(changes[0]["status"], "rewritten");
    assert_eq!(changes[1]["path"], "lib.js");
    assert_eq!(changes[1]["status"], "rewritten");
    assert_eq!(report["targets"], serde_json::json!(["app.js", "lib.js"]));

    let app_out = fs::read(out_dir.join("app.js")).unwrap();
    let lib_out = fs::read(out_dir.join("lib.js")).unwrap();
    assert!(String::from_utf8_lossy(&app_out).starts_with("/*mock-terser-mock*/"));
    assert!(String::from_utf8_lossy(&lib_out).starts_with("/*mock-terser-mock*/"));
    assert_ne!(app_out, app_before);
    assert_ne!(lib_out, lib_before);
    assert_eq!(app_before, fs::read(rel.join("app.js")).unwrap());
    assert_eq!(lib_before, fs::read(rel.join("lib.js")).unwrap());

    let manifest = load_json(&out_dir.join("nrea-manifest.json"));
    let paths: Vec<String> = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    assert!(paths.contains(&"app.js".to_string()), "paths: {paths:?}");
    assert!(paths.contains(&"lib.js".to_string()), "paths: {paths:?}");
    assert!(
        paths.contains(&"index.html".to_string()),
        "paths: {paths:?}"
    );
    assert_eq!(manifest["file_count"], paths.len());
    for name in ["app.js", "lib.js"] {
        let rec = manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == name)
            .unwrap();
        let bytes = fs::read(out_dir.join(name)).unwrap();
        assert_eq!(rec["size"].as_u64().unwrap(), bytes.len() as u64);
        assert_eq!(
            rec["sha256"].as_str().unwrap(),
            nrea_core::fsutil::sha256_bytes(&bytes)
        );
    }

    let vj = t.path.join("verify.json");
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let v = load_json(&vj);
    assert_eq!(v["ok"], true);
    assert_eq!(v["files_expected"], 3);
    assert_eq!(v["files_verified"], 3);
    assert_eq!(v["files_modified"], 0);
    assert_eq!(v["files_unexpected"], 0);
}

#[test]
fn verify_limits_depth_and_file_count_fail_closed() {
    let t = TempDir::new("vlimits");
    let rel = t.path.join("release");
    write_file(&rel.join("runtime.bin"), "runtime-bytes");

    // Depth limit: baseline verifies, then an extra file beyond max_depth makes
    // verification incomplete and failing closed.
    let depth_policy = t.path.join("policy-depth.json");
    let mut p = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Standard);
    p.limits.max_depth = 2;
    write_policy(&depth_policy, &p);
    let out_depth = t.path.join("out-depth");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_depth.to_str().unwrap(),
        "--policy",
        depth_policy.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let vj = t.path.join("v-depth.json");
    let out = run(&[
        "verify",
        out_depth.to_str().unwrap(),
        "--policy",
        depth_policy.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    assert_eq!(load_json(&vj)["ok"], true);

    write_file(&out_depth.join("a/b/c/hidden.bin"), "hidden payload");
    let out = run(&[
        "verify",
        out_depth.to_str().unwrap(),
        "--policy",
        depth_policy.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["kind"] == "verification_incomplete"));

    // File-count limit: baseline passes at exactly N files, fails closed at N-1,
    // and adding one extra file at max_files=N truncates and fails closed.
    let out_files = t.path.join("out-files");
    let out = run(&[
        "protect",
        rel.to_str().unwrap(),
        "--output",
        out_files.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let n = count_regular_files(&out_files);
    assert!(n >= 2, "expected at least 2 protected files, got {n}");

    let policy_files = t.path.join("policy-files.json");
    let mut pf = nrea_core::policy::Policy::for_profile(nrea_core::policy::Profile::Standard);
    pf.limits.max_files = n - 1;
    write_policy(&policy_files, &pf);
    let vj = t.path.join("v-files.json");
    let out = run(&[
        "verify",
        out_files.to_str().unwrap(),
        "--policy",
        policy_files.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["kind"] == "verification_incomplete"));

    pf.limits.max_files = n;
    write_policy(&policy_files, &pf);
    let out = run(&[
        "verify",
        out_files.to_str().unwrap(),
        "--policy",
        policy_files.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    assert_eq!(load_json(&vj)["ok"], true);

    write_file(&out_files.join("zz-extra.bin"), "extra");
    let out = run(&[
        "verify",
        out_files.to_str().unwrap(),
        "--policy",
        policy_files.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_of(&out));
    let v = load_json(&vj);
    assert_eq!(v["ok"], false);
    assert!(v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["kind"] == "verification_incomplete"));
}

#[test]
fn harden_report_and_stdout_do_not_leak_tool_dir() {
    if !node_available() {
        return;
    }
    let t = TempDir::new("sanitize");
    let rel = t.path.join("release");
    make_js_fixture(&rel);
    let tool_dir = t.path.join("private-tool-location-9f3a");
    make_mock_tool_dir(&tool_dir, "mock-terser", "0.0.1");
    let tool_dir_raw = tool_dir.to_string_lossy().into_owned();
    let tool_dir_canon = tool_dir.canonicalize().unwrap();
    let tool_dir_canon_str = tool_dir_canon.to_string_lossy().into_owned();
    let tool_dir_basename = tool_dir.file_name().unwrap().to_string_lossy().into_owned();

    for (adapter, script_name) in [
        ("js-terser", "nrea-js-terser.mjs"),
        ("js-obfuscator", "nrea-js-obfuscator.mjs"),
    ] {
        let out_dir = t.path.join(format!("out-{adapter}"));
        let report_json = t.path.join(format!("report-{adapter}.json"));
        let out = run(&[
            "harden",
            rel.to_str().unwrap(),
            "--output",
            out_dir.to_str().unwrap(),
            "--adapter",
            adapter,
            "--target",
            "app.js",
            "--tool-dir",
            tool_dir.to_str().unwrap(),
            "--json",
            report_json.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
        let report = load_json(&report_json);
        let expected = format!("node {script_name}");
        assert_eq!(report["tool_command"], expected);
        let mut strings = Vec::new();
        collect_json_strings(&report, &mut strings);
        for s in &strings {
            for needle in [&tool_dir_raw, &tool_dir_canon_str, &tool_dir_basename] {
                assert!(
                    !s.contains(needle.as_str()),
                    "report value leaked tool dir ({needle}): {s}"
                );
            }
        }
        let raw_report = fs::read_to_string(&report_json).unwrap();
        assert!(!raw_report.contains(&tool_dir_basename));
        assert!(!raw_report.contains(&tool_dir_canon_str));
        let stdout = stdout_of(&out);
        assert!(stdout.contains(adapter), "stdout: {stdout}");
        for needle in [&tool_dir_raw, &tool_dir_canon_str, &tool_dir_basename] {
            assert!(
                !stdout.contains(needle.as_str()),
                "stdout leaked tool dir ({needle}): {stdout}"
            );
        }
    }

    // Dry-run stdout is sanitized as well.
    let out_dry = t.path.join("out-dry");
    let out = run(&[
        "harden",
        rel.to_str().unwrap(),
        "--output",
        out_dry.to_str().unwrap(),
        "--adapter",
        "js-terser",
        "--target",
        "app.js",
        "--tool-dir",
        tool_dir.to_str().unwrap(),
        "--dry-run",
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("node nrea-js-terser.mjs"),
        "stdout: {stdout}"
    );
    for needle in [&tool_dir_raw, &tool_dir_canon_str, &tool_dir_basename] {
        assert!(
            !stdout.contains(needle.as_str()),
            "dry-run stdout leaked tool dir ({needle}): {stdout}"
        );
    }
}

#[test]
fn real_terser_hardening_runs_and_verifies_when_available() {
    if !node_available() {
        eprintln!("skipping real terser test: node not available");
        return;
    }
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let tool_dir = repo_root.join("tools").join("js-hardening");
    if !tool_dir
        .join("node_modules")
        .join("terser")
        .join("package.json")
        .is_file()
    {
        eprintln!(
            "skipping real terser test: tools/js-hardening/node_modules/terser not installed"
        );
        return;
    }

    let t = TempDir::new("real-terser");
    let rel = t.path.join("release");
    write_file(
        &rel.join("app.js"),
        "'use strict';\n\
         function add(a, b) {\n  return a + b;\n}\n\
         function unusedHelper(x) {\n  return x * 2;\n}\n\
         module.exports = { add: add };\n",
    );
    let before = fs::read(rel.join("app.js")).unwrap();
    let out_dir = t.path.join("out");
    let report_json = t.path.join("report.json");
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
        "--json",
        report_json.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    let report = load_json(&report_json);
    assert_eq!(report["adapter"], "js-terser");
    assert!(report["adapter_version"].is_string());
    assert_eq!(report["changes"][0]["status"], "rewritten");
    let hardened = fs::read(out_dir.join("app.js")).unwrap();
    assert_ne!(hardened, before);
    assert_eq!(before, fs::read(rel.join("app.js")).unwrap());

    // Hardened module still executes correctly under node.
    let runner = t.path.join("runner.mjs");
    write_file(
        &runner,
        "import { createRequire } from 'node:module';\n\
         const require = createRequire(import.meta.url);\n\
         const mod = require(process.argv[2]);\n\
         if (typeof mod.add !== 'function' || mod.add(2, 3) !== 5) {\n\
           console.error('hardened module returned wrong result');\n\
           process.exit(3);\n\
         }\n",
    );
    let node_out = Command::new("node")
        .args([
            runner.to_str().unwrap(),
            out_dir.join("app.js").to_str().unwrap(),
        ])
        .output()
        .expect("run node");
    assert_eq!(
        node_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&node_out)
    );

    let vj = t.path.join("verify.json");
    let out = run(&[
        "verify",
        out_dir.to_str().unwrap(),
        "--json",
        vj.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    assert_eq!(load_json(&vj)["ok"], true);
}
