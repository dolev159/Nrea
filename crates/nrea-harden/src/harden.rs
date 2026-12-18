use nrea_core::fsutil::{
    copy_file_within, ensure_within, is_link_or_reparse, path_label, sha256_file, utc_now,
    validate_rel, walk, write_atomic, WalkOptions,
};
use nrea_core::model::{ScanReport, SeverityCounts, ToolInfo};
use nrea_core::policy::Policy;
use nrea_core::{REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION};
use nrea_integrity::{
    build_manifest, load_signing_key, sign_manifest, write_manifest, write_signature,
};
use nrea_scan::scan_directory;
use nrea_scan::tools::{find_tool, run_with_timeout};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const HARDEN_REPORT_FILE: &str = "nrea-harden.json";
const HARDEN_TIMEOUT: Duration = Duration::from_secs(180);
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardenChange {
    pub path: String,
    /// rewritten | unchanged | failed
    pub status: String,
    pub before_sha256: String,
    pub after_sha256: String,
    pub before_size: u64,
    pub after_size: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardenReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub generated_utc: String,
    pub source_label: String,
    pub output_label: String,
    pub adapter: String,
    pub adapter_version: Option<String>,
    pub tool_command: String,
    pub dry_run: bool,
    pub targets: Vec<String>,
    pub changes: Vec<HardenChange>,
    pub artifact_bytes_before: u64,
    pub artifact_bytes_after: u64,
    pub artifact_files: usize,
    pub before_findings: SeverityCounts,
    pub after_findings: SeverityCounts,
    pub manifest_written: bool,
    pub manifest_signed: bool,
    pub mapping_archive: Option<String>,
    pub rollback: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HardenOptions {
    pub output: PathBuf,
    pub adapter: String,
    pub targets: Vec<String>,
    pub dry_run: bool,
    pub tool_dir: Option<PathBuf>,
    pub mapping_dir: Option<PathBuf>,
    pub sign_key: Option<PathBuf>,
}

pub struct HardenOutcome {
    pub report: HardenReport,
    pub before_scan: ScanReport,
    pub after_scan: Option<ScanReport>,
}

struct DirCleanup {
    path: Option<PathBuf>,
}

impl Drop for DirCleanup {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_dir_all(p);
        }
    }
}

pub fn adapter_info(adapter: &str) -> Result<(&'static str, &'static str), String> {
    match adapter {
        "js-terser" => Ok((
            "js-terser",
            "Terser (BSD-2-Clause) compress + toplevel identifier mangling for JavaScript runtime files",
        )),
        "js-obfuscator" => Ok((
            "js-obfuscator",
            "javascript-obfuscator (BSD-2-Clause): identifier renaming, string array, control-flow flattening (no debug/self-defending tricks)",
        )),
        "dotnet-obfuscar" => Ok((
            "dotnet-obfuscar",
            "Obfuscar (MIT): .NET symbol renaming, string hiding, metadata suppression",
        )),
        other => Err(format!(
            "unknown harden adapter '{other}' (expected js-terser, js-obfuscator, dotnet-obfuscar)"
        )),
    }
}

/// Locate the tool needed by an adapter without executing any transformation.
/// Returns (executable path, safe command label). The label never contains absolute paths.
pub fn find_adapter_tool(
    adapter: &str,
    tool_dir: Option<&Path>,
) -> Result<(PathBuf, String), String> {
    match adapter {
        "js-terser" | "js-obfuscator" => {
            let node = find_tool("node").ok_or_else(|| {
                "node is not on PATH; JavaScript hardening requires Node.js 20+".to_string()
            })?;
            let dir = tool_dir
                .map(|p| p.to_path_buf())
                .or_else(|| std::env::var_os("NREA_JS_HARDENING_DIR").map(PathBuf::from))
                .ok_or_else(|| {
                    "JavaScript hardening tool directory not configured: pass --tool-dir <dir> or set NREA_JS_HARDENING_DIR (directory containing nrea-js-terser.mjs / nrea-js-obfuscator.mjs and node_modules)"
                        .to_string()
                })?;
            let script_name = if adapter == "js-terser" {
                "nrea-js-terser.mjs"
            } else {
                "nrea-js-obfuscator.mjs"
            };
            let script = dir.join(script_name);
            if !script.is_file() {
                return Err(format!(
                    "JavaScript hardening script not found: {script_name} in configured tool directory (run npm install in tools/js-hardening)"
                ));
            }
            Ok((node, format!("node {script_name}")))
        }
        "dotnet-obfuscar" => {
            let candidates: Vec<PathBuf> = {
                let mut v = Vec::new();
                if let Some(dir) = tool_dir {
                    v.push(dir.join("obfuscar.console.exe"));
                    v.push(dir.join("obfuscar.console"));
                    v.push(dir.join("obfuscar"));
                }
                if let Some(env) = std::env::var_os("NREA_OBFUSCAR") {
                    v.push(PathBuf::from(env));
                }
                if let Some(p) = find_tool("obfuscar.console") {
                    v.push(p);
                }
                if let Some(p) = find_tool("obfuscar") {
                    v.push(p);
                }
                v
            };
            for c in candidates {
                if c.is_file() {
                    return Ok((c, "obfuscar.console".to_string()));
                }
            }
            Err(
                "obfuscar.console not found: install with `dotnet tool install Obfuscar.GlobalTool --version 3.0.2 --tool-path <dir>` and pass --tool-dir <dir> or set NREA_OBFUSCAR"
                    .to_string(),
            )
        }
        other => Err(format!("unknown harden adapter '{other}'")),
    }
}

fn tool_version_for(adapter: &str, exe: &Path) -> Option<String> {
    match adapter {
        "dotnet-obfuscar" => {
            let (_, out, _) =
                run_with_timeout(exe, &["--version"], Duration::from_secs(10), None).ok()?;
            let line = out.lines().map(str::trim).find(|l| !l.is_empty())?;
            let clean: String = line
                .chars()
                .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
                .take(80)
                .collect();
            Some(clean)
        }
        _ => None,
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn absolutize(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    lexical_normalize(&abs)
}

fn canonical_or_lexical(p: &Path) -> PathBuf {
    let mut cur = p.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(c) = cur.canonicalize() {
            let mut full = c;
            for t in tail.iter().rev() {
                full.push(t);
            }
            return full;
        }
        match cur.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                if !cur.pop() {
                    return p.to_path_buf();
                }
            }
            None => return p.to_path_buf(),
        }
    }
}

fn path_key(p: &Path) -> Vec<String> {
    let abs = absolutize(p);
    let canon = canonical_or_lexical(&abs);
    let lowered = cfg!(windows);
    canon
        .components()
        .map(|c| {
            let s = c.as_os_str().to_string_lossy().into_owned();
            if lowered {
                s.to_lowercase()
            } else {
                s
            }
        })
        .collect()
}

fn path_is_inside(child: &Path, parent: &Path) -> bool {
    let c = path_key(child);
    let p = path_key(parent);
    c.len() >= p.len() && c[..p.len()] == p[..]
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Generate an Obfuscar XML project file. Deterministic; all paths XML-escaped.
/// SuppressIldasm is intentionally NOT enabled (no anti-disassembly hints).
pub fn obfuscar_config_xml(
    in_path: &Path,
    out_path: &Path,
    modules: &[String],
) -> Result<String, String> {
    if modules.is_empty() {
        return Err("dotnet-obfuscar requires at least one --target <assembly.dll>".into());
    }
    let mut xml = String::new();
    xml.push_str("<?xml version='1.0'?>\n<Obfuscator>\n");
    for (name, value) in [
        ("InPath", in_path.to_string_lossy().into_owned()),
        ("OutPath", out_path.to_string_lossy().into_owned()),
        ("KeepPublicApi", "false".into()),
        ("HidePrivateApi", "true".into()),
        ("RenameProperties", "true".into()),
        ("RenameFields", "true".into()),
        ("RenameEvents", "true".into()),
        ("HideStrings", "true".into()),
        ("OptimizeMethods", "true".into()),
    ] {
        xml.push_str(&format!(
            "  <Var name=\"{}\" value=\"{}\" />\n",
            xml_escape(name),
            xml_escape(&value)
        ));
    }
    for m in modules {
        let full = in_path.join(m);
        xml.push_str(&format!(
            "  <Module file=\"{}\" />\n",
            xml_escape(&full.to_string_lossy())
        ));
    }
    xml.push_str("</Obfuscator>\n");
    Ok(xml)
}

fn create_private_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    for _ in 0..32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "nrea-{prefix}-{}-{}-{}",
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
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create private temp dir: {e}")),
        }
    }
    Err("could not create private temp dir".into())
}

fn copy_tree(
    source_canon: &Path,
    output_canon: &Path,
    policy: &Policy,
) -> Result<(usize, u64), String> {
    let opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: false,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let walked = walk(source_canon, &opts)?;
    if walked.is_partial() {
        return Err("refusing to harden from a truncated or partially unreadable walk; increase policy limits and fix unreadable files".into());
    }
    let mut files = 0usize;
    let mut bytes = 0u64;
    for file in &walked.files {
        if !file.rel.contains('/') && file.rel.starts_with(&policy.protect.metadata_prefix) {
            continue;
        }
        validate_rel(&file.rel)?;
        let copied = copy_file_within(
            &file.abs,
            output_canon,
            &file.rel,
            policy.limits.max_total_bytes,
        )?;
        bytes += copied;
        files += 1;
    }
    Ok((files, bytes))
}

fn transform_js(
    adapter: &str,
    node: &Path,
    script: &Path,
    input: &Path,
    output: &Path,
) -> Result<String, String> {
    let work = create_private_temp_dir("js-harden")?;
    let cleanup = DirCleanup {
        path: Some(work.clone()),
    };
    let tmp = work.join("out.js");
    let args = [
        script.to_string_lossy().into_owned(),
        input.to_string_lossy().into_owned(),
        tmp.to_string_lossy().into_owned(),
    ];
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let res = run_with_timeout(node, &arg_refs, HARDEN_TIMEOUT, None);
    match res {
        Err(e) => Err(format!("{adapter} failed: {e}")),
        Ok((0, stdout, _stderr)) => {
            if !tmp.is_file() {
                return Err(format!("{adapter} reported success but wrote no output"));
            }
            fs::copy(&tmp, output).map_err(|e| format!("replace hardened file: {e}"))?;
            drop(cleanup);
            let line = stdout.lines().last().unwrap_or("").trim().to_string();
            Ok(if line.is_empty() {
                format!("{adapter} transformed file")
            } else {
                line
            })
        }
        Ok((code, _stdout, stderr)) => {
            let tail: String = stderr
                .chars()
                .rev()
                .take(300)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            Err(format!(
                "{adapter} exited with code {code}: {}",
                tail.trim()
            ))
        }
    }
}

type DotnetTransformResult = Result<(Vec<(String, String)>, Option<String>), String>;

fn ensure_private_dir(path: &Path, label: &str) -> Result<(), String> {
    if path.exists() {
        if !path.is_dir() {
            return Err(format!("{label} path exists and is not a directory"));
        }
        let mut entries = fs::read_dir(path).map_err(|e| format!("read {label} dir: {e}"))?;
        if entries.next().is_some() {
            return Err(format!(
                "refusing to write into non-empty {label} directory"
            ));
        }
    } else {
        fs::create_dir_all(path).map_err(|e| format!("create {label} dir: {e}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8], label: &str) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("create {label} (refusing to overwrite existing file): {e}"))?;
    f.write_all(bytes)
        .map_err(|e| format!("write {label}: {e}"))?;
    Ok(())
}

fn transform_dotnet(
    exe: &Path,
    output_canon: &Path,
    targets: &[String],
    mapping_dir: &Path,
) -> DotnetTransformResult {
    let work = create_private_temp_dir("obfuscar")?;
    let cleanup = DirCleanup {
        path: Some(work.clone()),
    };
    let result: DotnetTransformResult = (|| {
        let obf_out = work.join("out");
        fs::create_dir_all(&obf_out).map_err(|e| format!("create obfuscar out dir: {e}"))?;
        let config_path = work.join("obfuscar.xml");
        let xml = obfuscar_config_xml(output_canon, &obf_out, targets)?;
        fs::write(&config_path, xml).map_err(|e| format!("write obfuscar config: {e}"))?;
        let config_arg = config_path.to_string_lossy().into_owned();
        let res = run_with_timeout(exe, &[config_arg.as_str()], HARDEN_TIMEOUT, None);
        match res {
            Err(e) => Err(format!("dotnet-obfuscar failed: {e}")),
            Ok((0, _stdout, _stderr)) => {
                let mut details = Vec::new();
                for t in targets {
                    let rel = validate_rel(t)?;
                    let src = obf_out.join(&rel);
                    let dst = output_canon.join(&rel);
                    ensure_within(output_canon, &dst)?;
                    if !src.is_file() {
                        return Err(format!("obfuscar did not produce output for target '{t}'"));
                    }
                    fs::copy(&src, &dst)
                        .map_err(|e| format!("replace obfuscated target '{t}': {e}"))?;
                    details.push((t.clone(), "obfuscated by Obfuscar".to_string()));
                }
                let mapping_src = obf_out.join("Mapping.txt");
                let mut mapping_archive = None;
                if mapping_src.is_file() {
                    ensure_private_dir(mapping_dir, "mapping archive")?;
                    let mapping_canon = mapping_dir
                        .canonicalize()
                        .map_err(|e| format!("canonicalize mapping dir: {e}"))?;
                    if path_is_inside(&mapping_canon, output_canon)
                        || path_is_inside(output_canon, &mapping_canon)
                    {
                        return Err(
                            "mapping archive directory must be outside the public output directory"
                                .into(),
                        );
                    }
                    let bytes =
                        fs::read(&mapping_src).map_err(|e| format!("read Mapping.txt: {e}"))?;
                    let dest = mapping_dir.join("Mapping.txt");
                    write_private_file(&dest, &bytes, "Mapping.txt archive")?;
                    let label = mapping_dir
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "mapping".into());
                    mapping_archive = Some(format!("{label}/Mapping.txt"));
                }
                Ok((details, mapping_archive))
            }
            Ok((code, _stdout, stderr)) => {
                let tail: String = stderr
                    .chars()
                    .rev()
                    .take(400)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                Err(format!(
                    "dotnet-obfuscar exited with code {code}: {}",
                    tail.trim()
                ))
            }
        }
    })();
    drop(cleanup);
    result
}

pub fn harden_release(
    root: &Path,
    policy: &Policy,
    opts: &HardenOptions,
) -> Result<HardenOutcome, String> {
    policy.validate()?;
    adapter_info(&opts.adapter)?;
    if opts.targets.is_empty() {
        return Err(
            "harden requires at least one --target (relative path, e.g. app.js or Nrea.Demo.dll)"
                .into(),
        );
    }
    let mut normalized_targets: Vec<String> = Vec::new();
    for t in &opts.targets {
        let rel = validate_rel(t)?;
        let norm = rel.to_string_lossy().replace('\\', "/");
        if !norm.contains('/') && norm.starts_with(&policy.protect.metadata_prefix) {
            return Err(format!(
                "target '{norm}' is NREA metadata and cannot be hardened"
            ));
        }
        normalized_targets.push(norm);
    }
    let source_canon = root
        .canonicalize()
        .map_err(|e| format!("canonicalize source {}: {e}", root.display()))?;
    let source_meta = fs::symlink_metadata(root).map_err(|e| format!("stat source: {e}"))?;
    if !source_meta.is_dir() {
        return Err(format!("source is not a directory: {}", root.display()));
    }
    if opts.output == root || path_is_inside(&opts.output, &source_canon) {
        return Err("output directory must not be the source or inside the source artifact".into());
    }
    if path_is_inside(&source_canon, &opts.output) {
        return Err("output directory must not contain the source artifact".into());
    }
    let mapping_dir = opts.mapping_dir.clone().unwrap_or_else(|| {
        let parent = opts.output.parent().unwrap_or_else(|| Path::new("."));
        let name = opts
            .output
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "release".into());
        parent.join(format!("{name}-private"))
    });
    if path_is_inside(&mapping_dir, &opts.output) || path_is_inside(&opts.output, &mapping_dir) {
        return Err("mapping archive directory must be outside the public output directory".into());
    }
    if path_is_inside(&mapping_dir, &source_canon) || path_is_inside(&source_canon, &mapping_dir) {
        return Err("mapping archive directory must be outside the source artifact".into());
    }

    let (tool_exe, tool_command) = find_adapter_tool(&opts.adapter, opts.tool_dir.as_deref())?;
    let mut adapter_version = tool_version_for(&opts.adapter, &tool_exe);
    let signing_key = match &opts.sign_key {
        Some(p) => Some(load_signing_key(p)?),
        None => None,
    };
    if (policy.verification.require_signature || policy.protect.sign_manifest)
        && signing_key.is_none()
    {
        return Err("policy requires a signed manifest but no --sign-key was provided".into());
    }
    if signing_key.is_some() && !policy.protect.write_manifest {
        return Err(
            "--sign-key requires a manifest; use a profile/policy with write_manifest enabled"
                .into(),
        );
    }
    let before_scan = scan_directory(root, policy)?;
    let source_label = path_label(root);
    let output_label = path_label(&opts.output);

    for t in &normalized_targets {
        let rel = validate_rel(t)?;
        let p = source_canon.join(&rel);
        let meta = fs::symlink_metadata(&p)
            .map_err(|_| format!("target not found in source artifact: {t}"))?;
        if is_link_or_reparse(&meta) || !meta.is_file() {
            return Err(format!("target is not a regular file: {t}"));
        }
        if rel.components().any(|c| {
            let name = c.as_os_str().to_string_lossy();
            policy
                .scan
                .excluded_dirs
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&name))
        }) {
            return Err(format!(
                "target '{t}' is inside a policy-excluded directory and would not be copied"
            ));
        }
    }

    let mut notes = vec![
        "Original source artifact is never modified; rollback is re-running from the original artifact.".into(),
        "This adapter transforms executable code; run functional compatibility tests after hardening.".into(),
        "Hardening is not an absolute boundary: a determined analyst can still observe runtime behavior.".into(),
    ];
    if opts.dry_run {
        let report = HardenReport {
            schema_version: REPORT_SCHEMA_VERSION.into(),
            tool: ToolInfo {
                name: TOOL_NAME.into(),
                version: TOOL_VERSION.into(),
            },
            generated_utc: utc_now(),
            source_label,
            output_label,
            adapter: opts.adapter.clone(),
            adapter_version,
            tool_command,
            dry_run: true,
            targets: normalized_targets,
            changes: Vec::new(),
            artifact_bytes_before: before_scan.total_bytes,
            artifact_bytes_after: before_scan.total_bytes,
            artifact_files: before_scan.files_scanned,
            before_findings: before_scan.summary.clone(),
            after_findings: before_scan.summary.clone(),
            manifest_written: false,
            manifest_signed: false,
            mapping_archive: None,
            rollback: "Dry-run performed zero output/mapping filesystem writes (optional external scanner adapters may still use OS temp files). Re-run without --dry-run to apply."
                .into(),
            notes,
        };
        return Ok(HardenOutcome {
            report,
            before_scan,
            after_scan: None,
        });
    }

    if opts.output.exists() {
        if !opts.output.is_dir() {
            return Err(format!(
                "output path exists and is not a directory: {}",
                opts.output.display()
            ));
        }
        let mut entries =
            fs::read_dir(&opts.output).map_err(|e| format!("read output dir: {e}"))?;
        if entries.next().is_some() {
            return Err(format!(
                "refusing to write into non-empty output directory: {}",
                opts.output.display()
            ));
        }
    } else {
        fs::create_dir_all(&opts.output)
            .map_err(|e| format!("create output {}: {e}", opts.output.display()))?;
    }
    let output_canon = opts
        .output
        .canonicalize()
        .map_err(|e| format!("canonicalize output: {e}"))?;
    if path_is_inside(&output_canon, &source_canon) || path_is_inside(&source_canon, &output_canon)
    {
        return Err("output directory must not overlap the source artifact".into());
    }
    let mut cleanup = DirCleanup {
        path: Some(output_canon.clone()),
    };

    let (files, bytes_before) = copy_tree(&source_canon, &output_canon, policy)?;
    let mut changes: Vec<HardenChange> = Vec::new();
    let mut mapping_archive: Option<String> = None;

    match opts.adapter.as_str() {
        "js-terser" | "js-obfuscator" => {
            let script_name = if opts.adapter == "js-terser" {
                "nrea-js-terser.mjs"
            } else {
                "nrea-js-obfuscator.mjs"
            };
            let tool_dir = opts
                .tool_dir
                .clone()
                .or_else(|| std::env::var_os("NREA_JS_HARDENING_DIR").map(PathBuf::from))
                .ok_or_else(|| "JavaScript hardening tool directory not configured".to_string())?;
            let script = tool_dir.join(script_name);
            for t in &normalized_targets {
                let rel = validate_rel(t)?;
                let target = output_canon.join(&rel);
                ensure_within(&output_canon, &target)?;
                let (before_sha, before_size) = sha256_file(&target)?;
                let detail = transform_js(&opts.adapter, &tool_exe, &script, &target, &target)?;
                let (after_sha, after_size) = sha256_file(&target)?;
                let status = if before_sha == after_sha {
                    "unchanged"
                } else {
                    "rewritten"
                }
                .to_string();
                changes.push(HardenChange {
                    path: t.clone(),
                    status,
                    before_sha256: before_sha,
                    after_sha256: after_sha,
                    before_size,
                    after_size,
                    detail,
                });
            }
        }
        "dotnet-obfuscar" => {
            let mut before: Vec<(String, String, u64)> = Vec::new();
            for t in &normalized_targets {
                let rel = validate_rel(t)?;
                let target = output_canon.join(&rel);
                ensure_within(&output_canon, &target)?;
                let (sha, size) = sha256_and_size(&target)?;
                before.push((t.clone(), sha, size));
            }
            let (_details, map) =
                transform_dotnet(&tool_exe, &output_canon, &normalized_targets, &mapping_dir)?;
            if mapping_dir.exists()
                && (path_is_inside(&mapping_dir, &source_canon)
                    || path_is_inside(&source_canon, &mapping_dir))
            {
                return Err("mapping archive directory must be outside the source artifact".into());
            }
            mapping_archive = map;
            for (t, before_sha, before_size) in before {
                let rel = validate_rel(&t)?;
                let target = output_canon.join(&rel);
                let (after_sha, after_size) = sha256_file(&target)?;
                let status = if before_sha == after_sha {
                    "unchanged"
                } else {
                    "rewritten"
                }
                .to_string();
                changes.push(HardenChange {
                    path: t,
                    status,
                    before_sha256: before_sha,
                    after_sha256: after_sha,
                    before_size,
                    after_size,
                    detail: "obfuscated by Obfuscar".to_string(),
                });
            }
        }
        other => return Err(format!("unsupported adapter '{other}'")),
    }

    if adapter_version.is_none() {
        adapter_version = changes.iter().find_map(|c| {
            c.detail
                .find("\"version\":\"")
                .map(|idx| {
                    let rest = &c.detail[idx + "\"version\":\"".len()..];
                    rest.split('"')
                        .next()
                        .unwrap_or("")
                        .chars()
                        .filter(|ch| !ch.is_control() && *ch != '/' && *ch != '\\')
                        .take(40)
                        .collect::<String>()
                })
                .filter(|v| !v.is_empty())
        });
    }

    let mopts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: true,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let mut manifest_written = false;
    let mut manifest_signed = false;
    if policy.protect.write_manifest {
        let manifest = build_manifest(&output_canon, &policy.protect.metadata_prefix, &mopts)?;
        write_manifest(&output_canon, &manifest)?;
        manifest_written = true;
        if let Some(key) = &signing_key {
            let env = sign_manifest(&manifest, key)?;
            write_signature(&output_canon, &env)?;
            manifest_signed = true;
        }
    } else {
        notes.push(
            "Policy write_manifest=false: no integrity manifest was written for the hardened output."
                .into(),
        );
    }
    let after_scan = scan_directory(&output_canon, policy)?;
    let bytes_after: u64 = changes.iter().fold(bytes_before, |acc, c| {
        acc.saturating_sub(c.before_size)
            .saturating_add(c.after_size)
    });
    if changes.iter().any(|c| c.status == "unchanged") {
        notes.push(
            "One or more targets were byte-identical after hardening (tool may not have changed them)."
                .into(),
        );
    }
    if let Some(m) = &mapping_archive {
        notes.push(format!(
            "Mapping file archived privately at {m}; keep it secret (it de-anonymizes renamed symbols)."
        ));
    }
    notes.push(
        "Run `nrea verify` and functional tests on the hardened output before shipping.".into(),
    );

    let report = HardenReport {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        tool: ToolInfo {
            name: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
        },
        generated_utc: utc_now(),
        source_label,
        output_label,
        adapter: opts.adapter.clone(),
        adapter_version,
        tool_command,
        dry_run: false,
        targets: normalized_targets,
        changes,
        artifact_bytes_before: bytes_before,
        artifact_bytes_after: bytes_after,
        artifact_files: files,
        before_findings: before_scan.summary.clone(),
        after_findings: after_scan.summary.clone(),
        manifest_written,
        manifest_signed,
        mapping_archive,
        rollback: "Original artifact is unchanged. Discard the hardened output and re-run from the original artifact to roll back.".into(),
        notes,
    };
    let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    write_atomic(
        &output_canon.join(HARDEN_REPORT_FILE),
        format!("{text}\n").as_bytes(),
    )?;
    cleanup.path = None;
    Ok(HardenOutcome {
        report,
        before_scan,
        after_scan: Some(after_scan),
    })
}

fn sha256_and_size(path: &Path) -> Result<(String, u64), String> {
    sha256_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfuscar_config_is_escaped_and_contains_modules() {
        let xml = obfuscar_config_xml(
            Path::new("C:/a&b/release"),
            Path::new("C:/tmp/out"),
            &["Nrea.Demo.dll".to_string()],
        )
        .unwrap();
        assert!(xml.contains("InPath"));
        assert!(xml.contains("C:/a&amp;b/release"));
        assert!(xml.contains("Nrea.Demo.dll"));
        assert!(xml.contains("HideStrings"));
        assert!(xml.contains("OutPath"));
        // Defensive boundary: no anti-disassembly hint attribute.
        assert!(!xml.contains("SuppressIldasm"));
    }

    #[test]
    fn unknown_adapter_and_empty_modules_rejected() {
        assert!(adapter_info("nope").is_err());
        assert!(obfuscar_config_xml(Path::new("."), Path::new("."), &[]).is_err());
    }

    #[test]
    fn missing_tool_reports_clear_error_without_path_leak() {
        let res = find_adapter_tool("js-terser", Some(Path::new("/definitely/not/here")));
        assert!(res.is_err());
        let err = res.err().unwrap();
        assert!(!err.contains("/definitely/not/here"));
        let res = find_adapter_tool("dotnet-obfuscar", Some(Path::new("/definitely/not/here")));
        assert!(res.is_err());
    }
}
