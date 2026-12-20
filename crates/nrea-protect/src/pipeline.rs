use nrea_core::fsutil::{
    copy_file_within, ensure_within, path_label, utc_now, validate_rel, walk, write_atomic,
    WalkOptions,
};
use nrea_core::glob::any_glob;
use nrea_core::model::{ProtectReport, ProtectionAction, ScanReport, SeverityCounts, ToolInfo};
use nrea_core::policy::Policy;
use nrea_core::{ACTIONS_FILE, REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION};
use nrea_integrity::{
    build_manifest, load_signing_key, sign_manifest, write_manifest, write_signature,
};
use nrea_scan::scan_directory;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ProtectOptions {
    pub output: PathBuf,
    pub private_dir: Option<PathBuf>,
    pub dry_run: bool,
    pub sign_key: Option<PathBuf>,
}

pub struct ProtectOutcome {
    pub report: ProtectReport,
    pub after_scan: Option<ScanReport>,
    pub before_scan: ScanReport,
}

/// Remove the last `sourceMappingURL=data:` comment from a JavaScript or CSS
/// file. Returns `None` when the comment cannot be located exactly, so the
/// caller copies the file unchanged instead of guessing.
pub fn strip_inline_source_map(text: &str) -> Option<String> {
    let at = text.rfind("sourceMappingURL=data:")?;
    let line_start = text[..at].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let head = &text[line_start..at];
    let (marker_at, block) = ["//#", "//@", "/*#", "/*@"]
        .iter()
        .filter_map(|m| head.rfind(m).map(|i| (i, m.starts_with("/*"))))
        .max_by_key(|(i, _)| *i)?;
    // The comment must start its own line and be the last thing in the file;
    // anything else (for example the marker inside a string literal) is left
    // alone rather than risk breaking runtime code.
    if !head[..marker_at].trim().is_empty() || !head[marker_at + 3..].trim().is_empty() {
        return None;
    }
    let start = line_start + marker_at;
    let end = if block {
        at + text[at..].find("*/")? + 2
    } else {
        text[at..].find('\n').map(|i| at + i).unwrap_or(text.len())
    };
    if !text[end..].trim().is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len() - (end - start));
    out.push_str(&text[..start]);
    out.push_str(&text[end..]);
    Some(out)
}

fn action_for_finding(
    rule_id: &str,
    policy: &Policy,
) -> Option<(&'static str, &'static str, &'static str)> {
    // (kind, purpose, detail)
    match rule_id {
        "NREA-SRC-001" if policy.protect.remove_source_files => Some((
            "remove",
            "Remove shipped source code from the public release",
            "Source files are not runtime material; originals remain untouched in the source artifact and repository.",
        )),
        "NREA-DBG-001" if policy.protect.archive_debug_symbols => Some((
            "archive",
            "Archive debug symbols outside the public release",
            "Symbols are moved to the private archive directory for offline symbolication.",
        )),
        "NREA-MAP-002" if policy.protect.archive_source_maps => Some((
            "strip_inline_map",
            "Strip the inline source map from the shipped bundle",
            "The data: URL source map comment is removed from the staged copy; the unmodified file is archived privately for symbolication.",
        )),
        "NREA-MAP-001" if policy.protect.archive_source_maps => Some((
            "archive",
            "Archive source maps outside the public release",
            "Source maps are moved to the private archive directory for private symbolication.",
        )),
        "NREA-CFG-001" if policy.protect.remove_dev_configs => Some((
            "remove",
            "Remove development configuration from the public release",
            "Ship only production configuration; dev configs are excluded from the staged release.",
        )),
        "NREA-DOC-001" if policy.protect.remove_internal_docs => Some((
            "remove",
            "Remove internal documentation from the public release",
            "Internal design/developer notes stay in the private repository.",
        )),
        "NREA-META-001" if policy.protect.remove_sensitive_metadata => Some((
            "remove",
            "Remove editor/OS/packaging metadata from the public release",
            "Metadata is not runtime material and can leak build or developer details.",
        )),
        "NREA-ASSET-001" if policy.protect.archive_sensitive_assets => Some((
            "archive",
            "Archive policy-classified sensitive assets outside the public release",
            "Sensitive assets should be delivered through authenticated access control, not shipped publicly. Verify the app still runs without this asset.",
        )),
        _ => None,
    }
}

pub fn plan_actions(
    root: &Path,
    policy: &Policy,
    scan: &ScanReport,
) -> Result<Vec<ProtectionAction>, String> {
    let mut actions: Vec<ProtectionAction> = Vec::new();
    let mut planned_paths: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();

    for f in &scan.findings {
        if f.path == "." {
            continue;
        }
        if let Some((kind, purpose, detail)) = action_for_finding(&f.rule_id, policy) {
            if f.rule_id == "NREA-SRC-001"
                && !nrea_scan::source::should_remove_shipped_source(&f.path)
            {
                continue;
            }
            if planned_paths.contains_key(&f.path) {
                continue;
            }
            // Validate path before planning anything.
            validate_rel(&f.path)?;
            planned_paths.insert(f.path.clone(), kind.to_string());
            actions.push(ProtectionAction {
                id: format!("{kind}:{}", f.path),
                kind: kind.to_string(),
                path: f.path.clone(),
                status: "planned".to_string(),
                purpose: purpose.to_string(),
                reversible: true,
                destination: if kind == "archive" || kind == "strip_inline_map" {
                    Some(f.path.clone())
                } else {
                    None
                },
                detail: format!("Triggered by {} ({}) — {detail}", f.rule_id, f.severity),
            });
        }
    }

    // Policy-prohibited globs apply even when no finding matched.
    if !policy.protect.remove_prohibited_globs.is_empty() {
        let opts = WalkOptions {
            max_depth: policy.limits.max_depth,
            max_files: policy.limits.max_files,
            max_total_bytes: policy.limits.max_total_bytes,
            compute_hashes: false,
            exclude_dirs: policy.scan.excluded_dirs.clone(),
        };
        let walked = walk(root, &opts)?;
        for file in walked.files {
            if !file.rel.contains('/') && file.rel.starts_with(&policy.protect.metadata_prefix) {
                continue;
            }
            if any_glob(&policy.protect.remove_prohibited_globs, &file.rel)
                && !planned_paths.contains_key(&file.rel)
            {
                validate_rel(&file.rel)?;
                planned_paths.insert(file.rel.clone(), "remove".into());
                actions.push(ProtectionAction {
                    id: format!("remove:{}", file.rel),
                    kind: "remove".into(),
                    path: file.rel.clone(),
                    status: "planned".into(),
                    purpose: "Remove file matched by policy protect.remove_prohibited_globs".into(),
                    reversible: true,
                    destination: None,
                    detail: "Policy prohibited glob matched this file.".into(),
                });
            }
        }
    }

    if policy.protect.write_manifest {
        actions.push(ProtectionAction {
            id: "write_manifest:nrea-manifest.json".into(),
            kind: "write_manifest".into(),
            path: nrea_core::MANIFEST_FILE.into(),
            status: "planned".into(),
            purpose: "Write deterministic SHA-256 manifest for the staged release".into(),
            reversible: true,
            destination: Some(nrea_core::MANIFEST_FILE.into()),
            detail:
                "Excludes NREA metadata files; covers every runtime file in the staged release."
                    .into(),
        });
    }
    if policy.protect.sign_manifest {
        actions.push(ProtectionAction {
            id: "sign_manifest:nrea-manifest.sig.json".into(),
            kind: "sign_manifest".into(),
            path: nrea_core::SIGNATURE_FILE.into(),
            status: "planned".into(),
            purpose: "Sign the manifest with an Ed25519 key".into(),
            reversible: true,
            destination: Some(nrea_core::SIGNATURE_FILE.into()),
            detail: "Signature proves authenticity only when the verifier supplies a trusted public key.".into(),
        });
    }
    actions.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.path.cmp(&b.path)));
    Ok(actions)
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

pub fn predicted_remaining_findings(
    before: &ScanReport,
    actions: &[ProtectionAction],
) -> Vec<nrea_core::model::Finding> {
    let removed: std::collections::BTreeSet<&str> = actions
        .iter()
        .filter(|a| a.kind == "remove" || a.kind == "archive")
        .map(|a| a.path.as_str())
        .collect();
    let stripped: std::collections::BTreeSet<&str> = actions
        .iter()
        .filter(|a| a.kind == "strip_inline_map")
        .map(|a| a.path.as_str())
        .collect();
    before
        .findings
        .iter()
        .filter(|f| {
            !removed.contains(f.path.as_str())
                && !(f.rule_id == "NREA-MAP-002" && stripped.contains(f.path.as_str()))
                && f.rule_id != "NREA-INT-001"
        })
        .cloned()
        .collect()
}

fn predicted_remaining(
    before: &ScanReport,
    actions: &[ProtectionAction],
    policy: &Policy,
) -> SeverityCounts {
    let remaining = predicted_remaining_findings(before, actions);
    let mut counts = SeverityCounts::from_findings(&remaining);
    if !policy.protect.write_manifest {
        // Missing-manifest finding would remain.
        counts.total += 1;
        counts.low += 1;
    }
    counts
}

pub fn protect_release(
    root: &Path,
    policy: &Policy,
    opts: &ProtectOptions,
) -> Result<ProtectOutcome, String> {
    policy.validate()?;
    let source_canon = root
        .canonicalize()
        .map_err(|e| format!("canonicalize source {}: {e}", root.display()))?;
    let source_meta = fs::symlink_metadata(root).map_err(|e| format!("stat source: {e}"))?;
    if !source_meta.is_dir() {
        return Err(format!("source is not a directory: {}", root.display()));
    }
    // Validate all write boundaries before scanning (external adapters may be expensive)
    // and before creating any directories.
    if opts.output == root || path_is_inside(&opts.output, &source_canon) {
        return Err("output directory must not be the source or inside the source artifact".into());
    }
    if path_is_inside(&source_canon, &opts.output) {
        return Err("output directory must not contain the source artifact".into());
    }
    if let Some(pd) = &opts.private_dir {
        if absolutize(pd).starts_with(absolutize(&opts.output)) {
            return Err(
                "private archive directory must be outside the public output directory".into(),
            );
        }
        if path_is_inside(pd, &source_canon) || path_is_inside(&source_canon, pd) {
            return Err("private archive directory must be outside the source artifact".into());
        }
    }
    let before_scan = scan_directory(root, policy)?;

    let mut actions = plan_actions(root, policy, &before_scan)?;
    let source_label = path_label(root);
    let output_label = path_label(&opts.output);

    // Hardened / sign requirement check before any writes.
    let signing_key = match &opts.sign_key {
        Some(p) => Some(load_signing_key(p)?),
        None => None,
    };
    if policy.protect.sign_manifest && signing_key.is_none() {
        return Err("policy requires a signed manifest but no --sign-key was provided".into());
    }
    let sign_requested = policy.protect.sign_manifest || signing_key.is_some();
    if signing_key.is_some() && !policy.protect.write_manifest {
        return Err(
            "--sign-key requires a manifest; use a profile/policy with write_manifest enabled"
                .into(),
        );
    }
    if sign_requested && !actions.iter().any(|a| a.kind == "sign_manifest") {
        actions.push(ProtectionAction {
            id: "sign_manifest:nrea-manifest.sig.json".into(),
            kind: "sign_manifest".into(),
            path: nrea_core::SIGNATURE_FILE.into(),
            status: "planned".into(),
            purpose: "Sign the manifest with an Ed25519 key".into(),
            reversible: true,
            destination: Some(nrea_core::SIGNATURE_FILE.into()),
            detail: "Signature proves authenticity only when the verifier supplies a trusted public key.".into(),
        });
        actions.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.path.cmp(&b.path)));
    }

    let mut notes: Vec<String> = Vec::new();
    notes.push("Original source artifact is never modified; rollback is simply re-running from the original artifact.".into());
    notes.push("Archived files are written outside the public output directory.".into());

    if opts.dry_run {
        for a in &mut actions {
            a.status = "planned".into();
        }
        let after_findings = predicted_remaining(&before_scan, &actions, policy);
        let report = ProtectReport {
            schema_version: REPORT_SCHEMA_VERSION.into(),
            tool: ToolInfo {
                name: TOOL_NAME.into(),
                version: TOOL_VERSION.into(),
            },
            generated_utc: utc_now(),
            source_label,
            output_label,
            profile: policy.profile.as_str().into(),
            dry_run: true,
            actions,
            files_copied: 0,
            files_removed: 0,
            files_archived: 0,
            bytes_copied: 0,
            before_findings: before_scan.summary.clone(),
            after_findings,
            manifest_written: false,
            manifest_signed: false,
            private_archive_dir: None,
            rollback:
                "Dry-run performed zero output/archive filesystem writes (optional external scanner adapters may still use OS temp files). Re-run without --dry-run to apply."
                    .into(),
            notes,
        };
        return Ok(ProtectOutcome {
            report,
            after_scan: None,
            before_scan,
        });
    }

    // Validate the source walk before creating any output directories, so a refused
    // protection leaves zero filesystem changes behind.
    let walk_opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: false,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let walked = walk(root, &walk_opts)?;
    if walked.truncated {
        return Err("refusing to protect from a truncated walk; increase policy limits".into());
    }

    // Prepare output directory: must not exist with content.
    let created_output = !opts.output.exists();
    if opts.output.exists() {
        let is_dir = opts.output.is_dir();
        if !is_dir {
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
    if output_canon == source_canon
        || path_is_inside(&output_canon, &source_canon)
        || path_is_inside(&source_canon, &output_canon)
    {
        return Err("output directory must not overlap the source artifact".into());
    }
    let mut cleanup_output = DirCleanup {
        path: if created_output {
            Some(output_canon.clone())
        } else {
            None
        },
    };

    let archive_needed = actions
        .iter()
        .any(|a| a.kind == "archive" || a.kind == "strip_inline_map");
    let private_dir = opts.private_dir.clone().unwrap_or_else(|| {
        let parent = opts.output.parent().unwrap_or_else(|| Path::new("."));
        let name = opts
            .output
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "release".into());
        parent.join(format!("{name}{}", policy.protect.private_dir_suffix))
    });
    let mut created_private = false;
    let private_canon = if archive_needed {
        if path_is_inside(&private_dir, &opts.output) || path_is_inside(&opts.output, &private_dir)
        {
            return Err(
                "private archive directory must be outside the public output directory".into(),
            );
        }
        if path_is_inside(&private_dir, &source_canon)
            || path_is_inside(&source_canon, &private_dir)
        {
            return Err("private archive directory must be outside the source artifact".into());
        }
        if private_dir.exists() {
            let is_dir = private_dir.is_dir();
            if !is_dir {
                return Err("private archive path exists and is not a directory".into());
            }
            let mut entries =
                fs::read_dir(&private_dir).map_err(|e| format!("read private dir: {e}"))?;
            if entries.next().is_some() {
                return Err(format!(
                    "refusing to write into non-empty private archive directory: {}",
                    private_dir.display()
                ));
            }
        } else {
            created_private = true;
            fs::create_dir_all(&private_dir).map_err(|e| {
                format!("create private archive dir {}: {e}", private_dir.display())
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o700));
            }
        }
        let pc = private_dir
            .canonicalize()
            .map_err(|e| format!("canonicalize private dir: {e}"))?;
        if path_is_inside(&pc, &output_canon) || path_is_inside(&output_canon, &pc) {
            return Err(
                "private archive directory must be outside the public output directory".into(),
            );
        }
        if pc == source_canon
            || path_is_inside(&pc, &source_canon)
            || path_is_inside(&source_canon, &pc)
        {
            return Err("private archive directory must be outside the source artifact".into());
        }
        Some(pc)
    } else {
        None
    };
    let mut cleanup_private = DirCleanup {
        path: if created_private {
            private_canon.clone()
        } else {
            None
        },
    };

    // Copy/hold back files according to plan.
    let mut action_by_path: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for (i, a) in actions.iter().enumerate() {
        if a.kind == "remove" || a.kind == "archive" || a.kind == "strip_inline_map" {
            action_by_path.insert(a.path.clone(), i);
        }
    }
    let mut files_copied = 0usize;
    let mut files_removed = 0usize;
    let mut files_archived = 0usize;
    let mut bytes_copied = 0u64;
    let max_file_bytes = policy.limits.max_total_bytes;

    for file in &walked.files {
        let rel = &file.rel;
        if !rel.contains('/') && rel.starts_with(&policy.protect.metadata_prefix) {
            notes.push(format!(
                "Existing NREA metadata file '{rel}' was not copied; it is regenerated."
            ));
            continue;
        }
        validate_rel(rel)?;
        if let Some(&idx) = action_by_path.get(rel) {
            let kind = actions[idx].kind.clone();
            if kind == "remove" {
                files_removed += 1;
                actions[idx].status = "applied".into();
                actions[idx].destination = None;
                actions[idx]
                    .detail
                    .push_str(" [removed from staged release]");
                continue;
            }
            if kind == "archive" {
                let pc = private_canon
                    .as_ref()
                    .ok_or_else(|| "internal error: archive dir missing".to_string())?;
                let copied = copy_file_within(&file.abs, pc, rel, max_file_bytes)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let archived_path = pc.join(validate_rel(rel)?);
                    let _ = fs::set_permissions(&archived_path, fs::Permissions::from_mode(0o600));
                }
                files_archived += 1;
                actions[idx].status = "applied".into();
                let archive_label = private_dir
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "private-archive".into());
                actions[idx].destination = Some(format!("{archive_label}/{rel}"));
                actions[idx]
                    .detail
                    .push_str(&format!(" [archived {copied} bytes outside public output]"));
                continue;
            }
            if kind == "strip_inline_map" {
                let pc = private_canon
                    .as_ref()
                    .ok_or_else(|| "internal error: archive dir missing".to_string())?;
                let copied = copy_file_within(&file.abs, &output_canon, rel, max_file_bytes)?;
                let staged = output_canon.join(validate_rel(rel)?);
                let original = fs::read(&staged).map_err(|e| format!("read {rel}: {e}"))?;
                let stripped = std::str::from_utf8(&original)
                    .ok()
                    .and_then(strip_inline_source_map);
                match stripped {
                    Some(text) => {
                        copy_file_within(&file.abs, pc, rel, max_file_bytes)?;
                        fs::write(&staged, text.as_bytes())
                            .map_err(|e| format!("write {rel}: {e}"))?;
                        bytes_copied += text.len() as u64;
                        actions[idx].status = "applied".into();
                        let archive_label = private_dir
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "private-archive".into());
                        actions[idx].destination = Some(format!("{archive_label}/{rel}"));
                        actions[idx].detail.push_str(&format!(
                            " [stripped {} bytes; original archived outside public output]",
                            original.len() - text.len()
                        ));
                    }
                    None => {
                        bytes_copied += copied;
                        actions[idx].status = "skipped".into();
                        actions[idx].destination = None;
                        actions[idx]
                            .detail
                            .push_str(" [comment not removable safely; copied unchanged]");
                    }
                }
                files_copied += 1;
                continue;
            }
        }
        let copied = copy_file_within(&file.abs, &output_canon, rel, max_file_bytes)?;
        bytes_copied += copied;
        files_copied += 1;
    }
    for a in &actions {
        if (a.kind == "remove" || a.kind == "archive" || a.kind == "strip_inline_map")
            && a.status == "planned"
        {
            // Finding referred to a path that was not present as a regular file.
            notes.push(format!(
                "Planned {} for '{}' did not match a regular file; skipped.",
                a.kind, a.path
            ));
        }
    }
    for a in &mut actions {
        if (a.kind == "remove" || a.kind == "archive" || a.kind == "strip_inline_map")
            && a.status == "planned"
        {
            a.status = "skipped".into();
        }
    }

    // Manifest and signature.
    let mut manifest_written = false;
    let mut manifest_signed = false;
    if policy.protect.write_manifest {
        let mopts = WalkOptions {
            max_depth: policy.limits.max_depth,
            max_files: policy.limits.max_files,
            max_total_bytes: policy.limits.max_total_bytes,
            compute_hashes: true,
            exclude_dirs: policy.scan.excluded_dirs.clone(),
        };
        let manifest = build_manifest(&output_canon, &policy.protect.metadata_prefix, &mopts)?;
        write_manifest(&output_canon, &manifest)?;
        manifest_written = true;
        for a in &mut actions {
            if a.kind == "write_manifest" {
                a.status = "applied".into();
                a.detail
                    .push_str(&format!(" [{} files]", manifest.file_count));
            }
        }
        if sign_requested {
            let key = signing_key
                .as_ref()
                .ok_or_else(|| "signing key missing".to_string())?;
            let env = sign_manifest(&manifest, key)?;
            write_signature(&output_canon, &env)?;
            manifest_signed = true;
            for a in &mut actions {
                if a.kind == "sign_manifest" {
                    a.status = "applied".into();
                }
            }
        }
    }

    // Actual after-scan of staged output.
    let after_scan = scan_directory(&output_canon, policy)?;
    let mut report = ProtectReport {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        tool: ToolInfo {
            name: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
        },
        generated_utc: utc_now(),
        source_label,
        output_label,
        profile: policy.profile.as_str().into(),
        dry_run: false,
        actions,
        files_copied,
        files_removed,
        files_archived,
        bytes_copied,
        before_findings: before_scan.summary.clone(),
        after_findings: after_scan.summary.clone(),
        manifest_written,
        manifest_signed,
        private_archive_dir: private_canon
            .as_ref()
            .map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()),
        rollback: "Original artifact is unchanged. To roll back, discard the staged output and re-run protect from the original artifact.".into(),
        notes,
    };
    if !report.notes.iter().any(|n| n.contains("unresolved")) {
        let unresolved = after_scan
            .findings
            .iter()
            .filter(|f| f.severity >= nrea_core::model::Severity::Medium)
            .count();
        if unresolved > 0 {
            report.notes.push(format!(
                "{unresolved} medium-or-higher findings remain in the staged release (for example embedded secrets in runtime files or sensitive architecture). Review the after-scan report; NREA does not auto-rewrite binary logic."
            ));
        }
    }
    let actions_text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    write_atomic(
        &output_canon.join(ACTIONS_FILE),
        format!("{actions_text}\n").as_bytes(),
    )?;
    cleanup_output.path = None;
    cleanup_private.path = None;

    Ok(ProtectOutcome {
        report,
        after_scan: Some(after_scan),
        before_scan,
    })
}

#[allow(dead_code)]
fn _ensure_within_used(root: &Path, p: &Path) -> Result<PathBuf, String> {
    ensure_within(root, p)
}
