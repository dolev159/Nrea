use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use getrandom::SysRng;
use nrea_core::fsutil::{
    is_link_or_reparse, normalize_rel, path_label, reject_link_components, sha256_bytes,
    sha256_file, utc_now, validate_rel, walk, write_atomic, WalkOptions,
};
use nrea_core::json::parse_unique_json;
use nrea_core::model::{
    FileRecord, Manifest, SignatureEnvelope, ToolInfo, VerificationIssue, VerificationReport,
};
use nrea_core::{
    MANIFEST_FILE, MANIFEST_SCHEMA_VERSION, METADATA_PREFIX, REPORT_SCHEMA_VERSION, SIGNATURE_FILE,
    TOOL_NAME, TOOL_VERSION,
};
use rand_core::UnwrapErr;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const SIGNATURE_SCHEMA_VERSION: &str = "1.0";
const MAX_SIGNATURE_BYTES: u64 = 1024 * 1024;

/// Validate manifest metadata independent of file hashes: schema version,
/// algorithm, file_count/total_bytes consistency, and duplicate paths.
pub(crate) fn manifest_semantic_issues(manifest: &Manifest) -> Vec<String> {
    let mut issues = Vec::new();
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        issues.push(format!(
            "unsupported manifest schema_version {} (this verifier implements signed-manifest schema 1.0 only; older or newer versions are rejected fail-closed)",
            manifest.schema_version
        ));
    }
    if manifest.algorithm != "sha256" {
        issues.push(format!(
            "unsupported manifest algorithm {}",
            manifest.algorithm
        ));
    }
    if manifest.file_count != manifest.files.len() {
        issues.push(format!(
            "manifest file_count {} does not match files length {}",
            manifest.file_count,
            manifest.files.len()
        ));
    }
    match manifest
        .files
        .iter()
        .try_fold(0u64, |acc, f| acc.checked_add(f.size))
    {
        Some(total_bytes) => {
            if manifest.total_bytes != total_bytes {
                issues.push(format!(
                    "manifest total_bytes {} does not match sum of file sizes {}",
                    manifest.total_bytes, total_bytes
                ));
            }
        }
        None => issues.push("manifest total_bytes overflow".into()),
    }
    if let Some(index) = manifest.files.iter().position(|entry| {
        entry.sha256.len() != 64
            || !entry
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    }) {
        issues.push(format!(
            "manifest contains invalid sha256 at files[{index}]"
        ));
    }
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for rec in &manifest.files {
        if let Err(e) = validate_rel(&rec.path) {
            issues.push(format!("manifest contains unsafe path '{}': {e}", rec.path));
        }
        let normalized = normalize_rel(std::path::Path::new(&rec.path));
        if rec.path != normalized {
            issues.push(format!(
                "manifest path '{}' is not canonical (expected '{}')",
                rec.path, normalized
            ));
        }
        if !seen.insert(normalized.clone()) {
            duplicates.insert(normalized);
        }
    }
    if !duplicates.is_empty() {
        issues.push(format!(
            "manifest lists duplicate file path(s): {}",
            duplicates.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    issues
}

fn read_regular_bounded(path: &Path, max: u64, label: &str) -> Result<Vec<u8>, String> {
    reject_link_components(path).map_err(|e| format!("{label}: {e}"))?;
    let link_meta = fs::symlink_metadata(path).map_err(|e| format!("cannot stat {label}: {e}"))?;
    if is_link_or_reparse(&link_meta) || !link_meta.is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    let file = fs::File::open(path).map_err(|e| format!("cannot read {label}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {label}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    if meta.len() > max {
        return Err(format!("{label} exceeds size limit ({max} bytes)"));
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {label}: {e}"))?;
    if bytes.len() as u64 > max {
        return Err(format!("{label} exceeds size limit ({max} bytes)"));
    }
    Ok(bytes)
}

pub struct KeyMaterial {
    pub public_key: String,
    pub private_key: String,
    pub algorithm: String,
}

pub fn generate_keypair() -> KeyMaterial {
    let signing = SigningKey::generate(&mut UnwrapErr(SysRng));
    KeyMaterial {
        public_key: hex::encode(signing.verifying_key().to_bytes()),
        private_key: hex::encode(signing.to_bytes()),
        algorithm: "ed25519".into(),
    }
}

pub fn save_private_key(path: &Path, key: &KeyMaterial) -> Result<(), String> {
    if path.exists() {
        return Err(format!(
            "refusing to overwrite existing key file: {}",
            path.display()
        ));
    }
    let body = serde_json::json!({
        "schema_version": "1.0",
        "algorithm": key.algorithm,
        "private_key": key.private_key,
        "public_key": key.public_key,
        "warning": "Private signing key. Keep it secret, keep it outside release artifacts, and never commit it."
    });
    let text = serde_json::to_string_pretty(&body).map_err(|e| e.to_string())?;
    nrea_core::fsutil::write_atomic_private(path, format!("{text}\n").as_bytes())
}

pub fn save_public_key(path: &Path, key: &KeyMaterial) -> Result<(), String> {
    let body = serde_json::json!({
        "schema_version": "1.0",
        "algorithm": key.algorithm,
        "public_key": key.public_key,
    });
    let text = serde_json::to_string_pretty(&body).map_err(|e| e.to_string())?;
    write_atomic(path, format!("{text}\n").as_bytes())
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey, String> {
    let bytes = read_regular_bounded(path, 1024 * 1024, "key file")?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("key file {} is not valid UTF-8", path.display()))?;
    let v: serde_json::Value =
        parse_unique_json(text).map_err(|e| format!("parse key {}: {e}", path.display()))?;
    if let Some(schema) = v.get("schema_version").and_then(|x| x.as_str()) {
        if schema != "1.0" {
            return Err(format!(
                "key file {} has unsupported schema_version '{schema}'",
                path.display()
            ));
        }
    }
    if let Some(alg) = v.get("algorithm").and_then(|x| x.as_str()) {
        if alg != "ed25519" {
            return Err(format!(
                "key file {} algorithm must be ed25519, got '{alg}'",
                path.display()
            ));
        }
    }
    let hexkey = v
        .get("private_key")
        .and_then(|x| x.as_str())
        .ok_or_else(|| format!("key file {} has no private_key field", path.display()))?;
    let bytes =
        hex::decode(hexkey.trim()).map_err(|_| "private_key is not valid hex".to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "ed25519 private_key must be 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Accept either a path to a JSON/hex public key file or a raw 64-char hex key.
pub fn load_public_key(spec: &str) -> Result<VerifyingKey, String> {
    let trimmed = spec.trim();
    let hex_str = if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        trimmed.to_string()
    } else {
        let p = Path::new(trimmed);
        let bytes = read_regular_bounded(p, 1024 * 1024, "public key file")?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| format!("public key file {} is not valid UTF-8", p.display()))?;
        let t = text.trim();
        if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
            t.to_string()
        } else {
            let v: serde_json::Value = parse_unique_json(text)
                .map_err(|e| format!("parse public key {}: {e}", p.display()))?;
            v.get("public_key")
                .and_then(|x| x.as_str())
                .ok_or_else(|| "public key file has no public_key field".to_string())?
                .trim()
                .to_string()
        }
    };
    let bytes = hex::decode(&hex_str).map_err(|_| "public key is not valid hex".to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "ed25519 public key must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid public key: {e}"))
}

pub fn is_metadata_file(rel: &str, metadata_prefix: &str) -> bool {
    !rel.contains('/') && rel.starts_with(metadata_prefix)
}

/// Build a deterministic manifest over `root`, skipping NREA metadata files.
pub fn build_manifest(
    root: &Path,
    metadata_prefix: &str,
    opts: &WalkOptions,
) -> Result<Manifest, String> {
    let walked = walk(root, opts)?;
    if walked.is_partial() {
        return Err(
            "refusing to build manifest from a truncated or partially unreadable walk; increase policy limits and fix unreadable files".into(),
        );
    }
    let mut files = Vec::new();
    for f in walked.files {
        if is_metadata_file(&f.rel, metadata_prefix) {
            continue;
        }
        let (sha, size) = match f.sha256 {
            Some(h) => (h, f.size),
            None => sha256_file(&f.abs)?,
        };
        validate_rel(&f.rel).map_err(|e| format!("unsafe path in manifest inventory: {e}"))?;
        files.push(FileRecord {
            path: f.rel,
            size,
            sha256: sha,
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let total_bytes = files
        .iter()
        .try_fold(0u64, |acc, f| acc.checked_add(f.size))
        .ok_or_else(|| "manifest total_bytes overflow".to_string())?;
    Ok(Manifest {
        schema_version: MANIFEST_SCHEMA_VERSION.into(),
        algorithm: "sha256".into(),
        file_count: files.len(),
        total_bytes,
        files,
    })
}

/// Deterministic bytes used both for writing and for signing.
pub fn canonical_manifest_bytes(manifest: &Manifest) -> Result<Vec<u8>, String> {
    let mut sorted = manifest.clone();
    sorted.files.sort_by(|a, b| a.path.cmp(&b.path));
    sorted.file_count = sorted.files.len();
    sorted.total_bytes = sorted
        .files
        .iter()
        .try_fold(0u64, |acc, f| acc.checked_add(f.size))
        .ok_or_else(|| "manifest total_bytes overflow".to_string())?;
    let text = serde_json::to_string_pretty(&sorted).map_err(|e| e.to_string())?;
    Ok(format!("{text}\n").into_bytes())
}

pub fn write_manifest(root: &Path, manifest: &Manifest) -> Result<(), String> {
    let bytes = canonical_manifest_bytes(manifest)?;
    write_atomic(&root.join(MANIFEST_FILE), &bytes)
}

pub fn sign_manifest(manifest: &Manifest, key: &SigningKey) -> Result<SignatureEnvelope, String> {
    let bytes = canonical_manifest_bytes(manifest)?;
    let manifest_sha256 = sha256_bytes(&bytes);
    let sig = key.sign(&bytes);
    Ok(SignatureEnvelope {
        schema_version: SIGNATURE_SCHEMA_VERSION.into(),
        algorithm: "ed25519".into(),
        public_key: hex::encode(key.verifying_key().to_bytes()),
        manifest_sha256,
        signature: hex::encode(sig.to_bytes()),
    })
}

pub fn write_signature(root: &Path, env: &SignatureEnvelope) -> Result<(), String> {
    let text = serde_json::to_string_pretty(env).map_err(|e| e.to_string())?;
    write_atomic(&root.join(SIGNATURE_FILE), format!("{text}\n").as_bytes())
}

pub fn verify_manifest_bytes(
    manifest_bytes: &[u8],
    envelope: &SignatureEnvelope,
    trusted: Option<&VerifyingKey>,
) -> Result<(), String> {
    if envelope.schema_version != SIGNATURE_SCHEMA_VERSION {
        return Err("unsupported signature schema_version".into());
    }
    if envelope.algorithm != "ed25519" {
        return Err(format!(
            "unsupported signature algorithm: {}",
            envelope.algorithm
        ));
    }
    let actual_hash = sha256_bytes(manifest_bytes);
    if actual_hash != envelope.manifest_sha256 {
        return Err("manifest_sha256 in signature envelope does not match manifest bytes".into());
    }
    let pk_bytes =
        hex::decode(&envelope.public_key).map_err(|_| "bad public key hex".to_string())?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "public key must be 32 bytes".to_string())?;
    let embedded = VerifyingKey::from_bytes(&pk_arr).map_err(|e| format!("bad public key: {e}"))?;
    if let Some(t) = trusted {
        if t.to_bytes() != embedded.to_bytes() {
            return Err(
                "signature was made with a different public key than the trusted key".into(),
            );
        }
    }
    let sig_bytes =
        hex::decode(&envelope.signature).map_err(|_| "bad signature hex".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    embedded
        .verify(manifest_bytes, &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

pub fn verify_directory(
    root: &Path,
    metadata_prefix: &str,
    public_key_spec: Option<&str>,
    require_signature: bool,
    opts: &WalkOptions,
) -> Result<VerificationReport, String> {
    let root_label = path_label(root);
    let manifest_path = root.join(MANIFEST_FILE);
    let sig_path = root.join(SIGNATURE_FILE);
    let mut issues: Vec<VerificationIssue> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut files_expected = 0usize;
    let mut files_verified = 0usize;
    let mut files_missing = 0usize;
    let mut files_modified = 0usize;
    let mut files_unexpected = 0usize;
    let mut manifest_present = false;
    let mut manifest_ok = false;
    let mut signature_present = false;
    let mut signature_ok: Option<bool> = None;
    let mut signature_trusted: Option<bool> = None;

    let walked = walk(root, opts)?;
    if walked.is_partial() {
        issues.push(VerificationIssue {
            kind: "verification_incomplete".into(),
            path: ".".into(),
            detail: "verification walk was truncated by policy limits or hit unreadable entries; result is incomplete and cannot be treated as verified".into(),
        });
        notes.push(
            "Verification walk was truncated by policy limits; result is INCOMPLETE (not verified)."
                .into(),
        );
    }

    if !manifest_path.is_file() {
        issues.push(VerificationIssue {
            kind: "manifest_invalid".into(),
            path: MANIFEST_FILE.into(),
            detail: "manifest file is missing".into(),
        });
    } else {
        manifest_present = true;
        let manifest_bytes =
            match read_regular_bounded(&manifest_path, MAX_MANIFEST_BYTES, "manifest") {
                Ok(b) => Some(b),
                Err(e) => {
                    issues.push(VerificationIssue {
                        kind: "manifest_invalid".into(),
                        path: MANIFEST_FILE.into(),
                        detail: e,
                    });
                    None
                }
            };
        if let Some(manifest_bytes) = manifest_bytes {
            if manifest_bytes.is_empty() {
                issues.push(VerificationIssue {
                    kind: "manifest_invalid".into(),
                    path: MANIFEST_FILE.into(),
                    detail: "manifest file is empty".into(),
                });
            }
            if !manifest_bytes.is_empty() {
                let parsed_manifest = std::str::from_utf8(&manifest_bytes)
                    .map_err(|_| "manifest is not valid UTF-8".to_string())
                    .and_then(|text| {
                        parse_unique_json(text).map_err(|e| format!("cannot parse manifest: {e}"))
                    })
                    .and_then(|value| {
                        serde_json::from_value::<Manifest>(value)
                            .map_err(|e| format!("cannot parse manifest: {e}"))
                    });
                match parsed_manifest {
                    Err(e) => issues.push(VerificationIssue {
                        kind: "manifest_invalid".into(),
                        path: MANIFEST_FILE.into(),
                        detail: e,
                    }),
                    Ok(manifest) => {
                        for detail in manifest_semantic_issues(&manifest) {
                            issues.push(VerificationIssue {
                                kind: "manifest_invalid".into(),
                                path: MANIFEST_FILE.into(),
                                detail,
                            });
                        }
                        let mut expected: BTreeMap<String, FileRecord> = BTreeMap::new();
                        for rec in &manifest.files {
                            expected.insert(rec.path.clone(), rec.clone());
                        }
                        files_expected = expected.len();
                        let mut present: BTreeMap<String, (u64, String)> = BTreeMap::new();
                        for f in &walked.files {
                            if is_metadata_file(&f.rel, metadata_prefix) {
                                continue;
                            }
                            let sha = match &f.sha256 {
                                Some(h) => h.clone(),
                                None => match sha256_file(&f.abs) {
                                    Ok((h, _)) => h,
                                    Err(e) => {
                                        issues.push(VerificationIssue {
                                            kind: "missing".into(),
                                            path: f.rel.clone(),
                                            detail: format!("unreadable file: {e}"),
                                        });
                                        continue;
                                    }
                                },
                            };
                            present.insert(f.rel.clone(), (f.size, sha));
                        }
                        for (path, rec) in &expected {
                            match present.get(path) {
                                None => {
                                    files_missing += 1;
                                    issues.push(VerificationIssue {
                                        kind: "missing".into(),
                                        path: path.clone(),
                                        detail: "file listed in manifest is missing from artifact"
                                            .into(),
                                    });
                                }
                                Some((size, sha)) => {
                                    if *size != rec.size || *sha != rec.sha256 {
                                        files_modified += 1;
                                        issues.push(VerificationIssue {
                                            kind: "modified".into(),
                                            path: path.clone(),
                                            detail: format!(
                                            "expected sha256 {} ({} bytes), found {} ({} bytes)",
                                            rec.sha256, rec.size, sha, size
                                        ),
                                        });
                                    } else {
                                        files_verified += 1;
                                    }
                                }
                            }
                        }
                        for path in present.keys() {
                            if !expected.contains_key(path) {
                                files_unexpected += 1;
                                issues.push(VerificationIssue {
                                    kind: "unexpected".into(),
                                    path: path.clone(),
                                    detail: "file is not listed in the manifest".into(),
                                });
                            }
                        }
                        manifest_ok = issues.iter().all(|i| i.kind != "manifest_invalid");
                        if manifest_ok {
                            // Signature verification.
                            let mut trusted_load_failed = false;
                            let trusted = match public_key_spec {
                                Some(spec) => match load_public_key(spec) {
                                    Ok(k) => Some(k),
                                    Err(e) => {
                                        trusted_load_failed = true;
                                        issues.push(VerificationIssue {
                                            kind: "signature_invalid".into(),
                                            path: SIGNATURE_FILE.into(),
                                            detail: format!("cannot load trusted public key: {e}"),
                                        });
                                        signature_trusted = Some(false);
                                        None
                                    }
                                },
                                None => None,
                            };
                            if sig_path.is_file() {
                                signature_present = true;
                                match read_regular_bounded(
                                    &sig_path,
                                    MAX_SIGNATURE_BYTES,
                                    "signature",
                                )
                                .and_then(|bytes| {
                                    let text = std::str::from_utf8(&bytes)
                                        .map_err(|_| "signature is not valid UTF-8".to_string())?;
                                    let value = parse_unique_json(text)
                                        .map_err(|e| format!("parse signature: {e}"))?;
                                    serde_json::from_value::<SignatureEnvelope>(value)
                                        .map_err(|e| format!("parse signature: {e}"))
                                }) {
                                    Err(e) => {
                                        signature_ok = Some(false);
                                        issues.push(VerificationIssue {
                                            kind: "signature_invalid".into(),
                                            path: SIGNATURE_FILE.into(),
                                            detail: e,
                                        });
                                    }
                                    Ok(env) => {
                                        let canonical = canonical_manifest_bytes(&manifest)
                                            .map_err(|e| format!("canonical manifest: {e}"))?;
                                        // Verify against the canonical manifest bytes as signed.
                                        match verify_manifest_bytes(
                                            &canonical,
                                            &env,
                                            trusted.as_ref(),
                                        ) {
                                            Ok(()) => {
                                                signature_ok = Some(true);
                                                if trusted.is_some() {
                                                    signature_trusted = Some(true);
                                                } else if !trusted_load_failed {
                                                    signature_trusted = None;
                                                    if require_signature {
                                                        issues.push(VerificationIssue {
                                                            kind: "signature_untrusted".into(),
                                                            path: SIGNATURE_FILE.into(),
                                                            detail: "policy requires a signed manifest and a trusted public key; the signature is valid only against the embedded key. Pass --public-key to establish trust.".into(),
                                                        });
                                                    } else {
                                                        notes.push("Signature is cryptographically valid against the embedded public key, but no trusted --public-key was supplied. Pass --public-key to establish trust.".into());
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                signature_ok = Some(false);
                                                issues.push(VerificationIssue {
                                                    kind: "signature_invalid".into(),
                                                    path: SIGNATURE_FILE.into(),
                                                    detail: e,
                                                });
                                            }
                                        }
                                    }
                                }
                            } else {
                                if require_signature {
                                    issues.push(VerificationIssue {
                                    kind: "unsigned".into(),
                                    path: SIGNATURE_FILE.into(),
                                    detail: "policy requires a signed manifest but no signature file was found".into(),
                                });
                                } else {
                                    notes.push("Manifest is unsigned; integrity only (no authenticity). Use protect --sign-key to sign.".into());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    issues.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    notes.sort();
    notes.dedup();
    if manifest_present && manifest_ok {
        notes.push(
            "Verified with signed-manifest schema 1.0 inventory rules: every listed path is checked, missing/modified/unexpected files fail closed, and unsupported schema versions are rejected.".into(),
        );
        notes.sort();
        notes.dedup();
    }

    let sig_failure = signature_ok == Some(false)
        || signature_trusted == Some(false)
        || (require_signature && !signature_present)
        || (require_signature && signature_trusted != Some(true))
        || issues.iter().any(|i| i.kind == "signature_invalid");
    let ok = manifest_present
        && manifest_ok
        && !walked.is_partial()
        && files_missing == 0
        && files_modified == 0
        && files_unexpected == 0
        && !sig_failure
        && issues.iter().all(|i| i.kind != "manifest_invalid");

    Ok(VerificationReport {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        tool: ToolInfo {
            name: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
        },
        generated_utc: utc_now(),
        root_label,
        manifest_present,
        manifest_ok,
        signature_present,
        signature_ok,
        signature_trusted,
        files_expected,
        files_verified,
        files_missing,
        files_modified,
        files_unexpected,
        ok,
        issues,
        notes,
    })
}

#[allow(dead_code)]
pub fn default_walk_opts() -> WalkOptions {
    WalkOptions {
        exclude_dirs: vec![".git".into()],
        ..WalkOptions::default()
    }
}

#[allow(dead_code)]
pub fn metadata_prefix_default() -> &'static str {
    METADATA_PREFIX
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_byte_total_accepts_limit_and_rejects_overflow() {
        let mut manifest = Manifest {
            schema_version: MANIFEST_SCHEMA_VERSION.into(),
            algorithm: "sha256".into(),
            file_count: 2,
            total_bytes: u64::MAX,
            files: [("first", u64::MAX - 1), ("second", 1)]
                .into_iter()
                .map(|(path, size)| FileRecord {
                    path: path.into(),
                    size,
                    sha256: "0".repeat(64),
                })
                .collect(),
        };
        let bytes = canonical_manifest_bytes(&manifest).unwrap();
        let parsed: Manifest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.total_bytes, u64::MAX);
        assert!(manifest_semantic_issues(&manifest).is_empty());
        manifest.files[1].size = 2;
        assert!(canonical_manifest_bytes(&manifest)
            .unwrap_err()
            .contains("total_bytes overflow"));
    }

    #[test]
    fn load_signing_key_rejects_unsupported_schema_and_algorithm() {
        let dir = std::env::temp_dir().join(format!(
            "nrea-key-schema-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.json");
        std::fs::write(
            &path,
            r#"{"schema_version":"9.9","algorithm":"ed25519","private_key":"00"}"#,
        )
        .unwrap();
        let err = load_signing_key(&path).unwrap_err();
        assert!(err.contains("schema_version"), "{err}");
        std::fs::write(
            &path,
            r#"{"schema_version":"1.0","algorithm":"rsa","private_key":"00"}"#,
        )
        .unwrap();
        let err = load_signing_key(&path).unwrap_err();
        assert!(err.contains("ed25519"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
