//! Signed asset distribution metadata and verification for NREA.
//!
//! NREA classifies files in a release tree by sensitivity and derives a
//! distribution channel for each asset (`public`, `authenticated`, or
//! `private`). The resulting manifest is deterministic, can be signed with
//! Ed25519 using the same key format as NREA's release manifests, and can be
//! verified locally for tamper evidence.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use nrea_core::fsutil::{
    format_utc, is_link_or_reparse, path_label, sha256_bytes, sha256_file, validate_rel, walk,
    write_atomic, WalkOptions,
};
use nrea_core::glob::any_glob;
use nrea_core::model::SignatureEnvelope;
use nrea_core::policy::Policy;
use nrea_core::METADATA_PREFIX;
use nrea_integrity::verify_manifest_bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

pub const ASSET_MANIFEST_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_SIGNATURE_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_MANIFEST_FILE: &str = "nrea-assets.json";
pub const ASSET_SIGNATURE_FILE: &str = "nrea-assets.sig.json";
pub const ASSET_ALGORITHM: &str = "sha256";
pub const ASSET_SIGNATURE_ALGORITHM: &str = "ed25519";

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 1024 * 1024;

/// Sensitivity classification for one asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEntry {
    /// Relative path with forward slashes.
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// public | internal | sensitive | proprietary | unknown
    pub sensitivity: String,
    /// public | authenticated | private
    pub distribution: String,
    pub reason: String,
}

/// Deterministic asset distribution manifest written as `nrea-assets.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetManifest {
    pub schema_version: String,
    /// Basename of the artifact root only; never an absolute path.
    pub artifact_label: String,
    /// Reproducible UTC timestamp derived from the newest included asset mtime.
    pub generated_utc: String,
    pub algorithm: String,
    pub asset_count: usize,
    pub total_bytes: u64,
    pub assets: Vec<AssetEntry>,
}

/// Ed25519 signature envelope for an asset manifest (`nrea-assets.sig.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetSignatureEnvelope {
    pub schema_version: String,
    pub algorithm: String,
    pub public_key: String,
    pub manifest_sha256: String,
    pub signature: String,
}

/// Result of verifying an asset manifest, its assets, and its signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetVerification {
    pub present: bool,
    pub valid: bool,
    pub asset_count: usize,
    pub public_assets: usize,
    pub authenticated_assets: usize,
    pub private_assets: usize,
    pub signature_present: bool,
    pub signature_ok: Option<bool>,
    pub signature_trusted: Option<bool>,
    pub issues: Vec<String>,
    pub notes: Vec<String>,
}

/// Documented sensitivity-to-distribution mapping:
/// public -> public; internal/unknown -> authenticated; sensitive/proprietary -> private.
pub fn distribution_for_sensitivity(sensitivity: &str) -> &'static str {
    match sensitivity {
        "public" => "public",
        "internal" | "unknown" => "authenticated",
        "sensitive" | "proprietary" => "private",
        _ => "private",
    }
}

/// True for NREA metadata files at the artifact root (for example `nrea-assets.json`).
pub fn is_metadata_file(rel: &str, metadata_prefix: &str) -> bool {
    !metadata_prefix.is_empty() && !rel.contains('/') && rel.starts_with(metadata_prefix)
}

/// Classify one relative asset path with the same policy rules as `nrea scan`.
pub fn classify_asset(path: &str, policy: &Policy) -> (&'static str, &'static str) {
    if any_glob(&policy.assets.sensitive_globs, path) {
        (
            "sensitive",
            "matches policy assets.sensitive_globs (developer-marked proprietary asset)",
        )
    } else if any_glob(&policy.assets.internal_globs, path) {
        ("internal", "matches policy assets.internal_globs")
    } else if any_glob(&policy.assets.public_globs, path) {
        ("public", "matches policy assets.public_globs")
    } else {
        ("unknown", "no asset classification rule matched")
    }
}

/// Build a deterministic asset distribution manifest over `root`.
///
/// The walk is bounded by the policy limits, skips NREA root metadata files,
/// sorts assets by relative path, and rejects truncated walks. `generated_utc`
/// is derived from the newest included asset modification time so identical
/// trees produce identical canonical bytes (and signatures) across runs.
pub fn build_asset_manifest(
    root: &Path,
    policy: &Policy,
    metadata_prefix: &str,
) -> Result<AssetManifest, String> {
    policy.validate()?;
    let opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: true,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let walked = walk(root, &opts)?;
    if walked.truncated {
        return Err(
            "refusing to build asset manifest from a truncated walk; increase policy limits".into(),
        );
    }
    let mut assets: Vec<AssetEntry> = Vec::new();
    let mut newest_mtime_secs = 0u64;
    for f in walked.files {
        let rel = f.rel;
        if is_metadata_file(&rel, metadata_prefix) {
            continue;
        }
        validate_rel(&rel).map_err(|e| format!("unsafe path in asset inventory: {e}"))?;
        let (sha256, size) = match f.sha256 {
            Some(h) => (h, f.size),
            None => sha256_file(&f.abs)?,
        };
        let (sensitivity, reason) = classify_asset(&rel, policy);
        let distribution = distribution_for_sensitivity(sensitivity);
        let mtime_secs = fs::symlink_metadata(&f.abs)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        newest_mtime_secs = newest_mtime_secs.max(mtime_secs);
        assets.push(AssetEntry {
            path: rel,
            size,
            sha256,
            sensitivity: sensitivity.to_string(),
            distribution: distribution.to_string(),
            reason: reason.to_string(),
        });
    }
    assets.sort_by(|a, b| a.path.cmp(&b.path));
    let total_bytes = assets.iter().map(|a| a.size).sum();
    let asset_count = assets.len();
    Ok(AssetManifest {
        schema_version: ASSET_MANIFEST_SCHEMA_VERSION.into(),
        artifact_label: path_label(root),
        generated_utc: format_utc(newest_mtime_secs),
        algorithm: ASSET_ALGORITHM.into(),
        asset_count,
        total_bytes,
        assets,
    })
}

/// Deterministic canonical bytes used both for writing and for signing.
pub fn canonical_asset_manifest_bytes(manifest: &AssetManifest) -> Result<Vec<u8>, String> {
    let mut sorted = manifest.clone();
    sorted.assets.sort_by(|a, b| a.path.cmp(&b.path));
    sorted.asset_count = sorted.assets.len();
    sorted.total_bytes = sorted.assets.iter().map(|a| a.size).sum();
    let text = serde_json::to_string_pretty(&sorted).map_err(|e| e.to_string())?;
    Ok(format!("{text}\n").into_bytes())
}

/// Write `nrea-assets.json` at the root of the artifact.
pub fn write_asset_manifest(root: &Path, manifest: &AssetManifest) -> Result<(), String> {
    write_asset_manifest_to(&root.join(ASSET_MANIFEST_FILE), manifest)
}

/// Write canonical asset manifest bytes to an explicit path.
pub fn write_asset_manifest_to(path: &Path, manifest: &AssetManifest) -> Result<(), String> {
    let bytes = canonical_asset_manifest_bytes(manifest)?;
    write_atomic(path, &bytes)
}

/// Sign the canonical asset manifest bytes with Ed25519.
pub fn sign_asset_manifest(
    manifest: &AssetManifest,
    signing_key: &SigningKey,
) -> Result<AssetSignatureEnvelope, String> {
    let bytes = canonical_asset_manifest_bytes(manifest)?;
    let manifest_sha256 = sha256_bytes(&bytes);
    let sig = signing_key.sign(&bytes);
    Ok(AssetSignatureEnvelope {
        schema_version: ASSET_SIGNATURE_SCHEMA_VERSION.into(),
        algorithm: ASSET_SIGNATURE_ALGORITHM.into(),
        public_key: hex::encode(signing_key.verifying_key().to_bytes()),
        manifest_sha256,
        signature: hex::encode(sig.to_bytes()),
    })
}

/// Write `nrea-assets.sig.json` at the root of the artifact.
pub fn write_asset_signature(root: &Path, envelope: &AssetSignatureEnvelope) -> Result<(), String> {
    write_asset_signature_to(&root.join(ASSET_SIGNATURE_FILE), envelope)
}

/// Write a signature envelope JSON file to an explicit path.
pub fn write_asset_signature_to(
    path: &Path,
    envelope: &AssetSignatureEnvelope,
) -> Result<(), String> {
    let text = serde_json::to_string_pretty(envelope).map_err(|e| e.to_string())?;
    write_atomic(path, format!("{text}\n").as_bytes())
}

fn read_regular_bounded(path: &Path, max: u64, label: &str) -> Result<Vec<u8>, String> {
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

fn is_lower_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Verify the asset manifest, listed assets, unexpected files, and signature.
///
/// `trusted_public_key` establishes authenticity. If it is `None`, a valid
/// signature is checked only against the embedded public key, so
/// `signature_trusted` stays `None` and a note is added. If `require_signature`
/// is true, a missing or invalid signature makes verification fail.
pub fn verify_asset_manifest(
    root: &Path,
    trusted_public_key: Option<&VerifyingKey>,
    require_signature: bool,
) -> Result<AssetVerification, String> {
    let manifest_path = root.join(ASSET_MANIFEST_FILE);
    let sig_path = root.join(ASSET_SIGNATURE_FILE);
    let mut issues: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut signature_present = sig_path.is_file();
    let mut signature_ok: Option<bool> = None;
    let mut signature_trusted: Option<bool> = None;

    let walk_opts = WalkOptions {
        compute_hashes: true,
        ..WalkOptions::default()
    };
    let walked = walk(root, &walk_opts)?;
    if walked.truncated {
        issues.push(
            "[verification_incomplete] .: verification walk was truncated by policy limits; result is incomplete and cannot be treated as verified".into(),
        );
        notes.push(
            "Verification walk was truncated by policy limits; result is INCOMPLETE (not verified)."
                .into(),
        );
    }

    if !manifest_path.is_file() {
        issues.push(format!(
            "[manifest_invalid] {ASSET_MANIFEST_FILE}: asset manifest file is missing"
        ));
        if require_signature && !signature_present {
            issues.push(format!(
                "[unsigned] {ASSET_SIGNATURE_FILE}: policy requires a signed asset manifest but no signature file was found"
            ));
        }
        return Ok(AssetVerification {
            present: false,
            valid: false,
            asset_count: 0,
            public_assets: 0,
            authenticated_assets: 0,
            private_assets: 0,
            signature_present,
            signature_ok,
            signature_trusted,
            issues,
            notes,
        });
    }

    let manifest_bytes =
        match read_regular_bounded(&manifest_path, MAX_MANIFEST_BYTES, "asset manifest") {
            Ok(bytes) => bytes,
            Err(e) => {
                issues.push(format!("[manifest_invalid] {ASSET_MANIFEST_FILE}: {e}"));
                return Ok(AssetVerification {
                    present: true,
                    valid: false,
                    asset_count: 0,
                    public_assets: 0,
                    authenticated_assets: 0,
                    private_assets: 0,
                    signature_present,
                    signature_ok,
                    signature_trusted,
                    issues,
                    notes,
                });
            }
        };
    if manifest_bytes.is_empty() {
        issues.push(format!(
            "[manifest_invalid] {ASSET_MANIFEST_FILE}: asset manifest file is empty"
        ));
        return Ok(AssetVerification {
            present: true,
            valid: false,
            asset_count: 0,
            public_assets: 0,
            authenticated_assets: 0,
            private_assets: 0,
            signature_present,
            signature_ok,
            signature_trusted,
            issues,
            notes,
        });
    }
    let manifest: AssetManifest = match serde_json::from_slice(&manifest_bytes) {
        Ok(m) => m,
        Err(e) => {
            issues.push(format!(
                "[manifest_invalid] {ASSET_MANIFEST_FILE}: cannot parse asset manifest: {e}"
            ));
            return Ok(AssetVerification {
                present: true,
                valid: false,
                asset_count: 0,
                public_assets: 0,
                authenticated_assets: 0,
                private_assets: 0,
                signature_present,
                signature_ok,
                signature_trusted,
                issues,
                notes,
            });
        }
    };

    if manifest.schema_version != ASSET_MANIFEST_SCHEMA_VERSION {
        issues.push(format!(
            "[manifest_invalid] {ASSET_MANIFEST_FILE}: unsupported asset manifest schema_version '{}' (expected {ASSET_MANIFEST_SCHEMA_VERSION})",
            manifest.schema_version
        ));
    }
    if manifest.algorithm != ASSET_ALGORITHM {
        issues.push(format!(
            "[manifest_invalid] {ASSET_MANIFEST_FILE}: unsupported asset manifest algorithm '{}' (expected {ASSET_ALGORITHM})",
            manifest.algorithm
        ));
    }
    if manifest.artifact_label.is_empty()
        || manifest.artifact_label == "."
        || manifest.artifact_label == ".."
        || manifest.artifact_label.contains('/')
        || manifest.artifact_label.contains('\\')
    {
        issues.push(format!(
            "[manifest_invalid] {ASSET_MANIFEST_FILE}: artifact_label must be a basename, got '{}'",
            manifest.artifact_label
        ));
    }
    if manifest.generated_utc.trim().is_empty() {
        issues.push(format!(
            "[manifest_invalid] {ASSET_MANIFEST_FILE}: generated_utc is empty"
        ));
    }
    if manifest.asset_count != manifest.assets.len() {
        issues.push(format!(
            "[manifest_invalid] {ASSET_MANIFEST_FILE}: asset_count {} does not match {} asset entries",
            manifest.asset_count,
            manifest.assets.len()
        ));
    }
    let computed_total: u64 = manifest.assets.iter().map(|a| a.size).sum();
    if manifest.total_bytes != computed_total {
        issues.push(format!(
            "[manifest_invalid] {ASSET_MANIFEST_FILE}: total_bytes {} does not match computed {}",
            manifest.total_bytes, computed_total
        ));
    }

    let mut expected: BTreeMap<String, &AssetEntry> = BTreeMap::new();
    let mut public_assets = 0usize;
    let mut authenticated_assets = 0usize;
    let mut private_assets = 0usize;
    for entry in &manifest.assets {
        if let Err(e) = validate_rel(&entry.path) {
            issues.push(format!(
                "[manifest_invalid] {}: unsafe asset path: {e}",
                entry.path
            ));
        }
        let sensitivity_ok = matches!(
            entry.sensitivity.as_str(),
            "public" | "internal" | "sensitive" | "proprietary" | "unknown"
        );
        if !sensitivity_ok {
            issues.push(format!(
                "[manifest_invalid] {}: unsupported sensitivity '{}'",
                entry.path, entry.sensitivity
            ));
        }
        let distribution_ok = matches!(
            entry.distribution.as_str(),
            "public" | "authenticated" | "private"
        );
        if !distribution_ok {
            issues.push(format!(
                "[manifest_invalid] {}: unsupported distribution '{}'",
                entry.path, entry.distribution
            ));
        } else if sensitivity_ok {
            let expected_dist = distribution_for_sensitivity(&entry.sensitivity);
            if entry.distribution != expected_dist {
                issues.push(format!(
                    "[manifest_invalid] {}: distribution '{}' does not match sensitivity '{}' (expected '{}')",
                    entry.path, entry.distribution, entry.sensitivity, expected_dist
                ));
            }
        }
        if !is_lower_sha256_hex(&entry.sha256) {
            issues.push(format!(
                "[manifest_invalid] {}: sha256 must be 64 lowercase hex characters",
                entry.path
            ));
        }
        match entry.distribution.as_str() {
            "public" => public_assets += 1,
            "authenticated" => authenticated_assets += 1,
            "private" => private_assets += 1,
            _ => {}
        }
        if expected.insert(entry.path.clone(), entry).is_some() {
            issues.push(format!(
                "[manifest_invalid] {}: duplicate asset path in manifest",
                entry.path
            ));
        }
    }
    let asset_count = manifest.assets.len();

    let mut present_files: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for f in &walked.files {
        if is_metadata_file(&f.rel, METADATA_PREFIX) {
            continue;
        }
        let sha = match &f.sha256 {
            Some(h) => h.clone(),
            None => match sha256_file(&f.abs) {
                Ok((h, _)) => h,
                Err(e) => {
                    issues.push(format!("[missing] {}: unreadable file: {e}", f.rel));
                    continue;
                }
            },
        };
        present_files.insert(f.rel.clone(), (f.size, sha));
    }

    for (path, rec) in &expected {
        match present_files.get(path) {
            None => issues.push(format!(
                "[missing] {path}: asset listed in the manifest is missing from artifact"
            )),
            Some((size, sha)) => {
                if *size != rec.size || *sha != rec.sha256 {
                    issues.push(format!(
                        "[modified] {path}: expected sha256 {} ({} bytes), found {} ({} bytes)",
                        rec.sha256, rec.size, sha, size
                    ));
                }
            }
        }
    }
    for path in present_files.keys() {
        if !expected.contains_key(path) {
            issues.push(format!(
                "[unexpected] {path}: file is not listed in the asset manifest"
            ));
        }
    }

    if sig_path.is_file() {
        signature_present = true;
        match read_regular_bounded(&sig_path, MAX_SIGNATURE_BYTES, "asset signature").and_then(
            |bytes| {
                serde_json::from_slice::<AssetSignatureEnvelope>(&bytes)
                    .map_err(|e| format!("parse signature: {e}"))
            },
        ) {
            Err(e) => {
                signature_ok = Some(false);
                issues.push(format!("[signature_invalid] {ASSET_SIGNATURE_FILE}: {e}"));
            }
            Ok(env) => {
                if env.schema_version != ASSET_SIGNATURE_SCHEMA_VERSION {
                    signature_ok = Some(false);
                    issues.push(format!(
                        "[signature_invalid] {ASSET_SIGNATURE_FILE}: unsupported signature schema_version '{}' (expected {ASSET_SIGNATURE_SCHEMA_VERSION})",
                        env.schema_version
                    ));
                } else {
                    let model_env = SignatureEnvelope {
                        schema_version: env.schema_version,
                        algorithm: env.algorithm,
                        public_key: env.public_key,
                        manifest_sha256: env.manifest_sha256,
                        signature: env.signature,
                    };
                    let canonical = canonical_asset_manifest_bytes(&manifest)?;
                    match verify_manifest_bytes(&canonical, &model_env, trusted_public_key) {
                        Ok(()) => {
                            signature_ok = Some(true);
                            if trusted_public_key.is_some() {
                                signature_trusted = Some(true);
                            } else {
                                signature_trusted = None;
                                notes.push("Signature is cryptographically valid against the embedded public key, but no trusted --public-key was supplied. Pass --public-key to establish trust.".into());
                            }
                        }
                        Err(e) => {
                            signature_ok = Some(false);
                            if trusted_public_key.is_some() {
                                signature_trusted = Some(false);
                            }
                            issues.push(format!("[signature_invalid] {ASSET_SIGNATURE_FILE}: {e}"));
                        }
                    }
                }
            }
        }
    } else if require_signature {
        issues.push(format!(
            "[unsigned] {ASSET_SIGNATURE_FILE}: policy requires a signed asset manifest but no signature file was found"
        ));
    } else {
        notes.push(
            "Asset manifest is unsigned; integrity only (no authenticity). Use `nrea assets manifest --sign-key` to sign."
                .into(),
        );
    }

    let sig_failure = signature_ok == Some(false)
        || signature_trusted == Some(false)
        || (require_signature && !signature_present)
        || (require_signature && signature_ok != Some(true));
    let valid = !walked.truncated && issues.is_empty() && !sig_failure;

    Ok(AssetVerification {
        present: true,
        valid,
        asset_count,
        public_assets,
        authenticated_assets,
        private_assets,
        signature_present,
        signature_ok,
        signature_trusted,
        issues,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrea_core::policy::Profile;
    use std::path::PathBuf;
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
                "nrea-assets-unit-{}-{}-{}",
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

    fn make_release(tag: &str) -> (TempDir, Policy) {
        let tmp = TempDir::new(tag);
        write_file(&tmp.path.join("README.txt"), "public readme\n");
        write_file(&tmp.path.join("assets/level1.dat"), "internal level data\n");
        write_file(
            &tmp.path.join("assets/private-design.dat"),
            "sensitive design data\n",
        );
        write_file(&tmp.path.join("config/prod.json"), "{\"mode\":\"prod\"}\n");
        // Root metadata files must not be included in the asset manifest.
        write_file(
            &tmp.path.join("nrea-manifest.json"),
            "{\"metadata\":true}\n",
        );
        write_file(&tmp.path.join("nrea-assets.json"), "{\"metadata\":true}\n");
        (tmp, Policy::for_profile(Profile::Standard))
    }

    #[test]
    fn distribution_mapping_is_documented_and_stable() {
        assert_eq!(distribution_for_sensitivity("public"), "public");
        assert_eq!(distribution_for_sensitivity("internal"), "authenticated");
        assert_eq!(distribution_for_sensitivity("unknown"), "authenticated");
        assert_eq!(distribution_for_sensitivity("sensitive"), "private");
        assert_eq!(distribution_for_sensitivity("proprietary"), "private");
    }

    #[test]
    fn manifest_is_deterministic_sorted_and_relative() {
        let (tmp, policy) = make_release("deterministic");
        let m1 = build_asset_manifest(&tmp.path, &policy, "nrea-").unwrap();
        let m2 = build_asset_manifest(&tmp.path, &policy, "nrea-").unwrap();
        assert_eq!(m1, m2);
        let bytes1 = canonical_asset_manifest_bytes(&m1).unwrap();
        let bytes2 = canonical_asset_manifest_bytes(&m2).unwrap();
        assert_eq!(bytes1, bytes2);

        assert_eq!(m1.schema_version, "1.0");
        assert_eq!(m1.algorithm, "sha256");
        assert_eq!(m1.asset_count, 4);
        let paths: Vec<&str> = m1.assets.iter().map(|a| a.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "README.txt",
                "assets/level1.dat",
                "assets/private-design.dat",
                "config/prod.json"
            ]
        );
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted);
        assert!(!m1.assets.iter().any(|a| a.path.starts_with("nrea-")));
        assert!(!m1.artifact_label.contains('/'));
        assert!(!m1.artifact_label.contains('\\'));
        let text = String::from_utf8(bytes1).unwrap();
        assert!(!text.contains(&tmp.path.display().to_string()));
        assert!(!text.contains("metadata"));

        let by_path: BTreeMap<&str, &AssetEntry> =
            m1.assets.iter().map(|a| (a.path.as_str(), a)).collect();
        assert_eq!(by_path["README.txt"].sensitivity, "public");
        assert_eq!(by_path["README.txt"].distribution, "public");
        assert_eq!(by_path["assets/level1.dat"].sensitivity, "internal");
        assert_eq!(by_path["assets/level1.dat"].distribution, "authenticated");
        assert_eq!(
            by_path["assets/private-design.dat"].sensitivity,
            "sensitive"
        );
        assert_eq!(by_path["assets/private-design.dat"].distribution, "private");
        assert_eq!(by_path["config/prod.json"].sensitivity, "unknown");
        assert_eq!(by_path["config/prod.json"].distribution, "authenticated");

        // Canonical bytes do not depend on input asset order.
        let mut reversed = m1.clone();
        reversed.assets.reverse();
        assert_eq!(
            canonical_asset_manifest_bytes(&reversed).unwrap(),
            canonical_asset_manifest_bytes(&m1).unwrap()
        );
    }

    #[test]
    fn bounded_walk_refuses_truncated_manifest() {
        let (tmp, mut policy) = make_release("bounded");
        policy.limits.max_files = 1;
        assert!(build_asset_manifest(&tmp.path, &policy, "nrea-").is_err());
    }

    #[test]
    fn signature_roundtrip_and_trust_semantics() {
        let (tmp, policy) = make_release("signed");
        let manifest = build_asset_manifest(&tmp.path, &policy, "nrea-").unwrap();
        write_asset_manifest(&tmp.path, &manifest).unwrap();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let env = sign_asset_manifest(&manifest, &key).unwrap();
        assert_eq!(env.schema_version, "1.0");
        assert_eq!(env.algorithm, "ed25519");
        assert_eq!(env.manifest_sha256.len(), 64);
        assert_eq!(env.signature.len(), 128);
        write_asset_signature(&tmp.path, &env).unwrap();
        assert!(tmp.path.join(ASSET_MANIFEST_FILE).is_file());
        assert!(tmp.path.join(ASSET_SIGNATURE_FILE).is_file());

        let vk = key.verifying_key();
        let trusted = verify_asset_manifest(&tmp.path, Some(&vk), true).unwrap();
        assert!(trusted.present);
        assert!(trusted.valid, "issues: {:?}", trusted.issues);
        assert_eq!(trusted.asset_count, 4);
        assert_eq!(trusted.public_assets, 1);
        assert_eq!(trusted.authenticated_assets, 2);
        assert_eq!(trusted.private_assets, 1);
        assert!(trusted.signature_present);
        assert_eq!(trusted.signature_ok, Some(true));
        assert_eq!(trusted.signature_trusted, Some(true));
        assert!(trusted.issues.is_empty());

        let untrusted = verify_asset_manifest(&tmp.path, None, true).unwrap();
        assert!(untrusted.valid);
        assert_eq!(untrusted.signature_ok, Some(true));
        assert_eq!(untrusted.signature_trusted, None);
        assert!(!untrusted.notes.is_empty());

        let other = SigningKey::from_bytes(&[9u8; 32]);
        let wrong = verify_asset_manifest(&tmp.path, Some(&other.verifying_key()), true).unwrap();
        assert!(!wrong.valid);
        assert_eq!(wrong.signature_ok, Some(false));
        assert_eq!(wrong.signature_trusted, Some(false));
        assert!(wrong
            .issues
            .iter()
            .any(|i| i.starts_with("[signature_invalid]")));
    }

    #[test]
    fn tamper_missing_and_unexpected_assets_are_detected() {
        let (tmp, policy) = make_release("tamper");
        let manifest = build_asset_manifest(&tmp.path, &policy, "nrea-").unwrap();
        write_asset_manifest(&tmp.path, &manifest).unwrap();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let env = sign_asset_manifest(&manifest, &key).unwrap();
        write_asset_signature(&tmp.path, &env).unwrap();
        let vk = key.verifying_key();

        // Modified asset.
        write_file(&tmp.path.join("assets/level1.dat"), "tampered data\n");
        let modified = verify_asset_manifest(&tmp.path, Some(&vk), true).unwrap();
        assert!(!modified.valid);
        assert!(modified
            .issues
            .iter()
            .any(|i| i.starts_with("[modified] assets/level1.dat")));
        write_file(&tmp.path.join("assets/level1.dat"), "internal level data\n");

        // Missing asset.
        fs::remove_file(tmp.path.join("README.txt")).unwrap();
        let missing = verify_asset_manifest(&tmp.path, Some(&vk), true).unwrap();
        assert!(!missing.valid);
        assert!(missing
            .issues
            .iter()
            .any(|i| i.starts_with("[missing] README.txt")));
        write_file(&tmp.path.join("README.txt"), "public readme\n");

        // Unexpected asset.
        write_file(&tmp.path.join("extra.txt"), "unexpected\n");
        let unexpected = verify_asset_manifest(&tmp.path, Some(&vk), true).unwrap();
        assert!(!unexpected.valid);
        assert!(unexpected
            .issues
            .iter()
            .any(|i| i.starts_with("[unexpected] extra.txt")));
        fs::remove_file(tmp.path.join("extra.txt")).unwrap();

        // Tampered manifest bytes break the signature.
        let manifest_path = tmp.path.join(ASSET_MANIFEST_FILE);
        let original = fs::read(&manifest_path).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
        value["generated_utc"] = serde_json::json!("2030-01-01T00:00:00Z");
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&value).unwrap(),
        )
        .unwrap();
        let tampered_manifest = verify_asset_manifest(&tmp.path, Some(&vk), true).unwrap();
        assert!(!tampered_manifest.valid);
        assert_eq!(tampered_manifest.signature_ok, Some(false));
        fs::write(&manifest_path, &original).unwrap();

        // Tampered signature bytes fail verification.
        let sig_path = tmp.path.join(ASSET_SIGNATURE_FILE);
        let original_sig = fs::read(&sig_path).unwrap();
        let mut sig_value: serde_json::Value = serde_json::from_slice(&original_sig).unwrap();
        let sig = sig_value["signature"].as_str().unwrap().to_string();
        let mut chars: Vec<char> = sig.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        let flipped: String = chars.into_iter().collect();
        sig_value["signature"] = serde_json::json!(flipped);
        fs::write(&sig_path, serde_json::to_string_pretty(&sig_value).unwrap()).unwrap();
        let tampered_sig = verify_asset_manifest(&tmp.path, Some(&vk), true).unwrap();
        assert!(!tampered_sig.valid);
        assert_eq!(tampered_sig.signature_ok, Some(false));
        fs::write(&sig_path, &original_sig).unwrap();

        // Restored artifact verifies again.
        let restored = verify_asset_manifest(&tmp.path, Some(&vk), true).unwrap();
        assert!(restored.valid, "issues: {:?}", restored.issues);
    }

    #[test]
    fn require_signature_and_malformed_signature_fail_closed() {
        let (tmp, policy) = make_release("unsigned");
        let manifest = build_asset_manifest(&tmp.path, &policy, "nrea-").unwrap();
        write_asset_manifest(&tmp.path, &manifest).unwrap();

        let optional = verify_asset_manifest(&tmp.path, None, false).unwrap();
        assert!(optional.valid);
        assert!(!optional.signature_present);
        assert_eq!(optional.signature_ok, None);
        assert!(!optional.notes.is_empty());

        let required = verify_asset_manifest(&tmp.path, None, true).unwrap();
        assert!(!required.valid);
        assert!(!required.signature_present);
        assert!(required.issues.iter().any(|i| i.starts_with("[unsigned]")));

        fs::write(tmp.path.join(ASSET_SIGNATURE_FILE), b"not-json").unwrap();
        let malformed = verify_asset_manifest(&tmp.path, None, false).unwrap();
        assert!(!malformed.valid);
        assert_eq!(malformed.signature_ok, Some(false));
        assert!(malformed
            .issues
            .iter()
            .any(|i| i.starts_with("[signature_invalid]")));
    }
}
