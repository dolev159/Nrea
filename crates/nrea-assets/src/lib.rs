//! Signed asset distribution metadata and verification for NREA.
//!
//! NREA classifies files in a release tree by sensitivity and derives a
//! distribution channel for each asset (`public`, `authenticated`, or
//! `private`). The resulting manifest is deterministic, can be signed with
//! Ed25519 using the same key format as NREA's release manifests, and can be
//! verified locally for tamper evidence.

use aes_gcm::aead::{Aead, Generate, Key, KeyInit, Nonce as AeadNonce, Payload};
use aes_gcm::Aes256Gcm;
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
use std::io::{Read, Write};
use std::path::Path;
use std::time::UNIX_EPOCH;

pub const ASSET_MANIFEST_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_SIGNATURE_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_ENCRYPTION_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_KEY_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_ENCRYPTION_MAGIC: &str = "nrea-asset-encrypted";
pub const ASSET_ENCRYPTION_ALGORITHM: &str = "aes-256-gcm";
pub const ASSET_MANIFEST_FILE: &str = "nrea-assets.json";
pub const ASSET_SIGNATURE_FILE: &str = "nrea-assets.sig.json";
pub const ASSET_ALGORITHM: &str = "sha256";
pub const ASSET_SIGNATURE_ALGORITHM: &str = "ed25519";

/// Size of an AES-256-GCM symmetric key.
pub const ASSET_KEY_BYTES: usize = 32;
/// Size of an AES-GCM nonce (96 bits).
pub const ASSET_NONCE_BYTES: usize = 12;
/// Size of an AES-GCM authentication tag (128 bits).
pub const ASSET_TAG_BYTES: usize = 16;
/// Whole-file encryption cap: 256 MiB of plaintext per asset.
///
/// The encrypted envelope is JSON with hex-encoded ciphertext, so both the
/// plaintext and the envelope are held in memory for the bounded whole-file
/// workflow. Larger assets should be split or encrypted with a streaming tool.
pub const MAX_ASSET_ENCRYPT_BYTES: u64 = 256 * 1024 * 1024;

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 1024 * 1024;
const MAX_ASSET_KEY_BYTES: u64 = 1024 * 1024;
// Hex ciphertext doubles the plaintext size; add headroom for JSON fields.
const MAX_ENCRYPTED_ASSET_BYTES: u64 =
    2 * MAX_ASSET_ENCRYPT_BYTES + 2 * ASSET_TAG_BYTES as u64 + 1024 * 1024;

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

/// Versioned JSON envelope for an asset encrypted at rest with AES-256-GCM.
///
/// The envelope is not secret key material; it contains the random 96-bit
/// nonce, the hex-encoded ciphertext (with the 16-byte GCM tag appended), and
/// the SHA-256 of the associated data for diagnostics. Authenticity and
/// integrity come from the GCM tag, not from the JSON fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedAssetEnvelope {
    /// Must equal [`ASSET_ENCRYPTION_MAGIC`].
    pub magic: String,
    pub schema_version: String,
    /// Must equal `aes-256-gcm`.
    pub algorithm: String,
    /// 12-byte nonce as 24 hex characters.
    pub nonce: String,
    /// SHA-256 of the associated data supplied at encryption time.
    pub aad_sha256: String,
    /// Hex-encoded ciphertext with the 16-byte GCM authentication tag appended.
    pub ciphertext: String,
}

/// Metadata returned after encrypting a file at rest (never contains the key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptFileOutcome {
    pub algorithm: String,
    pub plaintext_bytes: u64,
    pub plaintext_sha256: String,
    pub envelope_bytes: u64,
    pub nonce: String,
    pub aad_sha256: String,
}

/// Metadata returned after decrypting a file (never contains the key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptFileOutcome {
    pub algorithm: String,
    pub envelope_bytes: u64,
    pub plaintext_bytes: u64,
    pub plaintext_sha256: String,
    pub aad_sha256: String,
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

/// Generate a fresh random 256-bit AES-GCM key using the OS CSPRNG.
pub fn generate_asset_key() -> [u8; ASSET_KEY_BYTES] {
    let generated = Key::<Aes256Gcm>::generate();
    let mut key = [0u8; ASSET_KEY_BYTES];
    key.copy_from_slice(generated.as_slice());
    key
}

/// Write a symmetric asset encryption key as a JSON key file.
///
/// The key file is created exclusively with `create_new` (O_EXCL semantics)
/// and private permissions (0600 on Unix), so an existing path is never
/// overwritten even under a local race. The key is never logged.
pub fn save_asset_key(path: &Path, key: &[u8; ASSET_KEY_BYTES]) -> Result<(), String> {
    let body = serde_json::json!({
        "schema_version": ASSET_KEY_SCHEMA_VERSION,
        "algorithm": ASSET_ENCRYPTION_ALGORITHM,
        "key": hex::encode(key),
        "warning": "Symmetric asset encryption key (AES-256-GCM). Keep it secret, keep it server-side or offline, and never commit or ship it."
    });
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(&body).map_err(|e| e.to_string())?
    );
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = match opts.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(format!(
                "refusing to overwrite existing key file: {}",
                path.display()
            ));
        }
        Err(e) => return Err(format!("create key file {}: {e}", path.display())),
    };
    if let Err(e) = file
        .write_all(text.as_bytes())
        .and_then(|_| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(format!("write key file {}: {e}", path.display()));
    }
    Ok(())
}

/// Load a 256-bit symmetric asset encryption key from a JSON key file.
///
/// Error messages never include the key material.
pub fn load_asset_key(path: &Path) -> Result<[u8; ASSET_KEY_BYTES], String> {
    let bytes = read_regular_bounded(path, MAX_ASSET_KEY_BYTES, "asset key file")?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("asset key file {} is not valid UTF-8", path.display()))?;
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| format!("parse asset key {}: {e}", path.display()))?;
    let version = value
        .get("schema_version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            format!(
                "asset key file {} has no schema_version field",
                path.display()
            )
        })?;
    if version != ASSET_KEY_SCHEMA_VERSION {
        return Err(format!(
            "unsupported asset key schema_version '{version}' (expected {ASSET_KEY_SCHEMA_VERSION})"
        ));
    }
    let algorithm = value
        .get("algorithm")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("asset key file {} has no algorithm field", path.display()))?;
    if algorithm != ASSET_ENCRYPTION_ALGORITHM {
        return Err(format!(
            "unsupported asset key algorithm '{algorithm}' (expected {ASSET_ENCRYPTION_ALGORITHM})"
        ));
    }
    let key_hex = value
        .get("key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("asset key file {} has no key field", path.display()))?
        .trim();
    if key_hex.len() != 2 * ASSET_KEY_BYTES || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "asset key must be {} hex characters ({ASSET_KEY_BYTES} bytes)",
            2 * ASSET_KEY_BYTES
        ));
    }
    let decoded = hex::decode(key_hex).map_err(|_| "asset key is not valid hex".to_string())?;
    let key: [u8; ASSET_KEY_BYTES] = decoded
        .try_into()
        .map_err(|_| format!("asset key must be {ASSET_KEY_BYTES} bytes"))?;
    Ok(key)
}

/// Encrypt in-memory bytes with AES-256-GCM and a fresh random 96-bit nonce.
///
/// `aad` is authenticated but not encrypted; decryption must supply the same
/// `aad`. Returns a versioned JSON envelope.
pub fn encrypt_bytes(
    plaintext: &[u8],
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<EncryptedAssetEnvelope, String> {
    if plaintext.len() as u64 > MAX_ASSET_ENCRYPT_BYTES {
        return Err(format!(
            "input asset exceeds encryption size limit ({MAX_ASSET_ENCRYPT_BYTES} bytes)"
        ));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| "invalid asset key length (expected 32 bytes)".to_string())?;
    let nonce = AeadNonce::<Aes256Gcm>::generate();
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "encryption failed: AES-256-GCM rejected the input".to_string())?;
    Ok(EncryptedAssetEnvelope {
        magic: ASSET_ENCRYPTION_MAGIC.into(),
        schema_version: ASSET_ENCRYPTION_SCHEMA_VERSION.into(),
        algorithm: ASSET_ENCRYPTION_ALGORITHM.into(),
        nonce: hex::encode(nonce.as_slice()),
        aad_sha256: sha256_bytes(aad),
        ciphertext: hex::encode(&ciphertext),
    })
}

/// Decrypt an in-memory envelope with AES-256-GCM and verify its tag.
///
/// Any wrong key, wrong associated data, or modified nonce/ciphertext/tag
/// fails closed with an `authentication failed` error.
pub fn decrypt_envelope(
    envelope: &EncryptedAssetEnvelope,
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    if envelope.magic != ASSET_ENCRYPTION_MAGIC {
        return Err(format!(
            "invalid encrypted asset: magic must be '{ASSET_ENCRYPTION_MAGIC}'"
        ));
    }
    if envelope.schema_version != ASSET_ENCRYPTION_SCHEMA_VERSION {
        return Err(format!(
            "invalid encrypted asset: unsupported schema_version '{}' (expected {ASSET_ENCRYPTION_SCHEMA_VERSION})",
            envelope.schema_version
        ));
    }
    if envelope.algorithm != ASSET_ENCRYPTION_ALGORITHM {
        return Err(format!(
            "invalid encrypted asset: unsupported algorithm '{}' (expected {ASSET_ENCRYPTION_ALGORITHM})",
            envelope.algorithm
        ));
    }
    let nonce_bytes = hex::decode(&envelope.nonce)
        .map_err(|_| "invalid encrypted asset: nonce is not valid hex".to_string())?;
    let nonce_array: [u8; ASSET_NONCE_BYTES] = nonce_bytes.try_into().map_err(|_| {
        format!(
            "invalid encrypted asset: nonce must be {ASSET_NONCE_BYTES} bytes ({} hex characters)",
            2 * ASSET_NONCE_BYTES
        )
    })?;
    let ciphertext = hex::decode(&envelope.ciphertext)
        .map_err(|_| "invalid encrypted asset: ciphertext is not valid hex".to_string())?;
    if ciphertext.len() < ASSET_TAG_BYTES {
        return Err(format!(
            "invalid encrypted asset: ciphertext is shorter than the {ASSET_TAG_BYTES}-byte authentication tag"
        ));
    }
    if ciphertext.len() as u64 > MAX_ASSET_ENCRYPT_BYTES + ASSET_TAG_BYTES as u64 {
        return Err(format!(
            "invalid encrypted asset: ciphertext exceeds size limit ({MAX_ASSET_ENCRYPT_BYTES} plaintext bytes)"
        ));
    }
    let aad_sha256 = sha256_bytes(aad);
    if envelope.aad_sha256 != aad_sha256 {
        return Err(
            "authentication failed: AAD does not match the AAD digest recorded in the encrypted asset envelope"
                .into(),
        );
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| "invalid asset key length (expected 32 bytes)".to_string())?;
    let nonce: AeadNonce<Aes256Gcm> = nonce_array.into();
    cipher
        .decrypt(&nonce, Payload { msg: &ciphertext, aad })
        .map_err(|_| {
            "authentication failed: wrong key, wrong AAD, or tampered ciphertext (AES-256-GCM tag verification failed)"
                .to_string()
        })
}

/// Parse an encrypted asset JSON envelope and decrypt it.
pub fn decrypt_bytes(
    envelope_json: &[u8],
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let envelope: EncryptedAssetEnvelope = serde_json::from_slice(envelope_json)
        .map_err(|e| format!("invalid encrypted asset: cannot parse envelope JSON: {e}"))?;
    decrypt_envelope(&envelope, key, aad)
}

fn ensure_new_output_path(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(format!(
            "refusing to overwrite existing output file: {}",
            path.display()
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat output {}: {e}", path.display())),
    }
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(format!(
                "refusing to overwrite existing output file: {}",
                path.display()
            ))
        }
        Err(e) => return Err(format!("create {}: {e}", path.display())),
    };
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(format!("write {}: {e}", path.display()));
    }
    Ok(())
}

/// Encrypt a file at rest into a versioned JSON envelope.
///
/// The output path must not exist (existing files are never overwritten) and
/// must differ from the input. Plaintext is capped at
/// [`MAX_ASSET_ENCRYPT_BYTES`]; the whole file is held in memory.
pub fn encrypt_file(
    input: &Path,
    output: &Path,
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<EncryptFileOutcome, String> {
    if input == output {
        return Err("input and output must be different files".into());
    }
    ensure_new_output_path(output)?;
    let plaintext = read_regular_bounded(input, MAX_ASSET_ENCRYPT_BYTES, "input asset")?;
    let envelope = encrypt_bytes(&plaintext, key, aad)?;
    let mut json = serde_json::to_string_pretty(&envelope)
        .map_err(|e| format!("serialize encrypted asset: {e}"))?;
    json.push('\n');
    write_new_private_file(output, json.as_bytes())?;
    Ok(EncryptFileOutcome {
        algorithm: envelope.algorithm,
        plaintext_bytes: plaintext.len() as u64,
        plaintext_sha256: sha256_bytes(&plaintext),
        envelope_bytes: json.len() as u64,
        nonce: envelope.nonce,
        aad_sha256: envelope.aad_sha256,
    })
}

/// Decrypt a file produced by [`encrypt_file`] into a new plaintext file.
///
/// The output path must not exist and must differ from the input. On any
/// authentication or format failure no output file is created.
pub fn decrypt_file(
    input: &Path,
    output: &Path,
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<DecryptFileOutcome, String> {
    if input == output {
        return Err("input and output must be different files".into());
    }
    ensure_new_output_path(output)?;
    let envelope_bytes = read_regular_bounded(input, MAX_ENCRYPTED_ASSET_BYTES, "encrypted asset")?;
    let envelope: EncryptedAssetEnvelope = serde_json::from_slice(&envelope_bytes)
        .map_err(|e| format!("invalid encrypted asset: cannot parse envelope JSON: {e}"))?;
    let plaintext = decrypt_envelope(&envelope, key, aad)?;
    write_new_private_file(output, &plaintext)?;
    Ok(DecryptFileOutcome {
        algorithm: envelope.algorithm,
        envelope_bytes: envelope_bytes.len() as u64,
        plaintext_bytes: plaintext.len() as u64,
        plaintext_sha256: sha256_bytes(&plaintext),
        aad_sha256: envelope.aad_sha256,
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

    #[test]
    fn aes_gcm_encrypt_decrypt_roundtrip_and_envelope_shape() {
        let key = [0x42u8; ASSET_KEY_BYTES];
        let plaintext = b"private design data that must not appear in ciphertext\n";
        let aad = b"assets/private-design.dat";
        let env = encrypt_bytes(plaintext, &key, aad).unwrap();
        assert_eq!(env.magic, ASSET_ENCRYPTION_MAGIC);
        assert_eq!(env.schema_version, "1.0");
        assert_eq!(env.algorithm, "aes-256-gcm");
        assert_eq!(env.nonce.len(), 2 * ASSET_NONCE_BYTES);
        assert!(env.nonce.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(env.aad_sha256, sha256_bytes(aad));
        let ciphertext = hex::decode(&env.ciphertext).unwrap();
        assert_eq!(ciphertext.len(), plaintext.len() + ASSET_TAG_BYTES);
        let json = serde_json::to_string(&env).unwrap();
        assert!(!json.contains("private design data"));
        let decrypted = decrypt_envelope(&env, &key, aad).unwrap();
        assert_eq!(decrypted, plaintext);

        // A fresh nonce is generated for each encryption.
        let env2 = encrypt_bytes(plaintext, &key, aad).unwrap();
        assert_ne!(env.nonce, env2.nonce);
        assert_ne!(env.ciphertext, env2.ciphertext);

        // Empty plaintext roundtrips (tag only).
        let empty = encrypt_bytes(b"", &key, b"").unwrap();
        assert_eq!(decrypt_envelope(&empty, &key, b"").unwrap(), b"");
    }

    #[test]
    fn aes_gcm_tamper_wrong_key_and_wrong_aad_fail() {
        let key = [0x11u8; ASSET_KEY_BYTES];
        let other_key = [0x22u8; ASSET_KEY_BYTES];
        let env = encrypt_bytes(b"secret payload", &key, b"aad").unwrap();

        let wrong_key = decrypt_envelope(&env, &other_key, b"aad").unwrap_err();
        assert!(
            wrong_key.starts_with("authentication failed"),
            "{wrong_key}"
        );

        let wrong_aad = decrypt_envelope(&env, &key, b"other").unwrap_err();
        assert!(
            wrong_aad.starts_with("authentication failed"),
            "{wrong_aad}"
        );

        // Flip one hex nibble in the ciphertext body.
        let mut tampered = env.clone();
        let mut chars: Vec<char> = tampered.ciphertext.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        tampered.ciphertext = chars.into_iter().collect();
        let tampered_err = decrypt_envelope(&tampered, &key, b"aad").unwrap_err();
        assert!(
            tampered_err.starts_with("authentication failed"),
            "{tampered_err}"
        );

        // Flip the last nibble (inside the GCM tag).
        let mut tag_tampered = env.clone();
        let mut chars: Vec<char> = tag_tampered.ciphertext.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        tag_tampered.ciphertext = chars.into_iter().collect();
        let tag_err = decrypt_envelope(&tag_tampered, &key, b"aad").unwrap_err();
        assert!(tag_err.starts_with("authentication failed"), "{tag_err}");

        // Flip a nonce nibble.
        let mut nonce_tampered = env.clone();
        let mut chars: Vec<char> = nonce_tampered.nonce.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        nonce_tampered.nonce = chars.into_iter().collect();
        let nonce_err = decrypt_envelope(&nonce_tampered, &key, b"aad").unwrap_err();
        assert!(
            nonce_err.starts_with("authentication failed"),
            "{nonce_err}"
        );
    }

    #[test]
    fn aes_gcm_malformed_envelopes_fail_closed() {
        let key = [0x33u8; ASSET_KEY_BYTES];
        let env = encrypt_bytes(b"payload", &key, b"").unwrap();

        let mut wrong_magic = env.clone();
        wrong_magic.magic = "nrea-asset".into();
        assert!(decrypt_envelope(&wrong_magic, &key, b"")
            .unwrap_err()
            .starts_with("invalid encrypted asset"));

        let mut wrong_schema = env.clone();
        wrong_schema.schema_version = "2.0".into();
        assert!(decrypt_envelope(&wrong_schema, &key, b"")
            .unwrap_err()
            .starts_with("invalid encrypted asset"));

        let mut wrong_alg = env.clone();
        wrong_alg.algorithm = "aes-128-gcm".into();
        assert!(decrypt_envelope(&wrong_alg, &key, b"")
            .unwrap_err()
            .starts_with("invalid encrypted asset"));

        let mut bad_nonce = env.clone();
        bad_nonce.nonce = "zz".into();
        assert!(decrypt_envelope(&bad_nonce, &key, b"")
            .unwrap_err()
            .starts_with("invalid encrypted asset"));

        let mut short_nonce = env.clone();
        short_nonce.nonce = "00112233".into();
        assert!(decrypt_envelope(&short_nonce, &key, b"")
            .unwrap_err()
            .starts_with("invalid encrypted asset"));

        let mut bad_hex = env.clone();
        bad_hex.ciphertext = "not-hex".into();
        assert!(decrypt_envelope(&bad_hex, &key, b"")
            .unwrap_err()
            .starts_with("invalid encrypted asset"));

        let mut too_short = env.clone();
        too_short.ciphertext = "00112233".into();
        assert!(decrypt_envelope(&too_short, &key, b"")
            .unwrap_err()
            .starts_with("invalid encrypted asset"));

        assert!(decrypt_bytes(b"not-json", &key, b"")
            .unwrap_err()
            .starts_with("invalid encrypted asset"));
    }

    #[test]
    fn asset_key_file_roundtrip_refuses_overwrite_and_rejects_bad_keys() {
        let tmp = TempDir::new("keyfile");
        let key = generate_asset_key();
        let other = generate_asset_key();
        assert_ne!(key, other);
        let key_path = tmp.path.join("asset-encryption.key");
        save_asset_key(&key_path, &key).unwrap();
        let loaded = load_asset_key(&key_path).unwrap();
        assert_eq!(loaded, key);

        let text = fs::read_to_string(&key_path).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["schema_version"], "1.0");
        assert_eq!(value["algorithm"], "aes-256-gcm");
        assert_eq!(value["key"].as_str().unwrap().len(), 64);
        assert!(value["warning"].as_str().unwrap().contains("never commit"));

        // Existing key file is never overwritten.
        let err = save_asset_key(&key_path, &other).unwrap_err();
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert_eq!(load_asset_key(&key_path).unwrap(), key);

        // Wrong algorithm, short key, non-hex key, and missing key fail closed
        // without echoing key material.
        let cases = [
            (
                "wrong-alg.key",
                r#"{"schema_version":"1.0","algorithm":"ed25519","key":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
            ),
            (
                "short.key",
                r#"{"schema_version":"1.0","algorithm":"aes-256-gcm","key":"0011"}"#,
            ),
            (
                "nonhex.key",
                r#"{"schema_version":"1.0","algorithm":"aes-256-gcm","key":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}"#,
            ),
            (
                "missing.key",
                r#"{"schema_version":"1.0","algorithm":"aes-256-gcm"}"#,
            ),
            (
                "no-version.key",
                r#"{"algorithm":"aes-256-gcm","key":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
            ),
            (
                "wrong-version.key",
                r#"{"schema_version":"2.0","algorithm":"aes-256-gcm","key":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
            ),
        ];
        for (name, body) in cases {
            let path = tmp.path.join(name);
            write_file(&path, body);
            assert!(
                load_asset_key(&path).is_err(),
                "expected failure for {name}"
            );
        }
    }

    #[test]
    fn encrypt_decrypt_file_roundtrip_and_refuses_overwrite() {
        let tmp = TempDir::new("encryptfile");
        let key = generate_asset_key();
        let input = tmp.path.join("private-design.dat");
        let bytes: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        fs::write(&input, &bytes).unwrap();
        let enc = tmp.path.join("private-design.dat.enc");
        let out = encrypt_file(&input, &enc, &key, b"asset-aad").unwrap();
        assert_eq!(out.algorithm, "aes-256-gcm");
        assert_eq!(out.plaintext_bytes, bytes.len() as u64);
        assert_eq!(out.plaintext_sha256, sha256_bytes(&bytes));
        assert_eq!(out.aad_sha256, sha256_bytes(b"asset-aad"));
        assert_eq!(out.nonce.len(), 24);
        assert!(enc.is_file());
        let enc_text = fs::read_to_string(&enc).unwrap();
        assert!(enc_text.contains(ASSET_ENCRYPTION_MAGIC));
        assert!(enc_text.contains("aes-256-gcm"));

        // Refuses to overwrite existing output.
        let overwrite = encrypt_file(&input, &enc, &key, b"asset-aad").unwrap_err();
        assert!(overwrite.contains("refusing to overwrite"), "{overwrite}");
        // Refuses same input/output path.
        let same = encrypt_file(&input, &input, &key, b"asset-aad").unwrap_err();
        assert!(same.contains("different files"), "{same}");

        // Decrypt roundtrip is byte-identical.
        let dec = tmp.path.join("decrypted.dat");
        let dec_out = decrypt_file(&enc, &dec, &key, b"asset-aad").unwrap();
        assert_eq!(dec_out.plaintext_sha256, sha256_bytes(&bytes));
        assert_eq!(dec_out.plaintext_bytes, bytes.len() as u64);
        assert_eq!(fs::read(&dec).unwrap(), bytes);
        assert!(decrypt_file(&enc, &dec, &key, b"asset-aad")
            .unwrap_err()
            .contains("refusing to overwrite"));

        // Wrong key and wrong AAD fail without creating output.
        let bad_out = tmp.path.join("bad.dat");
        let err = decrypt_file(&enc, &bad_out, &[9u8; ASSET_KEY_BYTES], b"asset-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!bad_out.exists());
        let err = decrypt_file(&enc, &bad_out, &key, b"other-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!bad_out.exists());
    }
}
