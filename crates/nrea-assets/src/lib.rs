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
    format_utc, is_link_or_reparse, normalize_rel, path_label, reject_link_components,
    sha256_bytes, sha256_file, validate_rel, walk, write_atomic, WalkOptions,
};
use nrea_core::glob::any_glob;
use nrea_core::json::{parse_unique_json, parse_unique_json_bytes};
use nrea_core::model::SignatureEnvelope;
use nrea_core::policy::Policy;
use nrea_integrity::verify_manifest_bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::Path;
use std::time::UNIX_EPOCH;

pub const ASSET_MANIFEST_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_SIGNATURE_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_ENCRYPTION_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_STREAM_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_KEY_SCHEMA_VERSION: &str = "1.0";
pub const ASSET_ENCRYPTION_MAGIC: &str = "nrea-asset-encrypted";
pub const ASSET_STREAM_MAGIC: &str = "nrea-asset-encrypted-stream";
pub const ASSET_ENCRYPTION_ALGORITHM: &str = "aes-256-gcm";
pub const ASSET_MANIFEST_FILE: &str = "nrea-assets.json";
pub const ASSET_SIGNATURE_FILE: &str = "nrea-assets.sig.json";
pub const ASSET_ALGORITHM: &str = "sha256";
pub const ASSET_SIGNATURE_ALGORITHM: &str = "ed25519";

/// Size of an AES-256-GCM symmetric key.
pub const ASSET_KEY_BYTES: usize = 32;
/// Number of SHA-256 prefix bytes used for a public key identifier.
pub const ASSET_KEY_ID_BYTES: usize = 8;
/// Length of a key identifier in lowercase hex characters.
pub const ASSET_KEY_ID_HEX_LEN: usize = 2 * ASSET_KEY_ID_BYTES;
/// Maximum number of key files loaded from a keyring directory.
pub const MAX_KEYRING_KEYS: usize = 64;
/// Size of an AES-GCM nonce (96 bits).
pub const ASSET_NONCE_BYTES: usize = 12;
/// Size of an AES-GCM authentication tag (128 bits).
pub const ASSET_TAG_BYTES: usize = 16;
/// Fixed plaintext chunk size for the chunked streaming format (1 MiB).
///
/// Each chunk is authenticated independently with AES-256-GCM and bound to
/// its index, final-chunk flag, stream header, and user AAD.
pub const ASSET_STREAM_CHUNK_SIZE: usize = 1024 * 1024;
/// Whole-file legacy JSON envelope cap: 256 MiB of plaintext per in-memory
/// `encrypt_bytes` call.
///
/// The legacy encrypted envelope is JSON with hex-encoded ciphertext, so both
/// the plaintext and the envelope are held in memory. File encryption uses the
/// chunked streaming format by default, which is not subject to this cap and
/// keeps memory proportional to one chunk.
pub const MAX_ASSET_ENCRYPT_BYTES: u64 = 256 * 1024 * 1024;

const STREAM_MAGIC_LINE: &str = "nrea-asset-encrypted-stream\n";
const STREAM_CHUNK_AAD_DOMAIN: &[u8] = b"nrea-asset-encrypted-stream/v1/chunk";
const MAX_STREAM_HEADER_BYTES: usize = 64 * 1024;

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

/// Header line of the versioned chunked streaming encrypted asset format.
///
/// The header is written as one compact JSON line immediately after the magic
/// line. Its exact bytes are hashed into the GCM associated data of every
/// chunk, so changing any header field (including `plaintext_bytes`,
/// `chunk_count`, `chunk_size`, `algorithm`, or `aad_sha256`) breaks
/// authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedAssetStreamHeader {
    /// Must equal [`ASSET_STREAM_MAGIC`].
    pub magic: String,
    /// Must equal [`ASSET_STREAM_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Must equal [`ASSET_ENCRYPTION_ALGORITHM`].
    pub algorithm: String,
    /// Optional public key identifier (16 lowercase hex characters) derived
    /// from the encryption key with [`asset_key_id`]. It is authenticated
    /// because the exact header line bytes are hashed into every chunk's GCM
    /// associated data. Streams written before key IDs were introduced omit
    /// this field and still decrypt with the matching key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Random 128-bit stream identifier (32 hex characters) generated per
    /// encryption. It is covered by the header hash in every chunk's AAD, so
    /// chunk records from independently encrypted streams cannot be spliced
    /// together even when plaintext length and user AAD match.
    pub stream_id: String,
    /// Must equal [`ASSET_STREAM_CHUNK_SIZE`] (1 MiB) in schema version `1.0`.
    pub chunk_size: u64,
    /// Number of chunk records in the file. At least 1: an empty plaintext is
    /// encoded as one final empty chunk (nonce plus GCM tag only).
    pub chunk_count: u64,
    /// Total plaintext length in bytes.
    pub plaintext_bytes: u64,
    /// SHA-256 of the user AAD supplied at encryption time.
    pub aad_sha256: String,
}

/// Metadata returned after encrypting a file at rest (never contains the key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptFileOutcome {
    pub algorithm: String,
    /// `"stream"` for the chunked streaming format (or `"envelope"` for a
    /// legacy whole-file envelope, if one is produced by another API).
    pub format: String,
    /// Public key identifier derived from the key used (not secret).
    pub key_id: String,
    pub plaintext_bytes: u64,
    pub plaintext_sha256: String,
    pub envelope_bytes: u64,
    /// Number of authenticated chunks written.
    pub chunks: u64,
    /// Nonce of a legacy single-message JSON envelope; `None` for streaming
    /// format, where every chunk record stores its own random 96-bit nonce.
    pub nonce: Option<String>,
    pub aad_sha256: String,
}

/// Metadata returned after decrypting a file (never contains the key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptFileOutcome {
    pub algorithm: String,
    /// `"stream"` for the chunked streaming format or `"envelope"` for the
    /// legacy whole-file JSON envelope.
    pub format: String,
    /// Public key identifier derived from the key that decrypted the asset
    /// (not secret).
    pub key_id: String,
    pub envelope_bytes: u64,
    pub plaintext_bytes: u64,
    pub plaintext_sha256: String,
    /// Number of authenticated chunks (legacy single-message envelope = 1).
    pub chunks: u64,
    pub aad_sha256: String,
}

/// Metadata returned after re-encrypting an asset under a new key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateFileOutcome {
    pub algorithm: String,
    /// Output format; rotation always writes the chunked streaming format.
    pub format: String,
    /// Format of the input: `"stream"` or `"envelope"`.
    pub input_format: String,
    /// Public key identifier derived from the old key (not secret).
    pub old_key_id: String,
    /// Public key identifier derived from the new key (not secret); this is
    /// recorded in the new stream header.
    pub new_key_id: String,
    pub plaintext_bytes: u64,
    pub plaintext_sha256: String,
    pub envelope_bytes: u64,
    pub chunks: u64,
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
    if walked.is_partial() {
        return Err(
            "refusing to build asset manifest from a truncated or partially unreadable walk; increase policy limits and fix unreadable files".into(),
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
    let total_bytes = assets
        .iter()
        .try_fold(0u64, |acc, a| acc.checked_add(a.size))
        .ok_or_else(|| "asset manifest total_bytes overflow".to_string())?;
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
    sorted.total_bytes = sorted
        .assets
        .iter()
        .try_fold(0u64, |acc, a| acc.checked_add(a.size))
        .ok_or_else(|| "asset manifest total_bytes overflow".to_string())?;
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

fn is_lower_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_lower_key_id_hex(value: &str) -> bool {
    value.len() == ASSET_KEY_ID_HEX_LEN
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
    verify_asset_manifest_with_policy(
        root,
        trusted_public_key,
        require_signature,
        &Policy::default(),
    )
}

/// Verify an asset manifest using the same walk limits and excluded directories
/// that `build_asset_manifest` used for the supplied policy.
pub fn verify_asset_manifest_with_policy(
    root: &Path,
    trusted_public_key: Option<&VerifyingKey>,
    require_signature: bool,
    policy: &Policy,
) -> Result<AssetVerification, String> {
    policy.validate()?;
    let manifest_path = root.join(ASSET_MANIFEST_FILE);
    let sig_path = root.join(ASSET_SIGNATURE_FILE);
    let mut issues: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut signature_present = sig_path.is_file();
    let mut signature_ok: Option<bool> = None;
    let mut signature_trusted: Option<bool> = None;

    let walk_opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: true,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let walked = walk(root, &walk_opts)?;
    if walked.is_partial() {
        issues.push(
            "[verification_incomplete] .: verification walk was truncated by policy limits or hit unreadable entries; result is incomplete and cannot be treated as verified".into(),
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
    let manifest: AssetManifest = match parse_unique_json_bytes(&manifest_bytes)
        .map_err(|e| format!("cannot parse asset manifest: {e}"))
    {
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
    match manifest
        .assets
        .iter()
        .try_fold(0u64, |acc, a| acc.checked_add(a.size))
    {
        Some(computed_total) => {
            if manifest.total_bytes != computed_total {
                issues.push(format!(
                    "[manifest_invalid] {ASSET_MANIFEST_FILE}: total_bytes {} does not match computed {}",
                    manifest.total_bytes, computed_total
                ));
            }
        }
        None => issues.push(format!(
            "[manifest_invalid] {ASSET_MANIFEST_FILE}: total_bytes overflow"
        )),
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
        let normalized = normalize_rel(std::path::Path::new(&entry.path));
        if entry.path != normalized {
            issues.push(format!(
                "[manifest_invalid] {}: asset path is not canonical (expected '{}')",
                entry.path, normalized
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
        if expected.insert(normalized, entry).is_some() {
            issues.push(format!(
                "[manifest_invalid] {}: duplicate asset path in manifest",
                entry.path
            ));
        }
    }
    let asset_count = manifest.assets.len();

    let mut present_files: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for f in &walked.files {
        if is_metadata_file(&f.rel, &policy.protect.metadata_prefix) {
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
                parse_unique_json_bytes::<AssetSignatureEnvelope>(&bytes)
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
                                if require_signature {
                                    issues.push(format!(
                                        "[signature_untrusted] {ASSET_SIGNATURE_FILE}: policy requires a signed asset manifest and a trusted public key; the signature is valid only against the embedded key. Pass --public-key to establish trust."
                                    ));
                                } else {
                                    notes.push("Signature is cryptographically valid against the embedded public key, but no trusted --public-key was supplied. Pass --public-key to establish trust.".into());
                                }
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
        || (require_signature && signature_ok != Some(true))
        || (require_signature && signature_trusted != Some(true));
    let valid = !walked.is_partial() && issues.is_empty() && !sig_failure;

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

/// Derive the public key identifier for a symmetric asset key.
///
/// The identifier is the first 8 bytes of `SHA-256(key)` encoded as 16
/// lowercase hex characters. It is deterministic and **not secret**: it is
/// stored in key files and in streaming headers to select the matching key
/// from a keyring and to reject an obviously wrong key before decrypting.
/// It is not a key or password and must never be used as key material; an
/// attacker who knows a key ID still cannot decrypt without the full 256-bit
/// key (finding a key with a chosen 64-bit ID prefix would cost about 2^64
/// work, and the ID is only an early diagnostic, never the authentication
/// boundary).
pub fn asset_key_id(key: &[u8; ASSET_KEY_BYTES]) -> String {
    let digest = sha256_raw(key);
    hex::encode(&digest[..ASSET_KEY_ID_BYTES])
}

/// Write a symmetric asset encryption key as a JSON key file.
///
/// The key file is created exclusively with `create_new` (O_EXCL semantics)
/// and private permissions (0600 on Unix), so an existing path is never
/// overwritten even under a local race. The key is never logged. The public
/// `key_id` field is derived from the key and is not secret.
pub fn save_asset_key(path: &Path, key: &[u8; ASSET_KEY_BYTES]) -> Result<(), String> {
    let body = serde_json::json!({
        "schema_version": ASSET_KEY_SCHEMA_VERSION,
        "algorithm": ASSET_ENCRYPTION_ALGORITHM,
        "key_id": asset_key_id(key),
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
    let value: serde_json::Value =
        parse_unique_json(text).map_err(|e| format!("parse asset key {}: {e}", path.display()))?;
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
    // `key_id` is optional for backward compatibility with key files written
    // before key IDs existed. If present it must be well formed and match the
    // value derived from the key in the same file; a mismatch fails closed.
    if let Some(key_id_value) = value.get("key_id") {
        let supplied = key_id_value.as_str().ok_or_else(|| {
            format!(
                "asset key file {} has a key_id field that is not a string",
                path.display()
            )
        })?;
        if !is_lower_key_id_hex(supplied) {
            return Err(format!(
                "asset key file {} has invalid key_id (expected {ASSET_KEY_ID_HEX_LEN} lowercase hex characters)",
                path.display()
            ));
        }
        let derived = asset_key_id(&key);
        if supplied != derived {
            return Err(format!(
                "asset key file {} key_id mismatch: stored key_id '{supplied}' does not match derived key_id '{derived}'",
                path.display()
            ));
        }
    }
    Ok(key)
}

/// One key loaded into a [`Keyring`]. The raw key bytes are private and are
/// redacted from `Debug` output.
#[derive(Clone)]
pub struct KeyringKey {
    key_id: String,
    key: [u8; ASSET_KEY_BYTES],
}

impl KeyringKey {
    /// Public key identifier derived from this key (not secret).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Borrow the raw 32-byte key for library callers (never print it).
    pub fn key(&self) -> &[u8; ASSET_KEY_BYTES] {
        &self.key
    }
}

impl std::fmt::Debug for KeyringKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringKey")
            .field("key_id", &self.key_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Bounded set of asset encryption keys loaded from a keyring directory.
///
/// Used to decrypt assets encrypted under different keys (for example during
/// key rotation) without trying every key when the stream header carries a
/// key ID. Legacy envelopes and older streams without a key ID are tried
/// against every key in the keyring in deterministic filename order, capped
/// at [`MAX_KEYRING_KEYS`].
#[derive(Debug, Clone, Default)]
pub struct Keyring {
    keys: Vec<KeyringKey>,
}

impl Keyring {
    /// Number of keys in the keyring.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True when the keyring contains no keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Keys in deterministic (sorted filename) load order.
    pub fn keys(&self) -> &[KeyringKey] {
        &self.keys
    }

    /// Find the key whose derived key ID equals `key_id`.
    pub fn find_by_key_id(&self, key_id: &str) -> Option<&KeyringKey> {
        self.keys.iter().find(|k| k.key_id == key_id)
    }
}

/// Load every regular key file in `dir` into a bounded [`Keyring`].
///
/// The directory is read non-recursively in sorted filename order. Entries
/// that are symlinks, reparse points, or non-regular files are rejected, and
/// the keyring fails closed when the directory is empty, contains more than
/// [`MAX_KEYRING_KEYS`] entries, contains a malformed key file, or contains
/// two files with the same derived key ID. Error messages never include key
/// material.
pub fn load_keyring(dir: &Path) -> Result<Keyring, String> {
    reject_link_components(dir).map_err(|e| format!("keyring directory {}: {e}", dir.display()))?;
    let dir_meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot stat keyring directory {}: {e}", dir.display()))?;
    if is_link_or_reparse(&dir_meta) || !dir_meta.is_dir() {
        return Err(format!(
            "keyring path {} is not a regular directory",
            dir.display()
        ));
    }
    let mut paths = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("cannot read keyring directory {}: {e}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("cannot read keyring directory {}: {e}", dir.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat keyring entry {}: {e}", path.display()))?;
        if is_link_or_reparse(&meta) {
            return Err(format!(
                "keyring entry {} is a symlink or reparse point",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "keyring entry {} is not a regular file",
                path.display()
            ));
        }
        paths.push(path);
    }
    if paths.is_empty() {
        return Err(format!(
            "keyring directory {} contains no key files",
            dir.display()
        ));
    }
    if paths.len() > MAX_KEYRING_KEYS {
        return Err(format!(
            "keyring directory {} contains {} files, exceeding the maximum of {MAX_KEYRING_KEYS} keys",
            dir.display(),
            paths.len()
        ));
    }
    paths.sort();
    let mut keys: Vec<KeyringKey> = Vec::with_capacity(paths.len());
    for path in paths {
        let key = load_asset_key(&path)?;
        let key_id = asset_key_id(&key);
        if keys.iter().any(|existing| existing.key_id == key_id) {
            return Err(format!(
                "keyring entry {} has duplicate key_id '{key_id}'",
                path.display()
            ));
        }
        keys.push(KeyringKey { key_id, key });
    }
    Ok(Keyring { keys })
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
    let envelope: EncryptedAssetEnvelope = parse_unique_json_bytes(envelope_json)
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

fn create_new_private_file(path: &Path) -> Result<fs::File, String> {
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
    match opts.open(path) {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
            "refusing to overwrite existing output file: {}",
            path.display()
        )),
        Err(e) => Err(format!("create {}: {e}", path.display())),
    }
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = create_new_private_file(path)?;
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(format!("write {}: {e}", path.display()));
    }
    Ok(())
}

fn with_new_private_output<T>(
    path: &Path,
    write_fn: impl FnOnce(&mut fs::File) -> Result<T, String>,
) -> Result<T, String> {
    let mut file = create_new_private_file(path)?;
    let result = match write_fn(&mut file) {
        Ok(value) => file
            .sync_all()
            .map(|_| value)
            .map_err(|e| format!("write {}: {e}", path.display())),
        Err(e) => Err(e),
    };
    match result {
        Ok(value) => Ok(value),
        Err(e) => {
            drop(file);
            let _ = fs::remove_file(path);
            Err(e)
        }
    }
}

fn open_regular_input(path: &Path, label: &str) -> Result<(fs::File, u64), String> {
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
    Ok((file, meta.len()))
}

fn sha256_raw(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn random_stream_id() -> String {
    let generated = Key::<Aes256Gcm>::generate();
    hex::encode(&generated.as_slice()[..16])
}

fn expected_stream_chunk_count(plaintext_bytes: u64, chunk_size: u64) -> u64 {
    if plaintext_bytes == 0 {
        1
    } else {
        plaintext_bytes / chunk_size
            + if plaintext_bytes.is_multiple_of(chunk_size) {
                0
            } else {
                1
            }
    }
}

fn build_stream_chunk_aad_prefix(header_hash: &[u8; 32], aad: &[u8]) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(STREAM_CHUNK_AAD_DOMAIN.len() + 32 + 8 + aad.len());
    prefix.extend_from_slice(STREAM_CHUNK_AAD_DOMAIN);
    prefix.extend_from_slice(header_hash);
    prefix.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    prefix.extend_from_slice(aad);
    prefix
}

fn stream_chunk_aad(prefix: &[u8], index: u64, final_chunk: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + 9);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(if final_chunk { 1 } else { 0 });
    aad
}

fn read_prefix(file: &mut fs::File, len: usize) -> Result<Vec<u8>, String> {
    let mut prefix = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        match file.read(&mut prefix[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read encrypted asset: {e}")),
        }
    }
    prefix.truncate(filled);
    Ok(prefix)
}

fn read_header_line<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut line = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read encrypted asset: {e}")),
        };
        if available.is_empty() {
            return Err("invalid encrypted asset: truncated encrypted asset stream header".into());
        }
        let (chunk, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (&available[..=pos], true),
            None => (available, false),
        };
        if line.len() + chunk.len() > MAX_STREAM_HEADER_BYTES {
            return Err(format!(
                "invalid encrypted asset: encrypted asset stream header exceeds {MAX_STREAM_HEADER_BYTES} bytes"
            ));
        }
        line.extend_from_slice(chunk);
        let consumed = chunk.len();
        reader.consume(consumed);
        if found_newline {
            return Ok(line);
        }
    }
}

fn read_stream_exact<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    index: u64,
    what: &str,
) -> Result<(), String> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Err(format!(
            "invalid encrypted asset: truncated encrypted asset stream at chunk {index} ({what})"
        )),
        Err(e) => Err(format!("cannot read encrypted asset: {e}")),
    }
}

fn write_stream_from_reader<R: Read>(
    input: &mut R,
    plaintext_bytes: u64,
    output: &Path,
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<EncryptFileOutcome, String> {
    let chunk_count = expected_stream_chunk_count(plaintext_bytes, ASSET_STREAM_CHUNK_SIZE as u64);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| "invalid asset key length (expected 32 bytes)".to_string())?;
    let key_id = asset_key_id(key);
    let header = EncryptedAssetStreamHeader {
        magic: ASSET_STREAM_MAGIC.into(),
        schema_version: ASSET_STREAM_SCHEMA_VERSION.into(),
        algorithm: ASSET_ENCRYPTION_ALGORITHM.into(),
        key_id: Some(key_id.clone()),
        stream_id: random_stream_id(),
        chunk_size: ASSET_STREAM_CHUNK_SIZE as u64,
        chunk_count,
        plaintext_bytes,
        aad_sha256: sha256_bytes(aad),
    };
    let mut header_line = serde_json::to_vec(&header)
        .map_err(|e| format!("serialize encrypted asset stream header: {e}"))?;
    header_line.push(b'\n');
    let header_hash = sha256_raw(&header_line);
    let aad_prefix = build_stream_chunk_aad_prefix(&header_hash, aad);
    let aad_sha256 = header.aad_sha256.clone();
    with_new_private_output(output, |out| {
        out.write_all(STREAM_MAGIC_LINE.as_bytes())
            .map_err(|e| format!("write {}: {e}", output.display()))?;
        out.write_all(&header_line)
            .map_err(|e| format!("write {}: {e}", output.display()))?;
        let mut written = (STREAM_MAGIC_LINE.len() + header_line.len()) as u64;
        let mut buffer = vec![0u8; ASSET_STREAM_CHUNK_SIZE];
        let mut hasher = Sha256::new();
        let mut remaining = plaintext_bytes;
        for index in 0..chunk_count {
            let final_chunk = index == chunk_count - 1;
            let len = remaining.min(ASSET_STREAM_CHUNK_SIZE as u64) as usize;
            if !final_chunk && len != ASSET_STREAM_CHUNK_SIZE {
                return Err(
                    "invalid encrypted asset: internal stream chunk sizing mismatch".into(),
                );
            }
            if len > 0 {
                input.read_exact(&mut buffer[..len]).map_err(|e| {
                    if e.kind() == ErrorKind::UnexpectedEof {
                        "cannot read input asset: unexpected end of file (file changed during encryption)"
                            .to_string()
                    } else {
                        format!("cannot read input asset: {e}")
                    }
                })?;
            }
            hasher.update(&buffer[..len]);
            let nonce = AeadNonce::<Aes256Gcm>::generate();
            let chunk_aad = stream_chunk_aad(&aad_prefix, index, final_chunk);
            let ciphertext = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: &buffer[..len],
                        aad: &chunk_aad,
                    },
                )
                .map_err(|_| "encryption failed: AES-256-GCM rejected the input".to_string())?;
            out.write_all(nonce.as_slice())
                .map_err(|e| format!("write {}: {e}", output.display()))?;
            out.write_all(&ciphertext)
                .map_err(|e| format!("write {}: {e}", output.display()))?;
            written = written
                .checked_add(ASSET_NONCE_BYTES as u64)
                .and_then(|v| v.checked_add(ciphertext.len() as u64))
                .ok_or_else(|| "encrypted asset stream size overflow".to_string())?;
            remaining -= len as u64;
        }
        if remaining != 0 {
            return Err("cannot read input asset: internal plaintext accounting mismatch".into());
        }
        let mut extra = [0u8; 1];
        loop {
            match input.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => {
                    return Err(
                        "cannot read input asset: file changed during encryption (input grew)"
                            .into(),
                    )
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("cannot read input asset: {e}")),
            }
        }
        Ok(EncryptFileOutcome {
            algorithm: ASSET_ENCRYPTION_ALGORITHM.into(),
            format: "stream".into(),
            key_id,
            plaintext_bytes,
            plaintext_sha256: hex::encode(hasher.finalize()),
            envelope_bytes: written,
            chunks: chunk_count,
            nonce: None,
            aad_sha256,
        })
    })
}

/// Encrypt a file at rest into the versioned chunked streaming format.
///
/// The output path must not exist (existing files are never overwritten) and
/// must differ from the input. Plaintext is processed in fixed 1 MiB chunks
/// through `std::io::Read`/`Write`, so memory use is O(chunk size) and there
/// is no whole-file 256 MiB cap. Every chunk uses a fresh random 96-bit nonce
/// and AES-256-GCM associated data binding the stream header, user AAD, chunk
/// index, and final-chunk flag. The authenticated header records the public
/// key ID derived from `key`. On any failure the partial output is removed.
pub fn encrypt_file_stream(
    input: &Path,
    output: &Path,
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<EncryptFileOutcome, String> {
    if input == output {
        return Err("input and output must be different files".into());
    }
    ensure_new_output_path(output)?;
    let (mut input_file, plaintext_bytes) = open_regular_input(input, "input asset")?;
    write_stream_from_reader(&mut input_file, plaintext_bytes, output, key, aad)
}

fn decrypt_legacy_file(
    input: &Path,
    output: &Path,
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<DecryptFileOutcome, String> {
    let envelope_bytes = read_regular_bounded(input, MAX_ENCRYPTED_ASSET_BYTES, "encrypted asset")?;
    let envelope: EncryptedAssetEnvelope = parse_unique_json_bytes(&envelope_bytes)
        .map_err(|e| format!("invalid encrypted asset: cannot parse envelope JSON: {e}"))?;
    let plaintext = decrypt_envelope(&envelope, key, aad)?;
    write_new_private_file(output, &plaintext)?;
    Ok(DecryptFileOutcome {
        algorithm: envelope.algorithm,
        format: "envelope".into(),
        key_id: asset_key_id(key),
        envelope_bytes: envelope_bytes.len() as u64,
        plaintext_bytes: plaintext.len() as u64,
        plaintext_sha256: sha256_bytes(&plaintext),
        chunks: 1,
        aad_sha256: envelope.aad_sha256,
    })
}

/// Validate a parsed streaming header against the input length, key, and AAD.
///
/// The key ID check runs before any chunk is decrypted: a stream that records
/// a key ID must match the key ID derived from the supplied key, so an
/// obviously wrong key fails fast with a clear mismatch error. Older streams
/// without a key ID skip that check and rely on GCM authentication.
fn validate_stream_header(
    header: &EncryptedAssetStreamHeader,
    header_line_len: usize,
    input_len: u64,
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<(), String> {
    if header.magic != ASSET_STREAM_MAGIC {
        return Err(format!(
            "invalid encrypted asset: stream magic must be '{ASSET_STREAM_MAGIC}'"
        ));
    }
    if header.schema_version != ASSET_STREAM_SCHEMA_VERSION {
        return Err(format!(
            "invalid encrypted asset: unsupported stream schema_version '{}' (expected {ASSET_STREAM_SCHEMA_VERSION})",
            header.schema_version
        ));
    }
    if header.algorithm != ASSET_ENCRYPTION_ALGORITHM {
        return Err(format!(
            "invalid encrypted asset: unsupported stream algorithm '{}' (expected {ASSET_ENCRYPTION_ALGORITHM})",
            header.algorithm
        ));
    }
    if let Some(header_key_id) = &header.key_id {
        if !is_lower_key_id_hex(header_key_id) {
            return Err(format!(
                "invalid encrypted asset: stream header key_id must be {ASSET_KEY_ID_HEX_LEN} lowercase hex characters"
            ));
        }
        let derived_key_id = asset_key_id(key);
        if header_key_id != &derived_key_id {
            return Err(format!(
                "authentication failed: key_id mismatch: stream header key_id '{header_key_id}' does not match supplied key key_id '{derived_key_id}' (wrong key or tampered header)"
            ));
        }
    }
    if header.stream_id.len() != 32 || !header.stream_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(
            "invalid encrypted asset: stream_id must be 32 hex characters (128-bit stream identifier)"
                .into(),
        );
    }
    if header.chunk_size != ASSET_STREAM_CHUNK_SIZE as u64 {
        return Err(format!(
            "invalid encrypted asset: unsupported stream chunk_size {} (expected {ASSET_STREAM_CHUNK_SIZE})",
            header.chunk_size
        ));
    }
    let expected_chunks = expected_stream_chunk_count(header.plaintext_bytes, header.chunk_size);
    if header.chunk_count != expected_chunks {
        return Err(format!(
            "invalid encrypted asset: stream chunk_count {} does not match plaintext_bytes {} (expected {expected_chunks})",
            header.chunk_count, header.plaintext_bytes
        ));
    }
    let aad_sha256 = sha256_bytes(aad);
    if header.aad_sha256 != aad_sha256 {
        return Err(
            "authentication failed: AAD does not match the AAD digest recorded in the encrypted asset stream header"
                .into(),
        );
    }
    let record_overhead = (ASSET_NONCE_BYTES + ASSET_TAG_BYTES) as u64;
    let expected_len = (STREAM_MAGIC_LINE.len() as u64)
        .checked_add(header_line_len as u64)
        .and_then(|v| v.checked_add(header.plaintext_bytes))
        .and_then(|v| v.checked_add(header.chunk_count.checked_mul(record_overhead)?))
        .ok_or_else(|| {
            "invalid encrypted asset: encrypted asset stream length overflow".to_string()
        })?;
    if input_len < expected_len {
        return Err(format!(
            "invalid encrypted asset: truncated encrypted asset stream (expected {expected_len} bytes, found {input_len})"
        ));
    }
    if input_len > expected_len {
        return Err(format!(
            "invalid encrypted asset: unexpected trailing data after encrypted asset stream (expected {expected_len} bytes, found {input_len})"
        ));
    }
    Ok(())
}

fn decrypt_stream_after_magic(
    mut reader: BufReader<fs::File>,
    input_len: u64,
    output: &Path,
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<DecryptFileOutcome, String> {
    let header_line = read_header_line(&mut reader)?;
    let header: EncryptedAssetStreamHeader = parse_unique_json_bytes(&header_line)
        .map_err(|e| format!("invalid encrypted asset: cannot parse stream header JSON: {e}"))?;
    validate_stream_header(&header, header_line.len(), input_len, key, aad)?;
    let header_hash = sha256_raw(&header_line);
    let aad_prefix = build_stream_chunk_aad_prefix(&header_hash, aad);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| "invalid asset key length (expected 32 bytes)".to_string())?;
    let chunk_count = header.chunk_count;
    let plaintext_bytes = header.plaintext_bytes;
    let outcome_aad_sha256 = header.aad_sha256;
    let outcome_key_id = asset_key_id(key);
    with_new_private_output(output, |out| {
        let mut remaining = plaintext_bytes;
        let mut hasher = Sha256::new();
        let mut ct_buffer = vec![0u8; ASSET_STREAM_CHUNK_SIZE + ASSET_TAG_BYTES];
        let mut nonce_bytes = [0u8; ASSET_NONCE_BYTES];
        for index in 0..chunk_count {
            let final_chunk = index == chunk_count - 1;
            let len = remaining.min(ASSET_STREAM_CHUNK_SIZE as u64) as usize;
            if !final_chunk && len != ASSET_STREAM_CHUNK_SIZE {
                return Err(
                    "invalid encrypted asset: stream chunk_count does not match plaintext_bytes"
                        .into(),
                );
            }
            let ct_len = len + ASSET_TAG_BYTES;
            read_stream_exact(&mut reader, &mut nonce_bytes, index, "nonce")?;
            read_stream_exact(&mut reader, &mut ct_buffer[..ct_len], index, "ciphertext")?;
            let nonce: AeadNonce<Aes256Gcm> = nonce_bytes.into();
            let chunk_aad = stream_chunk_aad(&aad_prefix, index, final_chunk);
            let plaintext = cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &ct_buffer[..ct_len],
                        aad: &chunk_aad,
                    },
                )
                .map_err(|_| {
                    format!(
                        "authentication failed: wrong key, wrong AAD, or tampered encrypted asset stream chunk {index} (AES-256-GCM tag verification failed)"
                    )
                })?;
            if plaintext.len() != len {
                return Err(format!(
                    "invalid encrypted asset: chunk {index} plaintext length mismatch"
                ));
            }
            out.write_all(&plaintext)
                .map_err(|e| format!("write {}: {e}", output.display()))?;
            hasher.update(&plaintext);
            remaining -= len as u64;
        }
        if remaining != 0 {
            return Err("invalid encrypted asset: stream plaintext accounting mismatch".into());
        }
        let mut extra = [0u8; 1];
        loop {
            match reader.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => {
                    return Err(
                        "invalid encrypted asset: unexpected trailing data after encrypted asset stream"
                            .into(),
                    )
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("cannot read encrypted asset: {e}")),
            }
        }
        Ok(DecryptFileOutcome {
            algorithm: ASSET_ENCRYPTION_ALGORITHM.into(),
            format: "stream".into(),
            key_id: outcome_key_id,
            envelope_bytes: input_len,
            plaintext_bytes,
            plaintext_sha256: hex::encode(hasher.finalize()),
            chunks: chunk_count,
            aad_sha256: outcome_aad_sha256,
        })
    })
}

/// Encrypt a file at rest into the chunked streaming format.
///
/// This is the default file-encryption entry point: it delegates to
/// [`encrypt_file_stream`] and keeps memory O(chunk size) with no whole-file
/// size cap. Legacy whole-file JSON envelopes can still be created in memory
/// with [`encrypt_bytes`] and decrypted by [`decrypt_file`].
pub fn encrypt_file(
    input: &Path,
    output: &Path,
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<EncryptFileOutcome, String> {
    encrypt_file_stream(input, output, key, aad)
}

/// Decrypt a streaming-format encrypted asset file into a new plaintext file.
///
/// The output path must not exist and must differ from the input. On any
/// authentication or format failure the partial output is removed. This
/// function requires the streaming format; [`decrypt_file`] auto-detects both
/// the streaming format and the legacy whole-file JSON envelope.
pub fn decrypt_file_stream(
    input: &Path,
    output: &Path,
    key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<DecryptFileOutcome, String> {
    if input == output {
        return Err("input and output must be different files".into());
    }
    ensure_new_output_path(output)?;
    let (mut file, input_len) = open_regular_input(input, "encrypted asset")?;
    let magic_line = STREAM_MAGIC_LINE.as_bytes();
    let mut prefix = vec![0u8; magic_line.len()];
    match file.read_exact(&mut prefix) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
            return Err(
                "invalid encrypted asset: truncated encrypted asset stream magic line".into(),
            )
        }
        Err(e) => return Err(format!("cannot read encrypted asset: {e}")),
    }
    if prefix != magic_line {
        return Err(format!(
            "invalid encrypted asset: expected streaming encrypted asset magic '{ASSET_STREAM_MAGIC}'"
        ));
    }
    decrypt_stream_after_magic(BufReader::new(file), input_len, output, key, aad)
}

/// Decrypt a file produced by [`encrypt_file`] or a legacy whole-file envelope.
///
/// Auto-detects the format: the streaming magic line selects the chunked
/// streaming decryptor, while any other input is parsed as the legacy
/// versioned JSON envelope. The output path must not exist and must differ
/// from the input. On any authentication or format failure no output file is
/// left behind.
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
    let (mut file, input_len) = open_regular_input(input, "encrypted asset")?;
    let magic_line = STREAM_MAGIC_LINE.as_bytes();
    let prefix = read_prefix(&mut file, magic_line.len())?;
    if prefix == magic_line {
        decrypt_stream_after_magic(BufReader::new(file), input_len, output, key, aad)
    } else {
        drop(file);
        decrypt_legacy_file(input, output, key, aad)
    }
}

fn try_keyring_decrypt(
    input: &Path,
    output: &Path,
    keyring: &Keyring,
    aad: &[u8],
    stream_only: bool,
) -> Result<DecryptFileOutcome, String> {
    for entry in keyring.keys() {
        let result = if stream_only {
            decrypt_file_stream(input, output, entry.key(), aad)
        } else {
            decrypt_file(input, output, entry.key(), aad)
        };
        match result {
            Ok(outcome) => return Ok(outcome),
            Err(e) if e.starts_with("authentication failed") => continue,
            Err(e) => return Err(e),
        }
    }
    Err(format!(
        "authentication failed: no key in keyring ({} keys) could decrypt the encrypted asset (wrong key, wrong AAD, or tampered ciphertext)",
        keyring.len()
    ))
}

/// Decrypt a streaming or legacy encrypted asset using a keyring.
///
/// For streaming assets whose authenticated header records a `key_id`, the
/// keyring is searched by key ID and decryption fails fast when no key
/// matches. Legacy JSON envelopes and older streams without a key ID are
/// tried against every key in the keyring in deterministic order, bounded by
/// [`MAX_KEYRING_KEYS`]. On failure no partial output is left behind and
/// error messages never include key material.
pub fn decrypt_file_with_keyring(
    input: &Path,
    output: &Path,
    keyring: &Keyring,
    aad: &[u8],
) -> Result<DecryptFileOutcome, String> {
    if keyring.is_empty() {
        return Err("keyring contains no keys".into());
    }
    if input == output {
        return Err("input and output must be different files".into());
    }
    ensure_new_output_path(output)?;
    let (mut file, _input_len) = open_regular_input(input, "encrypted asset")?;
    let magic_line = STREAM_MAGIC_LINE.as_bytes();
    let prefix = read_prefix(&mut file, magic_line.len())?;
    if prefix == magic_line {
        let mut reader = BufReader::new(file);
        let header_line = read_header_line(&mut reader)?;
        let header: EncryptedAssetStreamHeader =
            parse_unique_json_bytes(&header_line).map_err(|e| {
                format!("invalid encrypted asset: cannot parse stream header JSON: {e}")
            })?;
        if let Some(header_key_id) = &header.key_id {
            if !is_lower_key_id_hex(header_key_id) {
                return Err(format!(
                    "invalid encrypted asset: stream header key_id must be {ASSET_KEY_ID_HEX_LEN} lowercase hex characters"
                ));
            }
            let entry = keyring.find_by_key_id(header_key_id).ok_or_else(|| {
                format!(
                    "authentication failed: no key in keyring matches stream header key_id '{header_key_id}'"
                )
            })?;
            return decrypt_file_stream(input, output, entry.key(), aad);
        }
        drop(reader);
        return try_keyring_decrypt(input, output, keyring, aad, true);
    }
    drop(file);
    try_keyring_decrypt(input, output, keyring, aad, false)
}

fn rotate_stream_after_magic(
    mut reader: BufReader<fs::File>,
    input_len: u64,
    output: &Path,
    old_key: &[u8; ASSET_KEY_BYTES],
    new_key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<RotateFileOutcome, String> {
    let header_line = read_header_line(&mut reader)?;
    let header: EncryptedAssetStreamHeader = parse_unique_json_bytes(&header_line)
        .map_err(|e| format!("invalid encrypted asset: cannot parse stream header JSON: {e}"))?;
    validate_stream_header(&header, header_line.len(), input_len, old_key, aad)?;
    let old_header_hash = sha256_raw(&header_line);
    let old_aad_prefix = build_stream_chunk_aad_prefix(&old_header_hash, aad);
    let old_cipher = Aes256Gcm::new_from_slice(old_key)
        .map_err(|_| "invalid asset key length (expected 32 bytes)".to_string())?;
    let new_cipher = Aes256Gcm::new_from_slice(new_key)
        .map_err(|_| "invalid asset key length (expected 32 bytes)".to_string())?;
    let old_key_id = asset_key_id(old_key);
    let new_key_id = asset_key_id(new_key);
    let new_header = EncryptedAssetStreamHeader {
        magic: ASSET_STREAM_MAGIC.into(),
        schema_version: ASSET_STREAM_SCHEMA_VERSION.into(),
        algorithm: ASSET_ENCRYPTION_ALGORITHM.into(),
        key_id: Some(new_key_id.clone()),
        stream_id: random_stream_id(),
        chunk_size: header.chunk_size,
        chunk_count: header.chunk_count,
        plaintext_bytes: header.plaintext_bytes,
        aad_sha256: header.aad_sha256.clone(),
    };
    let mut new_header_line = serde_json::to_vec(&new_header)
        .map_err(|e| format!("serialize encrypted asset stream header: {e}"))?;
    new_header_line.push(b'\n');
    let new_header_hash = sha256_raw(&new_header_line);
    let new_aad_prefix = build_stream_chunk_aad_prefix(&new_header_hash, aad);
    let chunk_count = header.chunk_count;
    let plaintext_bytes = header.plaintext_bytes;
    let aad_sha256 = header.aad_sha256;
    with_new_private_output(output, |out| {
        out.write_all(STREAM_MAGIC_LINE.as_bytes())
            .map_err(|e| format!("write {}: {e}", output.display()))?;
        out.write_all(&new_header_line)
            .map_err(|e| format!("write {}: {e}", output.display()))?;
        let mut written = (STREAM_MAGIC_LINE.len() + new_header_line.len()) as u64;
        let mut remaining = plaintext_bytes;
        let mut hasher = Sha256::new();
        let mut ct_buffer = vec![0u8; ASSET_STREAM_CHUNK_SIZE + ASSET_TAG_BYTES];
        let mut nonce_bytes = [0u8; ASSET_NONCE_BYTES];
        for index in 0..chunk_count {
            let final_chunk = index == chunk_count - 1;
            let len = remaining.min(ASSET_STREAM_CHUNK_SIZE as u64) as usize;
            if !final_chunk && len != ASSET_STREAM_CHUNK_SIZE {
                return Err(
                    "invalid encrypted asset: stream chunk_count does not match plaintext_bytes"
                        .into(),
                );
            }
            let ct_len = len + ASSET_TAG_BYTES;
            read_stream_exact(&mut reader, &mut nonce_bytes, index, "nonce")?;
            read_stream_exact(&mut reader, &mut ct_buffer[..ct_len], index, "ciphertext")?;
            let old_nonce: AeadNonce<Aes256Gcm> = nonce_bytes.into();
            let old_chunk_aad = stream_chunk_aad(&old_aad_prefix, index, final_chunk);
            let plaintext = old_cipher
                .decrypt(
                    &old_nonce,
                    Payload {
                        msg: &ct_buffer[..ct_len],
                        aad: &old_chunk_aad,
                    },
                )
                .map_err(|_| {
                    format!(
                        "authentication failed: wrong key, wrong AAD, or tampered encrypted asset stream chunk {index} (AES-256-GCM tag verification failed)"
                    )
                })?;
            if plaintext.len() != len {
                return Err(format!(
                    "invalid encrypted asset: chunk {index} plaintext length mismatch"
                ));
            }
            hasher.update(&plaintext);
            let new_nonce = AeadNonce::<Aes256Gcm>::generate();
            let new_chunk_aad = stream_chunk_aad(&new_aad_prefix, index, final_chunk);
            let new_ciphertext = new_cipher
                .encrypt(
                    &new_nonce,
                    Payload {
                        msg: &plaintext,
                        aad: &new_chunk_aad,
                    },
                )
                .map_err(|_| "encryption failed: AES-256-GCM rejected the input".to_string())?;
            out.write_all(new_nonce.as_slice())
                .map_err(|e| format!("write {}: {e}", output.display()))?;
            out.write_all(&new_ciphertext)
                .map_err(|e| format!("write {}: {e}", output.display()))?;
            written = written
                .checked_add(ASSET_NONCE_BYTES as u64)
                .and_then(|v| v.checked_add(new_ciphertext.len() as u64))
                .ok_or_else(|| "encrypted asset stream size overflow".to_string())?;
            remaining -= len as u64;
        }
        if remaining != 0 {
            return Err("invalid encrypted asset: stream plaintext accounting mismatch".into());
        }
        let mut extra = [0u8; 1];
        loop {
            match reader.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => {
                    return Err(
                        "invalid encrypted asset: unexpected trailing data after encrypted asset stream"
                            .into(),
                    )
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("cannot read encrypted asset: {e}")),
            }
        }
        Ok(RotateFileOutcome {
            algorithm: ASSET_ENCRYPTION_ALGORITHM.into(),
            format: "stream".into(),
            input_format: "stream".into(),
            old_key_id,
            new_key_id,
            plaintext_bytes,
            plaintext_sha256: hex::encode(hasher.finalize()),
            envelope_bytes: written,
            chunks: chunk_count,
            aad_sha256,
        })
    })
}

fn rotate_legacy_file(
    input: &Path,
    output: &Path,
    old_key: &[u8; ASSET_KEY_BYTES],
    new_key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<RotateFileOutcome, String> {
    let envelope_bytes = read_regular_bounded(input, MAX_ENCRYPTED_ASSET_BYTES, "encrypted asset")?;
    let envelope: EncryptedAssetEnvelope = parse_unique_json_bytes(&envelope_bytes)
        .map_err(|e| format!("invalid encrypted asset: cannot parse envelope JSON: {e}"))?;
    let plaintext = decrypt_envelope(&envelope, old_key, aad)?;
    let mut cursor = std::io::Cursor::new(&plaintext[..]);
    let outcome =
        write_stream_from_reader(&mut cursor, plaintext.len() as u64, output, new_key, aad)?;
    Ok(RotateFileOutcome {
        algorithm: ASSET_ENCRYPTION_ALGORITHM.into(),
        format: "stream".into(),
        input_format: "envelope".into(),
        old_key_id: asset_key_id(old_key),
        new_key_id: asset_key_id(new_key),
        plaintext_bytes: outcome.plaintext_bytes,
        plaintext_sha256: outcome.plaintext_sha256,
        envelope_bytes: outcome.envelope_bytes,
        chunks: outcome.chunks,
        aad_sha256: outcome.aad_sha256,
    })
}

/// Re-encrypt an encrypted asset under a new key without writing plaintext to
/// disk.
///
/// Streaming input is re-encrypted chunk by chunk: each old chunk is
/// authenticated in memory and immediately re-encrypted under the new key
/// with a fresh header, stream ID, nonce, and key ID, so peak memory stays
/// O(chunk size) and no plaintext temporary file is created. Legacy JSON
/// envelope input is decrypted in memory (bounded by the legacy 256 MiB cap)
/// and written as a new streaming asset. The output path must not exist and
/// must differ from the input; on any failure the partial output is removed.
/// The user AAD is authenticated against the old asset and preserved on the
/// new asset.
pub fn rotate_file(
    input: &Path,
    output: &Path,
    old_key: &[u8; ASSET_KEY_BYTES],
    new_key: &[u8; ASSET_KEY_BYTES],
    aad: &[u8],
) -> Result<RotateFileOutcome, String> {
    if input == output {
        return Err("input and output must be different files".into());
    }
    ensure_new_output_path(output)?;
    let (mut file, input_len) = open_regular_input(input, "encrypted asset")?;
    let magic_line = STREAM_MAGIC_LINE.as_bytes();
    let prefix = read_prefix(&mut file, magic_line.len())?;
    if prefix == magic_line {
        rotate_stream_after_magic(
            BufReader::new(file),
            input_len,
            output,
            old_key,
            new_key,
            aad,
        )
    } else {
        drop(file);
        rotate_legacy_file(input, output, old_key, new_key, aad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrea_core::policy::Profile;
    use nrea_core::METADATA_PREFIX;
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
        assert!(!untrusted.valid);
        assert_eq!(untrusted.signature_ok, Some(true));
        assert_eq!(untrusted.signature_trusted, None);
        assert!(untrusted
            .issues
            .iter()
            .any(|i| i.starts_with("[signature_untrusted]")));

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

    fn parse_stream_parts(bytes: &[u8]) -> (EncryptedAssetStreamHeader, usize) {
        let magic = format!("{ASSET_STREAM_MAGIC}\n");
        assert!(
            bytes.starts_with(magic.as_bytes()),
            "missing stream magic line"
        );
        let rest = &bytes[magic.len()..];
        let newline = rest
            .iter()
            .position(|&b| b == b'\n')
            .expect("stream header newline");
        let header_end = magic.len() + newline + 1;
        let header: EncryptedAssetStreamHeader =
            serde_json::from_slice(&bytes[magic.len()..header_end]).unwrap();
        assert_eq!(header.magic, ASSET_STREAM_MAGIC);
        assert_eq!(header.schema_version, ASSET_STREAM_SCHEMA_VERSION);
        assert_eq!(header.algorithm, ASSET_ENCRYPTION_ALGORITHM);
        assert_eq!(header.stream_id.len(), 32);
        assert!(header.stream_id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(header.chunk_size, ASSET_STREAM_CHUNK_SIZE as u64);
        (header, header_end)
    }

    fn stream_chunk_ranges(bytes: &[u8]) -> Vec<(usize, usize)> {
        let (header, header_end) = parse_stream_parts(bytes);
        let mut ranges = Vec::new();
        let mut cursor = header_end;
        let mut remaining = header.plaintext_bytes;
        for _ in 0..header.chunk_count {
            let len = remaining.min(ASSET_STREAM_CHUNK_SIZE as u64) as usize;
            let rec_len = ASSET_NONCE_BYTES + len + ASSET_TAG_BYTES;
            ranges.push((cursor, rec_len));
            cursor += rec_len;
            remaining -= len as u64;
        }
        assert_eq!(remaining, 0);
        assert_eq!(cursor, bytes.len());
        ranges
    }

    fn pattern_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(131).wrapping_add(7)) % 256) as u8)
            .collect()
    }

    fn expect_decrypt_failure(
        tmp: &Path,
        name: &str,
        bytes: &[u8],
        key: &[u8; ASSET_KEY_BYTES],
        aad: &[u8],
        expected_prefix: &str,
    ) {
        let enc = tmp.join(format!("{name}.enc"));
        let out = tmp.join(format!("{name}.out"));
        fs::write(&enc, bytes).unwrap();
        let err = decrypt_file(&enc, &out, key, aad).unwrap_err();
        assert!(err.starts_with(expected_prefix), "{name}: {err}");
        assert!(!out.exists(), "{name}: partial output left behind");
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
        assert_eq!(out.format, "stream");
        assert_eq!(out.plaintext_bytes, bytes.len() as u64);
        assert_eq!(out.plaintext_sha256, sha256_bytes(&bytes));
        assert_eq!(out.aad_sha256, sha256_bytes(b"asset-aad"));
        assert_eq!(out.chunks, 1);
        assert!(out.nonce.is_none());
        assert!(enc.is_file());
        let enc_bytes = fs::read(&enc).unwrap();
        assert_eq!(out.envelope_bytes, enc_bytes.len() as u64);
        let (header, header_end) = parse_stream_parts(&enc_bytes);
        assert_eq!(header.chunk_count, 1);
        assert_eq!(header.plaintext_bytes, bytes.len() as u64);
        assert_eq!(header.aad_sha256, sha256_bytes(b"asset-aad"));
        assert_eq!(stream_chunk_ranges(&enc_bytes).len(), 1);
        let header_text = std::str::from_utf8(&enc_bytes[..header_end]).unwrap();
        assert!(header_text.starts_with(ASSET_STREAM_MAGIC));
        assert!(header_text.contains("aes-256-gcm"));
        assert!(!header_text.contains("private-design"));
        assert!(!enc_bytes
            .windows(bytes.len())
            .any(|w| w == bytes.as_slice()));

        // Refuses to overwrite existing output.
        let overwrite = encrypt_file(&input, &enc, &key, b"asset-aad").unwrap_err();
        assert!(overwrite.contains("refusing to overwrite"), "{overwrite}");
        // Refuses same input/output path.
        let same = encrypt_file(&input, &input, &key, b"asset-aad").unwrap_err();
        assert!(same.contains("different files"), "{same}");

        // Decrypt roundtrip is byte-identical (auto-detect and explicit stream).
        let dec = tmp.path.join("decrypted.dat");
        let dec_out = decrypt_file(&enc, &dec, &key, b"asset-aad").unwrap();
        assert_eq!(dec_out.format, "stream");
        assert_eq!(dec_out.chunks, 1);
        assert_eq!(dec_out.envelope_bytes, enc_bytes.len() as u64);
        assert_eq!(dec_out.plaintext_sha256, sha256_bytes(&bytes));
        assert_eq!(dec_out.plaintext_bytes, bytes.len() as u64);
        assert_eq!(dec_out.aad_sha256, sha256_bytes(b"asset-aad"));
        assert_eq!(fs::read(&dec).unwrap(), bytes);
        assert!(decrypt_file(&enc, &dec, &key, b"asset-aad")
            .unwrap_err()
            .contains("refusing to overwrite"));
        let dec2 = tmp.path.join("decrypted-stream.dat");
        let dec2_out = decrypt_file_stream(&enc, &dec2, &key, b"asset-aad").unwrap();
        assert_eq!(dec2_out.format, "stream");
        assert_eq!(fs::read(&dec2).unwrap(), bytes);
        let same_dec = decrypt_file_stream(&enc, &enc, &key, b"asset-aad").unwrap_err();
        assert!(same_dec.contains("different files"), "{same_dec}");

        // Wrong key and wrong AAD fail without creating output.
        let bad_out = tmp.path.join("bad.dat");
        let err = decrypt_file(&enc, &bad_out, &[9u8; ASSET_KEY_BYTES], b"asset-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!bad_out.exists());
        let err = decrypt_file(&enc, &bad_out, &key, b"other-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!bad_out.exists());

        // Fresh stream_id and per-chunk nonces make repeated encryptions differ.
        let enc2 = tmp.path.join("private-design.dat.enc2");
        encrypt_file(&input, &enc2, &key, b"asset-aad").unwrap();
        let enc2_bytes = fs::read(&enc2).unwrap();
        let (header2, header_end2) = parse_stream_parts(&enc2_bytes);
        assert_ne!(header.stream_id, header2.stream_id);
        assert_eq!(header.chunk_count, header2.chunk_count);
        assert_eq!(header.plaintext_bytes, header2.plaintext_bytes);
        assert_eq!(header.aad_sha256, header2.aad_sha256);
        assert_eq!(header_end, header_end2);
        assert_ne!(enc_bytes[header_end..], enc2_bytes[header_end2..]);

        // Chunk records from an independently encrypted stream with the same
        // plaintext length and AAD cannot be spliced under another header:
        // stream_id changes the header hash bound into every chunk's AAD.
        let mut spliced = enc_bytes[..header_end].to_vec();
        spliced.extend_from_slice(&enc2_bytes[header_end2..]);
        assert_eq!(spliced.len(), enc_bytes.len());
        expect_decrypt_failure(
            &tmp.path,
            "spliced-stream",
            &spliced,
            &key,
            b"asset-aad",
            "authentication failed",
        );
    }

    #[test]
    fn stream_format_handles_empty_and_chunk_boundary_sizes() {
        let tmp = TempDir::new("stream-boundaries");
        let key = generate_asset_key();
        let sizes = [
            0usize,
            1,
            ASSET_STREAM_CHUNK_SIZE - 1,
            ASSET_STREAM_CHUNK_SIZE,
            ASSET_STREAM_CHUNK_SIZE + 1,
        ];
        for (i, size) in sizes.into_iter().enumerate() {
            let bytes = pattern_bytes(size);
            let input = tmp.path.join(format!("in-{i}.dat"));
            fs::write(&input, &bytes).unwrap();
            let enc = tmp.path.join(format!("in-{i}.enc"));
            let outcome = encrypt_file_stream(&input, &enc, &key, b"boundary").unwrap();
            let expected_chunks = if size == 0 {
                1
            } else {
                size / ASSET_STREAM_CHUNK_SIZE
                    + if size.is_multiple_of(ASSET_STREAM_CHUNK_SIZE) {
                        0
                    } else {
                        1
                    }
            };
            assert_eq!(outcome.format, "stream");
            assert_eq!(outcome.chunks, expected_chunks as u64);
            assert_eq!(outcome.plaintext_bytes, size as u64);
            assert_eq!(outcome.plaintext_sha256, sha256_bytes(&bytes));
            assert_eq!(outcome.aad_sha256, sha256_bytes(b"boundary"));
            let enc_bytes = fs::read(&enc).unwrap();
            assert_eq!(outcome.envelope_bytes, enc_bytes.len() as u64);
            let (header, header_end) = parse_stream_parts(&enc_bytes);
            assert_eq!(header.chunk_count, expected_chunks as u64);
            assert_eq!(header.plaintext_bytes, size as u64);
            assert_eq!(stream_chunk_ranges(&enc_bytes).len(), expected_chunks);
            assert_eq!(
                enc_bytes.len(),
                header_end + size + expected_chunks * (ASSET_NONCE_BYTES + ASSET_TAG_BYTES)
            );

            let dec = tmp.path.join(format!("out-{i}.dat"));
            let dec_out = decrypt_file(&enc, &dec, &key, b"boundary").unwrap();
            assert_eq!(dec_out.format, "stream");
            assert_eq!(dec_out.chunks, expected_chunks as u64);
            assert_eq!(dec_out.plaintext_bytes, size as u64);
            assert_eq!(dec_out.plaintext_sha256, sha256_bytes(&bytes));
            assert_eq!(dec_out.envelope_bytes, enc_bytes.len() as u64);
            assert_eq!(fs::read(&dec).unwrap(), bytes);
        }
    }

    #[test]
    fn stream_format_multi_megabyte_roundtrip_is_byte_identical() {
        let tmp = TempDir::new("stream-large");
        let key = generate_asset_key();
        let size = 3 * 1024 * 1024 + 12_345;
        let bytes = pattern_bytes(size);
        let input = tmp.path.join("large-private.dat");
        fs::write(&input, &bytes).unwrap();
        let enc = tmp.path.join("large-private.dat.enc");
        let outcome = encrypt_file(&input, &enc, &key, b"large-aad").unwrap();
        let expected_chunks = 4u64;
        assert_eq!(outcome.format, "stream");
        assert_eq!(outcome.chunks, expected_chunks);
        assert_eq!(outcome.plaintext_bytes, size as u64);
        assert_eq!(outcome.plaintext_sha256, sha256_bytes(&bytes));
        let enc_bytes = fs::read(&enc).unwrap();
        assert_eq!(outcome.envelope_bytes, enc_bytes.len() as u64);
        let (header, header_end) = parse_stream_parts(&enc_bytes);
        assert_eq!(header.chunk_count, expected_chunks);
        assert_eq!(header.plaintext_bytes, size as u64);
        assert_eq!(
            stream_chunk_ranges(&enc_bytes).len(),
            expected_chunks as usize
        );
        assert_eq!(
            enc_bytes.len(),
            header_end + size + expected_chunks as usize * (ASSET_NONCE_BYTES + ASSET_TAG_BYTES)
        );

        let dec = tmp.path.join("large-private.dec");
        let dec_out = decrypt_file(&enc, &dec, &key, b"large-aad").unwrap();
        assert_eq!(dec_out.format, "stream");
        assert_eq!(dec_out.chunks, expected_chunks);
        assert_eq!(dec_out.plaintext_bytes, size as u64);
        assert_eq!(dec_out.plaintext_sha256, sha256_bytes(&bytes));
        assert_eq!(fs::read(&dec).unwrap(), bytes);

        let bad = tmp.path.join("large-bad.dec");
        let err = decrypt_file(&enc, &bad, &[7u8; ASSET_KEY_BYTES], b"large-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!bad.exists());
        let err = decrypt_file(&enc, &bad, &key, b"wrong-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!bad.exists());
    }

    #[test]
    fn stream_format_tamper_truncation_trailing_reorder_and_cleanup_fail_closed() {
        let tmp = TempDir::new("stream-tamper");
        let key = generate_asset_key();
        let size = 2 * ASSET_STREAM_CHUNK_SIZE;
        let bytes = pattern_bytes(size);
        let input = tmp.path.join("tamper.dat");
        fs::write(&input, &bytes).unwrap();
        let enc = tmp.path.join("tamper.enc");
        encrypt_file_stream(&input, &enc, &key, b"tamper-aad").unwrap();
        let original = fs::read(&enc).unwrap();
        let (header, header_end) = parse_stream_parts(&original);
        assert_eq!(header.chunk_count, 2);
        let ranges = stream_chunk_ranges(&original);
        assert_eq!(ranges.len(), 2);
        let (r0, r1) = (ranges[0], ranges[1]);
        assert_eq!(r0.1, r1.1);

        // Wrong key and wrong AAD.
        expect_decrypt_failure(
            &tmp.path,
            "wrong-key",
            &original,
            &[9u8; ASSET_KEY_BYTES],
            b"tamper-aad",
            "authentication failed",
        );
        expect_decrypt_failure(
            &tmp.path,
            "wrong-aad",
            &original,
            &key,
            b"other-aad",
            "authentication failed",
        );

        // Header field tamper -> format failure.
        let mut bad_header = header.clone();
        bad_header.schema_version = "2.0".into();
        let mut bad_header_line = serde_json::to_vec(&bad_header).unwrap();
        bad_header_line.push(b'\n');
        let mut bad_header_file = STREAM_MAGIC_LINE.as_bytes().to_vec();
        bad_header_file.extend_from_slice(&bad_header_line);
        bad_header_file.extend_from_slice(&original[header_end..]);
        expect_decrypt_failure(
            &tmp.path,
            "header-schema",
            &bad_header_file,
            &key,
            b"tamper-aad",
            "invalid encrypted asset",
        );

        // Header hash binding: rewrite aad_sha256 to match a different AAD.
        // The digest pre-check passes, but every chunk's AAD includes the
        // header hash, so GCM authentication must fail.
        let mut rehashed = header.clone();
        rehashed.aad_sha256 = sha256_bytes(b"other-aad");
        let mut rehashed_line = serde_json::to_vec(&rehashed).unwrap();
        rehashed_line.push(b'\n');
        let mut rehashed_file = STREAM_MAGIC_LINE.as_bytes().to_vec();
        rehashed_file.extend_from_slice(&rehashed_line);
        rehashed_file.extend_from_slice(&original[header_end..]);
        assert_eq!(rehashed_file.len(), original.len());
        expect_decrypt_failure(
            &tmp.path,
            "header-hash-binding",
            &rehashed_file,
            &key,
            b"other-aad",
            "authentication failed",
        );

        // Tampered magic line fails closed as an invalid encrypted asset.
        let mut bad_magic = original.clone();
        bad_magic[0] = b'x';
        expect_decrypt_failure(
            &tmp.path,
            "magic-line",
            &bad_magic,
            &key,
            b"tamper-aad",
            "invalid encrypted asset",
        );

        // Nonce, ciphertext, and tag tamper on chunk 0.
        let mut tampered = original.clone();
        tampered[r0.0] ^= 0x01;
        expect_decrypt_failure(
            &tmp.path,
            "nonce0",
            &tampered,
            &key,
            b"tamper-aad",
            "authentication failed",
        );
        let mut tampered = original.clone();
        tampered[r0.0 + ASSET_NONCE_BYTES + 3] ^= 0x01;
        expect_decrypt_failure(
            &tmp.path,
            "cipher0",
            &tampered,
            &key,
            b"tamper-aad",
            "authentication failed",
        );
        let mut tampered = original.clone();
        tampered[r0.0 + r0.1 - 1] ^= 0x01;
        expect_decrypt_failure(
            &tmp.path,
            "tag0",
            &tampered,
            &key,
            b"tamper-aad",
            "authentication failed",
        );

        // Tamper chunk 1 ciphertext: chunk 0 was already written to the
        // output, so this also verifies partial output cleanup.
        let mut bad_chunk1 = original.clone();
        bad_chunk1[r1.0 + ASSET_NONCE_BYTES + 5] ^= 0x01;
        expect_decrypt_failure(
            &tmp.path,
            "cipher1-cleanup",
            &bad_chunk1,
            &key,
            b"tamper-aad",
            "authentication failed",
        );

        // Truncated file: cut one byte, cut final chunk, cut header, cut magic.
        expect_decrypt_failure(
            &tmp.path,
            "trunc-last-byte",
            &original[..original.len() - 1],
            &key,
            b"tamper-aad",
            "invalid encrypted asset",
        );
        expect_decrypt_failure(
            &tmp.path,
            "trunc-final-chunk",
            &original[..header_end + r0.1],
            &key,
            b"tamper-aad",
            "invalid encrypted asset",
        );
        expect_decrypt_failure(
            &tmp.path,
            "trunc-header",
            &original[..header_end - 3],
            &key,
            b"tamper-aad",
            "invalid encrypted asset",
        );
        expect_decrypt_failure(
            &tmp.path,
            "trunc-magic",
            &original[..5],
            &key,
            b"tamper-aad",
            "invalid encrypted asset",
        );

        // Trailing garbage.
        let mut trailing = original.clone();
        trailing.extend_from_slice(b"garbage");
        expect_decrypt_failure(
            &tmp.path,
            "trailing",
            &trailing,
            &key,
            b"tamper-aad",
            "invalid encrypted asset",
        );

        // Reorder (swap) equal-size chunk records and duplicate chunk 0 as
        // chunk 1: both must fail authentication.
        let mut swapped = original[..header_end].to_vec();
        swapped.extend_from_slice(&original[r1.0..r1.0 + r1.1]);
        swapped.extend_from_slice(&original[r0.0..r0.0 + r0.1]);
        expect_decrypt_failure(
            &tmp.path,
            "swapped-chunks",
            &swapped,
            &key,
            b"tamper-aad",
            "authentication failed",
        );
        let mut duplicated = original[..header_end].to_vec();
        duplicated.extend_from_slice(&original[r0.0..r0.0 + r0.1]);
        duplicated.extend_from_slice(&original[r0.0..r0.0 + r0.1]);
        expect_decrypt_failure(
            &tmp.path,
            "duplicated-chunk",
            &duplicated,
            &key,
            b"tamper-aad",
            "authentication failed",
        );

        // Inconsistent chunk_count fails closed.
        let mut inconsistent = header.clone();
        inconsistent.chunk_count = 3;
        let mut inconsistent_line = serde_json::to_vec(&inconsistent).unwrap();
        inconsistent_line.push(b'\n');
        let mut inconsistent_file = STREAM_MAGIC_LINE.as_bytes().to_vec();
        inconsistent_file.extend_from_slice(&inconsistent_line);
        inconsistent_file.extend_from_slice(&original[header_end..]);
        expect_decrypt_failure(
            &tmp.path,
            "chunk-count",
            &inconsistent_file,
            &key,
            b"tamper-aad",
            "invalid encrypted asset",
        );

        // Explicit stream decryptor also fails closed and removes partial output.
        let stream_out = tmp.path.join("stream-cleanup.out");
        let bad_stream = tmp.path.join("stream-cleanup.enc");
        fs::write(&bad_stream, &bad_chunk1).unwrap();
        let err = decrypt_file_stream(&bad_stream, &stream_out, &key, b"tamper-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!stream_out.exists());
    }

    #[test]
    fn legacy_whole_file_envelope_still_decrypts_unchanged() {
        let tmp = TempDir::new("legacy-envelope");
        let key = generate_asset_key();
        let plaintext = b"legacy whole-file envelope payload\n";
        let aad = b"legacy-aad";
        let envelope = encrypt_bytes(plaintext, &key, aad).unwrap();
        let mut json = serde_json::to_string_pretty(&envelope).unwrap();
        json.push('\n');
        let legacy = tmp.path.join("legacy.enc");
        fs::write(&legacy, &json).unwrap();

        let dec = tmp.path.join("legacy.dec");
        let outcome = decrypt_file(&legacy, &dec, &key, aad).unwrap();
        assert_eq!(outcome.algorithm, "aes-256-gcm");
        assert_eq!(outcome.format, "envelope");
        assert_eq!(outcome.chunks, 1);
        assert_eq!(outcome.envelope_bytes, json.len() as u64);
        assert_eq!(outcome.plaintext_bytes, plaintext.len() as u64);
        assert_eq!(outcome.plaintext_sha256, sha256_bytes(plaintext));
        assert_eq!(outcome.aad_sha256, sha256_bytes(aad));
        assert_eq!(fs::read(&dec).unwrap(), plaintext);
        assert!(decrypt_file(&legacy, &dec, &key, aad)
            .unwrap_err()
            .contains("refusing to overwrite"));

        let bad = tmp.path.join("legacy-bad.dec");
        let err = decrypt_file(&legacy, &bad, &[1u8; ASSET_KEY_BYTES], aad).unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!bad.exists());
        let err = decrypt_file(&legacy, &bad, &key, b"other").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!bad.exists());

        let out2 = tmp.path.join("legacy-stream.dec");
        let err = decrypt_file_stream(&legacy, &out2, &key, aad).unwrap_err();
        assert!(err.starts_with("invalid encrypted asset"), "{err}");
        assert!(!out2.exists());

        let mut tampered = envelope.clone();
        let mut chars: Vec<char> = tampered.ciphertext.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        tampered.ciphertext = chars.into_iter().collect();
        let mut bad_json = serde_json::to_string_pretty(&tampered).unwrap();
        bad_json.push('\n');
        let tampered_path = tmp.path.join("legacy-tampered.enc");
        fs::write(&tampered_path, &bad_json).unwrap();
        let out3 = tmp.path.join("legacy-tampered.dec");
        let err = decrypt_file(&tampered_path, &out3, &key, aad).unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!out3.exists());
    }

    /// Build a cycle-6 streaming file whose header has no `key_id` field, to
    /// prove backward compatibility with streams written before key IDs.
    fn write_old_stream_file(
        path: &Path,
        plaintext: &[u8],
        key: &[u8; ASSET_KEY_BYTES],
        aad: &[u8],
    ) {
        let chunk_size = ASSET_STREAM_CHUNK_SIZE;
        let chunk_count = expected_stream_chunk_count(plaintext.len() as u64, chunk_size as u64);
        let stream_id = "0123456789abcdef0123456789abcdef";
        let header_line = format!(
            "{{\"magic\":\"{ASSET_STREAM_MAGIC}\",\"schema_version\":\"{ASSET_STREAM_SCHEMA_VERSION}\",\"algorithm\":\"{ASSET_ENCRYPTION_ALGORITHM}\",\"stream_id\":\"{stream_id}\",\"chunk_size\":{chunk_size},\"chunk_count\":{chunk_count},\"plaintext_bytes\":{},\"aad_sha256\":\"{}\"}}\n",
            plaintext.len(),
            sha256_bytes(aad)
        );
        let header_hash = sha256_raw(header_line.as_bytes());
        let aad_prefix = build_stream_chunk_aad_prefix(&header_hash, aad);
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        let mut out = STREAM_MAGIC_LINE.as_bytes().to_vec();
        out.extend_from_slice(header_line.as_bytes());
        let mut offset = 0usize;
        let mut remaining = plaintext.len();
        for index in 0..chunk_count {
            let final_chunk = index == chunk_count - 1;
            let len = remaining.min(chunk_size);
            let nonce = AeadNonce::<Aes256Gcm>::generate();
            let chunk_aad = stream_chunk_aad(&aad_prefix, index, final_chunk);
            let ciphertext = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: &plaintext[offset..offset + len],
                        aad: &chunk_aad,
                    },
                )
                .unwrap();
            out.extend_from_slice(nonce.as_slice());
            out.extend_from_slice(&ciphertext);
            offset += len;
            remaining -= len;
        }
        fs::write(path, out).unwrap();
    }

    fn rewrite_stream_header(
        original: &[u8],
        header: &EncryptedAssetStreamHeader,
    ) -> (Vec<u8>, usize) {
        let (_, old_header_end) = parse_stream_parts(original);
        let mut header_line = serde_json::to_vec(header).unwrap();
        header_line.push(b'\n');
        let mut rewritten = STREAM_MAGIC_LINE.as_bytes().to_vec();
        rewritten.extend_from_slice(&header_line);
        rewritten.extend_from_slice(&original[old_header_end..]);
        let new_header_end = STREAM_MAGIC_LINE.len() + header_line.len();
        (rewritten, new_header_end)
    }

    #[test]
    fn key_id_derivation_key_file_validation_and_old_key_file_compat() {
        let tmp = TempDir::new("key-id");
        let key = generate_asset_key();
        let other = generate_asset_key();
        let id = asset_key_id(&key);
        assert_eq!(id.len(), ASSET_KEY_ID_HEX_LEN);
        assert!(id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let digest = sha256_raw(&key);
        assert_eq!(id, hex::encode(&digest[..ASSET_KEY_ID_BYTES]));
        assert_eq!(asset_key_id(&key), id);
        assert_ne!(id, asset_key_id(&other));

        // save_asset_key writes key_id; load_asset_key accepts it.
        let key_path = tmp.path.join("new.key");
        save_asset_key(&key_path, &key).unwrap();
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&key_path).unwrap()).unwrap();
        assert_eq!(value["schema_version"], "1.0");
        assert_eq!(value["key_id"], id);
        assert_eq!(load_asset_key(&key_path).unwrap(), key);

        // Old key files without key_id still load; the key ID is derived.
        let old_key_path = tmp.path.join("old.key");
        write_file(
            &old_key_path,
            &format!(
                r#"{{"schema_version":"1.0","algorithm":"aes-256-gcm","key":"{}"}}"#,
                hex::encode(key)
            ),
        );
        let loaded_old = load_asset_key(&old_key_path).unwrap();
        assert_eq!(loaded_old, key);
        assert_eq!(asset_key_id(&loaded_old), id);

        // A stored key_id that does not match the key fails closed and never
        // echoes the key material.
        let mismatch_path = tmp.path.join("mismatch.key");
        write_file(
            &mismatch_path,
            &format!(
                r#"{{"schema_version":"1.0","algorithm":"aes-256-gcm","key_id":"{}","key":"{}"}}"#,
                asset_key_id(&other),
                hex::encode(key)
            ),
        );
        let err = load_asset_key(&mismatch_path).unwrap_err();
        assert!(err.contains("key_id mismatch"), "{err}");
        assert!(!err.contains(&hex::encode(key)), "{err}");

        // Malformed key_id values fail closed.
        let malformed = [
            ("short.key", "0011".to_string()),
            ("upper.key", id.to_uppercase()),
            ("nonhex.key", "zzzzzzzzzzzzzzzz".to_string()),
            ("long.key", format!("{id}00")),
        ];
        for (name, kid) in malformed {
            let path = tmp.path.join(name);
            write_file(
                &path,
                &format!(
                    r#"{{"schema_version":"1.0","algorithm":"aes-256-gcm","key_id":"{kid}","key":"{}"}}"#,
                    hex::encode(key)
                ),
            );
            let err = load_asset_key(&path).unwrap_err();
            assert!(err.contains("invalid key_id"), "{name}: {err}");
            assert!(!err.contains(&hex::encode(key)), "{name}: {err}");
        }
        let non_string = tmp.path.join("non-string.key");
        write_file(
            &non_string,
            &format!(
                r#"{{"schema_version":"1.0","algorithm":"aes-256-gcm","key_id":123,"key":"{}"}}"#,
                hex::encode(key)
            ),
        );
        assert!(load_asset_key(&non_string)
            .unwrap_err()
            .contains("not a string"));
    }

    #[test]
    fn stream_key_id_is_authenticated_and_old_streams_still_decrypt() {
        let tmp = TempDir::new("stream-key-id");
        let key = generate_asset_key();
        let other = generate_asset_key();
        let id = asset_key_id(&key);
        let size = 2 * ASSET_STREAM_CHUNK_SIZE + 77;
        let bytes = pattern_bytes(size);
        let input = tmp.path.join("private.dat");
        fs::write(&input, &bytes).unwrap();
        let enc = tmp.path.join("private.dat.enc");
        let outcome = encrypt_file_stream(&input, &enc, &key, b"key-id-aad").unwrap();
        assert_eq!(outcome.key_id, id);
        let original = fs::read(&enc).unwrap();
        let (header, _) = parse_stream_parts(&original);
        assert_eq!(header.key_id.as_deref(), Some(id.as_str()));
        assert_eq!(header.chunk_count, 3);

        // Correct key decrypts and reports the derived key ID.
        let dec = tmp.path.join("ok.dec");
        let dec_out = decrypt_file(&enc, &dec, &key, b"key-id-aad").unwrap();
        assert_eq!(dec_out.key_id, id);
        assert_eq!(fs::read(&dec).unwrap(), bytes);
        let dec_stream = tmp.path.join("ok-stream.dec");
        let dec_stream_out = decrypt_file_stream(&enc, &dec_stream, &key, b"key-id-aad").unwrap();
        assert_eq!(dec_stream_out.key_id, id);

        // Wrong key fails fast with a clear key_id mismatch before any chunk
        // output is created.
        let bad = tmp.path.join("wrong-key.dec");
        let err = decrypt_file(&enc, &bad, &other, b"key-id-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(err.contains("key_id mismatch"), "{err}");
        assert!(err.contains(&asset_key_id(&other)), "{err}");
        assert!(!bad.exists());
        let err = decrypt_file_stream(&enc, &bad, &other, b"key-id-aad").unwrap_err();
        assert!(err.contains("key_id mismatch"), "{err}");
        assert!(!bad.exists());

        // Old key file without key_id derives the same ID and decrypts a new
        // stream.
        let old_key_path = tmp.path.join("old.key");
        write_file(
            &old_key_path,
            &format!(
                r#"{{"schema_version":"1.0","algorithm":"aes-256-gcm","key":"{}"}}"#,
                hex::encode(key)
            ),
        );
        let old_key = load_asset_key(&old_key_path).unwrap();
        let dec_old = tmp.path.join("old-key.dec");
        assert_eq!(
            decrypt_file(&enc, &dec_old, &old_key, b"key-id-aad")
                .unwrap()
                .key_id,
            id
        );
        assert_eq!(fs::read(&dec_old).unwrap(), bytes);

        // Header key_id tampered to another valid ID: mismatch error.
        let mut tampered_header = header.clone();
        tampered_header.key_id = Some(asset_key_id(&other));
        let (tampered, _) = rewrite_stream_header(&original, &tampered_header);
        assert_eq!(tampered.len(), original.len());
        expect_decrypt_failure(
            &tmp.path,
            "tampered-key-id",
            &tampered,
            &key,
            b"key-id-aad",
            "authentication failed",
        );
        let tampered_path = tmp.path.join("tampered-key-id-check.enc");
        let tampered_out = tmp.path.join("tampered-key-id-check.out");
        fs::write(&tampered_path, &tampered).unwrap();
        let err = decrypt_file(&tampered_path, &tampered_out, &key, b"key-id-aad").unwrap_err();
        assert!(err.contains("key_id mismatch"), "{err}");
        assert!(!tampered_out.exists());

        // Malformed header key_id fails closed as an invalid asset.
        let mut malformed_header = header.clone();
        malformed_header.key_id = Some("zz".into());
        let (malformed, _) = rewrite_stream_header(&original, &malformed_header);
        expect_decrypt_failure(
            &tmp.path,
            "malformed-key-id",
            &malformed,
            &key,
            b"key-id-aad",
            "invalid encrypted asset",
        );

        // Removing key_id from the header while keeping the line length the
        // same changes the header hash bound into every chunk AAD, so GCM
        // authentication fails.
        let (_, header_end) = parse_stream_parts(&original);
        let header_text = std::str::from_utf8(&original[..header_end]).unwrap();
        let needle = format!("\"key_id\":\"{id}\",");
        assert!(header_text.contains(&needle));
        let stripped_line = header_text.replacen(&needle, &" ".repeat(needle.len()), 1);
        let mut stripped = stripped_line.into_bytes();
        stripped.extend_from_slice(&original[header_end..]);
        assert_eq!(stripped.len(), original.len());
        expect_decrypt_failure(
            &tmp.path,
            "stripped-key-id",
            &stripped,
            &key,
            b"key-id-aad",
            "authentication failed",
        );

        // Old stream without key_id still decrypts with the matching key.
        let old_stream = tmp.path.join("old-stream.enc");
        write_old_stream_file(&old_stream, &bytes, &key, b"key-id-aad");
        let old_bytes = fs::read(&old_stream).unwrap();
        let (old_parsed, old_header_end) = parse_stream_parts(&old_bytes);
        assert!(old_parsed.key_id.is_none());
        assert!(!std::str::from_utf8(&old_bytes[..old_header_end])
            .unwrap()
            .contains("key_id"));
        let old_dec = tmp.path.join("old-stream.dec");
        let old_outcome = decrypt_file(&old_stream, &old_dec, &key, b"key-id-aad").unwrap();
        assert_eq!(old_outcome.key_id, id);
        assert_eq!(old_outcome.chunks, 3);
        assert_eq!(fs::read(&old_dec).unwrap(), bytes);
        let old_bad = tmp.path.join("old-stream-bad.dec");
        let err = decrypt_file(&old_stream, &old_bad, &other, b"key-id-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!old_bad.exists());
    }

    #[test]
    fn keyring_loads_and_decrypts_by_key_id_and_try_all() {
        let tmp = TempDir::new("keyring");
        let kr = tmp.path.join("keyring");
        fs::create_dir_all(&kr).unwrap();
        let k1 = generate_asset_key();
        let k2 = generate_asset_key();
        let k3 = generate_asset_key();
        let id1 = asset_key_id(&k1);
        let id2 = asset_key_id(&k2);
        let id3 = asset_key_id(&k3);

        save_asset_key(&kr.join("01-new.key"), &k1).unwrap();
        // Old-format key file without key_id.
        write_file(
            &kr.join("02-old.key"),
            &format!(
                r#"{{"schema_version":"1.0","algorithm":"aes-256-gcm","key":"{}"}}"#,
                hex::encode(k2)
            ),
        );
        save_asset_key(&kr.join("03-new.key"), &k3).unwrap();

        let keyring = load_keyring(&kr).unwrap();
        assert_eq!(keyring.len(), 3);
        assert!(!keyring.is_empty());
        assert_eq!(
            keyring.find_by_key_id(&id2).map(|k| k.key_id()),
            Some(id2.as_str())
        );
        assert_eq!(keyring.find_by_key_id(&id1).map(|k| k.key()), Some(&k1));
        assert!(keyring.find_by_key_id("0000000000000000").is_none());
        let debug = format!("{keyring:?}");
        assert!(!debug.contains(&hex::encode(k1)));
        assert!(!debug.contains(&hex::encode(k2)));
        assert!(!debug.contains(&hex::encode(k3)));
        assert!(debug.contains("<redacted>"));

        // New stream with key_id selects k2 (old key file) by key ID.
        let input = tmp.path.join("private.dat");
        let bytes = pattern_bytes(ASSET_STREAM_CHUNK_SIZE + 321);
        fs::write(&input, &bytes).unwrap();
        let enc2 = tmp.path.join("private-k2.enc");
        let enc2_out = encrypt_file(&input, &enc2, &k2, b"kr-aad").unwrap();
        assert_eq!(enc2_out.key_id, id2);
        let dec2 = tmp.path.join("k2.dec");
        let dec2_out = decrypt_file_with_keyring(&enc2, &dec2, &keyring, b"kr-aad").unwrap();
        assert_eq!(dec2_out.key_id, id2);
        assert_eq!(dec2_out.format, "stream");
        assert_eq!(fs::read(&dec2).unwrap(), bytes);

        // Keyring without a matching key ID fails fast and creates no output.
        let kr_partial = tmp.path.join("keyring-partial");
        fs::create_dir_all(&kr_partial).unwrap();
        save_asset_key(&kr_partial.join("01.key"), &k1).unwrap();
        let partial = load_keyring(&kr_partial).unwrap();
        let missing_out = tmp.path.join("missing-key.dec");
        let err = decrypt_file_with_keyring(&enc2, &missing_out, &partial, b"kr-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(err.contains("no key in keyring matches"), "{err}");
        assert!(err.contains(&id2), "{err}");
        assert!(!missing_out.exists());

        // Legacy envelope has no key_id: try-all finds k1 in the keyring.
        let legacy_plain = b"legacy payload for keyring\n";
        let envelope = encrypt_bytes(legacy_plain, &k1, b"legacy-aad").unwrap();
        let legacy_path = tmp.path.join("legacy.enc");
        fs::write(
            &legacy_path,
            serde_json::to_string_pretty(&envelope).unwrap(),
        )
        .unwrap();
        let legacy_dec = tmp.path.join("legacy.dec");
        let legacy_out =
            decrypt_file_with_keyring(&legacy_path, &legacy_dec, &keyring, b"legacy-aad").unwrap();
        assert_eq!(legacy_out.format, "envelope");
        assert_eq!(legacy_out.key_id, id1);
        assert_eq!(fs::read(&legacy_dec).unwrap(), legacy_plain);

        // Old stream without key_id: try-all finds k3.
        let old_stream = tmp.path.join("old-stream.enc");
        write_old_stream_file(&old_stream, &bytes, &k3, b"kr-aad");
        let old_dec = tmp.path.join("old-stream.dec");
        let old_out =
            decrypt_file_with_keyring(&old_stream, &old_dec, &keyring, b"kr-aad").unwrap();
        assert_eq!(old_out.key_id, id3);
        assert_eq!(fs::read(&old_dec).unwrap(), bytes);

        // Keyring with no key that can decrypt (wrong AAD) fails closed.
        let wrong_aad_out = tmp.path.join("wrong-aad.dec");
        let err =
            decrypt_file_with_keyring(&enc2, &wrong_aad_out, &keyring, b"other-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!wrong_aad_out.exists());
        let err = decrypt_file_with_keyring(&legacy_path, &wrong_aad_out, &keyring, b"other-aad")
            .unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!wrong_aad_out.exists());

        // Missing key in keyring for legacy envelope and old stream fails
        // after trying every key (partial holds k1, legacy was encrypted with
        // k1, so use a keyring that holds only k3).
        let kr_other = tmp.path.join("keyring-other");
        fs::create_dir_all(&kr_other).unwrap();
        save_asset_key(&kr_other.join("03.key"), &k3).unwrap();
        let other_ring = load_keyring(&kr_other).unwrap();
        let partial_legacy_out = tmp.path.join("partial-legacy.dec");
        let err = decrypt_file_with_keyring(
            &legacy_path,
            &partial_legacy_out,
            &other_ring,
            b"legacy-aad",
        )
        .unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!partial_legacy_out.exists());
        let partial_old_stream_out = tmp.path.join("partial-old-stream.dec");
        let err =
            decrypt_file_with_keyring(&old_stream, &partial_old_stream_out, &partial, b"kr-aad")
                .unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!partial_old_stream_out.exists());

        // Malformed key file in the keyring fails closed.
        let kr_bad = tmp.path.join("keyring-bad");
        fs::create_dir_all(&kr_bad).unwrap();
        save_asset_key(&kr_bad.join("ok.key"), &k1).unwrap();
        write_file(&kr_bad.join("bad.key"), "{\"not\":\"a key\"}\n");
        let err = load_keyring(&kr_bad).unwrap_err();
        assert!(err.contains("asset key file"), "{err}");
        assert!(!err.contains(&hex::encode(k1)), "{err}");

        // Duplicate key_id fails closed.
        let kr_dup = tmp.path.join("keyring-dup");
        fs::create_dir_all(&kr_dup).unwrap();
        save_asset_key(&kr_dup.join("a.key"), &k1).unwrap();
        fs::copy(kr_dup.join("a.key"), kr_dup.join("b.key")).unwrap();
        let err = load_keyring(&kr_dup).unwrap_err();
        assert!(err.contains("duplicate key_id"), "{err}");
        assert!(!err.contains(&hex::encode(k1)), "{err}");

        // Empty keyring, missing path, non-directory, and > max keys fail.
        let empty = tmp.path.join("keyring-empty");
        fs::create_dir_all(&empty).unwrap();
        let err = load_keyring(&empty).unwrap_err();
        assert!(err.contains("contains no key files"), "{err}");
        assert!(load_keyring(&tmp.path.join("does-not-exist")).is_err());
        assert!(load_keyring(&kr.join("01-new.key")).is_err());

        let kr_many = tmp.path.join("keyring-many");
        fs::create_dir_all(&kr_many).unwrap();
        let body = fs::read_to_string(kr.join("01-new.key")).unwrap();
        for i in 0..=MAX_KEYRING_KEYS {
            fs::write(kr_many.join(format!("{i:03}.key")), &body).unwrap();
        }
        let err = load_keyring(&kr_many).unwrap_err();
        assert!(err.contains("exceeding the maximum"), "{err}");
        assert!(!err.contains(&hex::encode(k1)), "{err}");
    }

    #[test]
    fn rotate_file_reencrypts_streaming_and_legacy_without_plaintext_temp() {
        let tmp = TempDir::new("rotate");
        let old_key = generate_asset_key();
        let new_key = generate_asset_key();
        let old_id = asset_key_id(&old_key);
        let new_id = asset_key_id(&new_key);
        let size = 2 * ASSET_STREAM_CHUNK_SIZE + 123;
        let bytes = pattern_bytes(size);
        let input = tmp.path.join("private.dat");
        fs::write(&input, &bytes).unwrap();
        let enc = tmp.path.join("private.dat.enc");
        let enc_outcome = encrypt_file(&input, &enc, &old_key, b"rotate-aad").unwrap();
        let original_enc = fs::read(&enc).unwrap();
        let (original_header, _) = parse_stream_parts(&original_enc);

        let rotated = tmp.path.join("private.dat.rotated.enc");
        let outcome = rotate_file(&enc, &rotated, &old_key, &new_key, b"rotate-aad").unwrap();
        assert_eq!(outcome.algorithm, "aes-256-gcm");
        assert_eq!(outcome.format, "stream");
        assert_eq!(outcome.input_format, "stream");
        assert_eq!(outcome.old_key_id, old_id);
        assert_eq!(outcome.new_key_id, new_id);
        assert_eq!(outcome.plaintext_bytes, size as u64);
        assert_eq!(outcome.plaintext_sha256, enc_outcome.plaintext_sha256);
        assert_eq!(outcome.chunks, 3);
        assert_eq!(outcome.aad_sha256, sha256_bytes(b"rotate-aad"));
        let rotated_bytes = fs::read(&rotated).unwrap();
        assert_eq!(outcome.envelope_bytes, rotated_bytes.len() as u64);
        let (new_header, _) = parse_stream_parts(&rotated_bytes);
        assert_eq!(new_header.key_id.as_deref(), Some(new_id.as_str()));
        assert_ne!(new_header.stream_id, original_header.stream_id);
        assert_eq!(new_header.chunk_count, original_header.chunk_count);
        assert_eq!(new_header.plaintext_bytes, original_header.plaintext_bytes);
        assert_eq!(new_header.aad_sha256, original_header.aad_sha256);
        // Old encrypted input is unchanged.
        assert_eq!(fs::read(&enc).unwrap(), original_enc);

        // No plaintext temporary file: the temp dir contains only the input,
        // the old encrypted file, and the rotated output.
        let mut entries: Vec<String> = fs::read_dir(&tmp.path)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        assert_eq!(
            entries,
            vec![
                "private.dat".to_string(),
                "private.dat.enc".to_string(),
                "private.dat.rotated.enc".to_string()
            ]
        );
        assert!(!rotated_bytes.windows(64).any(|w| w == &bytes[..64]));

        // Old key is rejected by key_id mismatch; new key decrypts.
        let bad_out = tmp.path.join("old-key.dec");
        let err = decrypt_file(&rotated, &bad_out, &old_key, b"rotate-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(err.contains("key_id mismatch"), "{err}");
        assert!(!bad_out.exists());
        let dec = tmp.path.join("new-key.dec");
        let dec_out = decrypt_file(&rotated, &dec, &new_key, b"rotate-aad").unwrap();
        assert_eq!(dec_out.key_id, new_id);
        assert_eq!(fs::read(&dec).unwrap(), bytes);
        let wrong_aad = tmp.path.join("wrong-aad.dec");
        let err = decrypt_file(&rotated, &wrong_aad, &new_key, b"other-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!wrong_aad.exists());

        // Refuses to overwrite and refuses same input/output.
        let err = rotate_file(&enc, &rotated, &old_key, &new_key, b"rotate-aad").unwrap_err();
        assert!(err.contains("refusing to overwrite"), "{err}");
        let err = rotate_file(&enc, &enc, &old_key, &new_key, b"rotate-aad").unwrap_err();
        assert!(err.contains("different files"), "{err}");

        // Wrong old key fails with key_id mismatch and no output.
        let wrong_old_out = tmp.path.join("wrong-old.rotated");
        let err = rotate_file(&enc, &wrong_old_out, &new_key, &new_key, b"rotate-aad").unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(err.contains("key_id mismatch"), "{err}");
        assert!(!wrong_old_out.exists());

        // Tampered input chunk fails authentication and removes partial output.
        let mut tampered = original_enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let tampered_path = tmp.path.join("tampered.enc");
        fs::write(&tampered_path, &tampered).unwrap();
        let tampered_out = tmp.path.join("tampered.rotated");
        let err = rotate_file(
            &tampered_path,
            &tampered_out,
            &old_key,
            &new_key,
            b"rotate-aad",
        )
        .unwrap_err();
        assert!(err.starts_with("authentication failed"), "{err}");
        assert!(!tampered_out.exists());

        // Legacy envelope input is rotated into streaming format.
        let legacy_plain = b"legacy plaintext to rotate\n";
        let envelope = encrypt_bytes(legacy_plain, &old_key, b"legacy-rotate").unwrap();
        let legacy_path = tmp.path.join("legacy.enc");
        fs::write(
            &legacy_path,
            serde_json::to_string_pretty(&envelope).unwrap(),
        )
        .unwrap();
        let legacy_rotated = tmp.path.join("legacy.rotated.enc");
        let legacy_out = rotate_file(
            &legacy_path,
            &legacy_rotated,
            &old_key,
            &new_key,
            b"legacy-rotate",
        )
        .unwrap();
        assert_eq!(legacy_out.input_format, "envelope");
        assert_eq!(legacy_out.format, "stream");
        assert_eq!(legacy_out.old_key_id, old_id);
        assert_eq!(legacy_out.new_key_id, new_id);
        assert_eq!(legacy_out.plaintext_bytes, legacy_plain.len() as u64);
        assert_eq!(legacy_out.plaintext_sha256, sha256_bytes(legacy_plain));
        let legacy_rotated_bytes = fs::read(&legacy_rotated).unwrap();
        let (legacy_header, _) = parse_stream_parts(&legacy_rotated_bytes);
        assert_eq!(legacy_header.key_id.as_deref(), Some(new_id.as_str()));
        assert!(!legacy_rotated_bytes
            .windows(legacy_plain.len())
            .any(|w| w == legacy_plain));
        let legacy_dec = tmp.path.join("legacy.rotated.dec");
        let legacy_dec_out =
            decrypt_file(&legacy_rotated, &legacy_dec, &new_key, b"legacy-rotate").unwrap();
        assert_eq!(legacy_dec_out.key_id, new_id);
        assert_eq!(fs::read(&legacy_dec).unwrap(), legacy_plain);
        let legacy_old_out = tmp.path.join("legacy.old.dec");
        let err =
            decrypt_file(&legacy_rotated, &legacy_old_out, &old_key, b"legacy-rotate").unwrap_err();
        assert!(err.contains("key_id mismatch"), "{err}");
        assert!(!legacy_old_out.exists());

        // Old stream without key_id rotates to a new stream with key_id.
        let old_stream = tmp.path.join("old-stream.enc");
        write_old_stream_file(&old_stream, &bytes, &old_key, b"rotate-aad");
        let old_rotated = tmp.path.join("old-stream.rotated.enc");
        let old_out =
            rotate_file(&old_stream, &old_rotated, &old_key, &new_key, b"rotate-aad").unwrap();
        assert_eq!(old_out.input_format, "stream");
        assert_eq!(old_out.old_key_id, old_id);
        assert_eq!(old_out.new_key_id, new_id);
        assert_eq!(old_out.plaintext_sha256, enc_outcome.plaintext_sha256);
        let old_rotated_bytes = fs::read(&old_rotated).unwrap();
        let (old_new_header, _) = parse_stream_parts(&old_rotated_bytes);
        assert_eq!(old_new_header.key_id.as_deref(), Some(new_id.as_str()));
        let old_dec = tmp.path.join("old-stream.rotated.dec");
        let old_dec_out = decrypt_file(&old_rotated, &old_dec, &new_key, b"rotate-aad").unwrap();
        assert_eq!(old_dec_out.key_id, new_id);
        assert_eq!(fs::read(&old_dec).unwrap(), bytes);

        // Empty file rotates as one final empty chunk.
        let empty_input = tmp.path.join("empty.dat");
        fs::write(&empty_input, b"").unwrap();
        let empty_enc = tmp.path.join("empty.dat.enc");
        encrypt_file(&empty_input, &empty_enc, &old_key, b"").unwrap();
        let empty_rotated = tmp.path.join("empty.dat.rotated.enc");
        let empty_out = rotate_file(&empty_enc, &empty_rotated, &old_key, &new_key, b"").unwrap();
        assert_eq!(empty_out.chunks, 1);
        assert_eq!(empty_out.plaintext_bytes, 0);
        let empty_dec = tmp.path.join("empty.dec");
        decrypt_file(&empty_rotated, &empty_dec, &new_key, b"").unwrap();
        assert_eq!(fs::read(&empty_dec).unwrap(), b"");
    }
    #[test]
    fn asset_key_and_envelope_reject_duplicate_keys_and_invalid_utf8() {
        let tmp = TempDir::new("strict-json");
        let dup_key = tmp.path.join("dup.key");
        write_file(
            &dup_key,
            r#"{"schema_version":"1.0","schema_version":"1.0","algorithm":"aes-256-gcm","key":"00"}"#,
        );
        let err = load_asset_key(&dup_key).unwrap_err();
        assert!(err.contains("duplicate JSON object key"), "{err}");
        let bad_key = tmp.path.join("bad.key");
        fs::write(&bad_key, b"{\"key\":\"\xff\"}").unwrap();
        let err = load_asset_key(&bad_key).unwrap_err();
        assert!(err.contains("not valid UTF-8"), "{err}");
        let err = decrypt_bytes(
            br#"{"algorithm":"aes-256-gcm","algorithm":"aes-256-gcm"}"#,
            &[0u8; ASSET_KEY_BYTES],
            b"",
        )
        .unwrap_err();
        assert!(err.contains("duplicate JSON object key"), "{err}");
        let err =
            decrypt_bytes(b"{\"algorithm\":\"\xff\"}", &[0u8; ASSET_KEY_BYTES], b"").unwrap_err();
        assert!(err.contains("not valid UTF-8"), "{err}");
    }
    #[test]
    fn streaming_input_and_asset_key_reject_parent_junction_when_supported() {
        let tmp = TempDir::new("junction");
        let real = tmp.path.join("real");
        fs::create_dir_all(&real).unwrap();
        write_file(&real.join("plain.txt"), "secret payload");
        let key = [7u8; ASSET_KEY_BYTES];
        save_asset_key(&real.join("asset.key"), &key).unwrap();
        let link = tmp.path.join("linked");
        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&real, &link).is_ok();
        #[cfg(windows)]
        let created = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                link.to_str().unwrap(),
                real.to_str().unwrap(),
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if created {
            let out = tmp.path.join("out.enc");
            let err = encrypt_file(&link.join("plain.txt"), &out, &key, b"").unwrap_err();
            assert!(err.contains("symlink or reparse point"), "{err}");
            let err = load_asset_key(&link.join("asset.key")).unwrap_err();
            assert!(err.contains("symlink or reparse point"), "{err}");

            let policy = Policy::for_profile(Profile::Standard);
            let manifest = build_asset_manifest(&real, &policy, METADATA_PREFIX).unwrap();
            write_asset_manifest(&real, &manifest).unwrap();
            fs::write(real.join(ASSET_SIGNATURE_FILE), b"{}").unwrap();
            for name in [ASSET_MANIFEST_FILE, ASSET_SIGNATURE_FILE] {
                let err =
                    read_regular_bounded(&link.join(name), 1024, "asset metadata").unwrap_err();
                assert!(err.contains("symlink or reparse point"), "{err}");
            }
            let keyring_dir = real.join("keyring");
            fs::create_dir_all(&keyring_dir).unwrap();
            save_asset_key(&keyring_dir.join("asset.key"), &key).unwrap();
            let err = load_keyring(&link.join("keyring")).unwrap_err();
            assert!(err.contains("symlink or reparse point"), "{err}");
            let keyring = load_keyring(&keyring_dir).unwrap();
            let err = verify_asset_manifest(&link, None, false).unwrap_err();
            assert!(err.contains("symlink or reparse point"), "{err}");

            write_file(&real.join("stream-plain.txt"), "stream payload");
            encrypt_file(
                &real.join("stream-plain.txt"),
                &real.join("stream.enc"),
                &key,
                b"",
            )
            .unwrap();
            let dec_out = tmp.path.join("decrypted.txt");
            let err = decrypt_file(&link.join("stream.enc"), &dec_out, &key, b"").unwrap_err();
            assert!(err.contains("symlink or reparse point"), "{err}");
            let stream_out = tmp.path.join("stream-decrypted.txt");
            let err =
                decrypt_file_stream(&link.join("stream.enc"), &stream_out, &key, b"").unwrap_err();
            assert!(err.contains("symlink or reparse point"), "{err}");
            let keyring_out = tmp.path.join("keyring-decrypted.txt");
            let err =
                decrypt_file_with_keyring(&link.join("stream.enc"), &keyring_out, &keyring, b"")
                    .unwrap_err();
            assert!(err.contains("symlink or reparse point"), "{err}");
            let rot_out = tmp.path.join("rotated.enc");
            let err = rotate_file(&link.join("stream.enc"), &rot_out, &key, &key, b"").unwrap_err();
            assert!(err.contains("symlink or reparse point"), "{err}");
            let _ = fs::remove_dir(&link);
        }
    }
    #[test]
    fn asset_manifest_signature_and_stream_header_reject_strict_json_errors() {
        let tmp = TempDir::new("asset-strict-surface");
        let rel = tmp.path.join("release");
        write_file(&rel.join("README.txt"), "public readme\n");
        let policy = Policy::for_profile(Profile::Standard);
        let manifest = build_asset_manifest(&rel, &policy, METADATA_PREFIX).unwrap();
        write_asset_manifest(&rel, &manifest).unwrap();
        let manifest_path = rel.join(ASSET_MANIFEST_FILE);
        let original = fs::read_to_string(&manifest_path).unwrap();
        let dup = original.replacen(
            "\"schema_version\": \"1.0\"",
            "\"schema_version\": \"1.0\", \"schema_version\": \"1.0\"",
            1,
        );
        fs::write(&manifest_path, dup).unwrap();
        let result = verify_asset_manifest(&rel, None, false).unwrap();
        assert!(!result.valid);
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.contains("duplicate JSON object key")),
            "{:?}",
            result.issues
        );
        fs::write(&manifest_path, b"{\"schema_version\":\"\xff\"}").unwrap();
        let result = verify_asset_manifest(&rel, None, false).unwrap();
        assert!(!result.valid);
        assert!(
            result.issues.iter().any(|i| i.contains("not valid UTF-8")),
            "{:?}",
            result.issues
        );
        fs::write(&manifest_path, &original).unwrap();
        let mut manifest_value: serde_json::Value = serde_json::from_str(&original).unwrap();
        let first_asset = manifest_value["assets"][0].clone();
        let duplicate_size = first_asset["size"].as_u64().unwrap();
        manifest_value["assets"]
            .as_array_mut()
            .unwrap()
            .push(first_asset);
        manifest_value["asset_count"] =
            serde_json::json!(manifest_value["assets"].as_array().unwrap().len());
        manifest_value["total_bytes"] =
            serde_json::json!(manifest_value["total_bytes"].as_u64().unwrap() + duplicate_size);
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&manifest_value).unwrap(),
        )
        .unwrap();
        let result = verify_asset_manifest(&rel, None, false).unwrap();
        assert!(!result.valid);
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.contains("duplicate asset path")),
            "{:?}",
            result.issues
        );
        assert!(
            !result
                .issues
                .iter()
                .any(|i| i.contains("asset_count") || i.contains("total_bytes")),
            "{:?}",
            result.issues
        );

        let mut noncanonical: serde_json::Value = serde_json::from_str(&original).unwrap();
        noncanonical["assets"][0]["path"] = serde_json::json!("./README.txt");
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&noncanonical).unwrap(),
        )
        .unwrap();
        let result = verify_asset_manifest(&rel, None, false).unwrap();
        assert!(!result.valid);
        assert!(
            result.issues.iter().any(|i| i.contains("not canonical")),
            "{:?}",
            result.issues
        );

        let mut alias_dup: serde_json::Value = serde_json::from_str(&original).unwrap();
        let mut alias_entry = alias_dup["assets"][0].clone();
        alias_entry["path"] = serde_json::json!("./README.txt");
        alias_dup["assets"]
            .as_array_mut()
            .unwrap()
            .push(alias_entry);
        alias_dup["asset_count"] = serde_json::json!(2u64);
        alias_dup["total_bytes"] =
            serde_json::json!(alias_dup["total_bytes"].as_u64().unwrap() * 2);
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&alias_dup).unwrap(),
        )
        .unwrap();
        let result = verify_asset_manifest(&rel, None, false).unwrap();
        assert!(!result.valid);
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.contains("duplicate asset path")),
            "{:?}",
            result.issues
        );
        fs::write(&manifest_path, &original).unwrap();

        let mut overflow: serde_json::Value = serde_json::from_str(&original).unwrap();
        let mut second_asset = overflow["assets"][0].clone();
        second_asset["path"] = serde_json::json!("README2.txt");
        second_asset["size"] = serde_json::json!(1u64);
        overflow["assets"][0]["size"] = serde_json::json!(u64::MAX);
        overflow["assets"]
            .as_array_mut()
            .unwrap()
            .push(second_asset);
        overflow["asset_count"] = serde_json::json!(2u64);
        overflow["total_bytes"] = serde_json::json!(0u64);
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&overflow).unwrap(),
        )
        .unwrap();
        let result = verify_asset_manifest(&rel, None, false).unwrap();
        assert!(!result.valid);
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.contains("total_bytes overflow")),
            "{:?}",
            result.issues
        );
        fs::write(&manifest_path, &original).unwrap();

        let sig_path = rel.join(ASSET_SIGNATURE_FILE);
        fs::write(
            &sig_path,
            br#"{"schema_version":"1.0","schema_version":"1.0"}"#,
        )
        .unwrap();
        let result = verify_asset_manifest(&rel, None, false).unwrap();
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.contains("duplicate JSON object key")),
            "{:?}",
            result.issues
        );
        fs::write(&sig_path, b"{\"schema_version\":\"\xff\"}").unwrap();
        let result = verify_asset_manifest(&rel, None, false).unwrap();
        assert!(
            result.issues.iter().any(|i| i.contains("not valid UTF-8")),
            "{:?}",
            result.issues
        );
        let _ = fs::remove_file(&sig_path);

        let key = [9u8; ASSET_KEY_BYTES];
        let plain = tmp.path.join("plain.txt");
        write_file(&plain, "hello");
        let enc = tmp.path.join("stream.enc");
        encrypt_file(&plain, &enc, &key, b"").unwrap();
        let bytes = fs::read(&enc).unwrap();
        let magic = STREAM_MAGIC_LINE.as_bytes();
        assert!(bytes.starts_with(magic));
        let nl = bytes[magic.len()..]
            .iter()
            .position(|b| *b == b'\n')
            .unwrap()
            + magic.len();
        let header = std::str::from_utf8(&bytes[magic.len()..nl]).unwrap();
        let dup_header = format!("{{\"schema_version\":\"1.0\",{}", &header[1..]);
        let mut dup_file = magic.to_vec();
        dup_file.extend_from_slice(dup_header.as_bytes());
        dup_file.push(b'\n');
        dup_file.extend_from_slice(&bytes[nl + 1..]);
        let dup_path = tmp.path.join("stream-dup.enc");
        fs::write(&dup_path, dup_file).unwrap();
        let out = tmp.path.join("dup.out");
        let err = decrypt_file(&dup_path, &out, &key, b"").unwrap_err();
        assert!(err.contains("duplicate JSON object key"), "{err}");
        let mut bad_file = magic.to_vec();
        bad_file.extend_from_slice(b"{\"schema_version\":\"\xff\"}\n");
        bad_file.extend_from_slice(&bytes[nl + 1..]);
        let bad_path = tmp.path.join("stream-bad.enc");
        fs::write(&bad_path, bad_file).unwrap();
        let out2 = tmp.path.join("bad.out");
        let err = decrypt_file(&bad_path, &out2, &key, b"").unwrap_err();
        assert!(err.contains("not valid UTF-8"), "{err}");
    }

    #[test]
    fn verify_uses_policy_excludes_and_limits() {
        let (tmp, mut policy) = make_release("verify-policy");
        write_file(&tmp.path.join("vendor/skip.dat"), "excluded vendor asset\n");
        policy.scan.excluded_dirs.push("vendor".into());
        let manifest = build_asset_manifest(&tmp.path, &policy, "nrea-").unwrap();
        write_asset_manifest_to(&tmp.path.join(ASSET_MANIFEST_FILE), &manifest).unwrap();
        let ok = verify_asset_manifest_with_policy(&tmp.path, None, false, &policy).unwrap();
        assert!(ok.valid, "{:?}", ok.issues);
        let default_verify = verify_asset_manifest(&tmp.path, None, false).unwrap();
        assert!(
            !default_verify.valid,
            "default walk must see the excluded vendor file as unexpected"
        );
        policy.limits.max_files = 1;
        let limited = verify_asset_manifest_with_policy(&tmp.path, None, false, &policy);
        assert!(
            limited.is_err() || limited.as_ref().map(|r| !r.valid).unwrap_or(false),
            "truncated policy walk must fail closed: {limited:?}"
        );
    }
}
