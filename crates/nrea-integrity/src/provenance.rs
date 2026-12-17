//! Signed release provenance: an in-toto Statement v1 / SLSA-style provenance
//! attestation bound to the NREA manifest and signed with Ed25519.

use crate::manifest::{is_metadata_file, manifest_semantic_issues};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use nrea_core::fsutil::{
    is_link_or_reparse, path_label, reject_link_components, sha256_bytes, utc_now, write_atomic,
};
use nrea_core::json::parse_unique_json;
use nrea_core::model::Manifest;
use nrea_core::policy::Policy;
use nrea_core::{MANIFEST_FILE, TOOL_NAME, TOOL_VERSION};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;

fn read_bounded(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    reject_link_components(path).map_err(|e| format!("read {label}: {e}"))?;
    let meta = fs::symlink_metadata(path).map_err(|e| format!("read {label}: {e}"))?;
    if is_link_or_reparse(&meta) || !meta.is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    let file = fs::File::open(path).map_err(|e| format!("read {label}: {e}"))?;
    let opened = file.metadata().map_err(|e| format!("read {label}: {e}"))?;
    if !opened.is_file() || opened.len() > MAX_METADATA_BYTES {
        return Err(format!(
            "{label} exceeds size limit ({MAX_METADATA_BYTES} bytes)"
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {label}: {e}"))?;
    if bytes.len() as u64 > MAX_METADATA_BYTES {
        return Err(format!(
            "{label} exceeds size limit ({MAX_METADATA_BYTES} bytes)"
        ));
    }
    Ok(bytes)
}

/// File name written at the root of a prepared release directory.
pub const PROVENANCE_FILE: &str = "nrea-provenance.json";
pub const PROVENANCE_SCHEMA_VERSION: &str = "1.0";
pub const PROVENANCE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const SLSA_PROVENANCE_PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";
pub const NREA_BUILD_TYPE: &str = "https://github.com/dolev159/Nrea/attest/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    pub name: String,
    /// Digest set keyed by algorithm, e.g. `sha256` -> lowercase hex digest.
    pub digest: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolIdentity {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalParameters {
    pub profile: String,
    pub policy_name: String,
    pub tool: ToolIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    pub file_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildDefinition {
    pub build_type: String,
    pub external_parameters: ExternalParameters,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Builder {
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunMetadata {
    pub invocation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_on: Option<String>,
    pub generated_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunDetails {
    pub builder: Builder,
    pub metadata: RunMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenancePredicate {
    pub build_definition: BuildDefinition,
    pub run_details: RunDetails,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub _type: String,
    pub subject: Vec<Subject>,
    pub predicate_type: String,
    pub predicate: ProvenancePredicate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceEnvelope {
    pub schema_version: String,
    pub payload_type: String,
    pub public_key: String,
    pub statement_sha256: String,
    pub signature: String,
    pub statement: InTotoStatement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceVerification {
    pub present: bool,
    pub valid: bool,
    pub signature_valid: Option<bool>,
    pub signature_trusted: Option<bool>,
    pub subject_digest_matches_manifest: bool,
    pub issues: Vec<String>,
    pub notes: Vec<String>,
}

/// Deterministic bytes signed by Ed25519: compact JSON of the statement.
///
/// Struct field order is fixed and digest maps are `BTreeMap`s, so the same
/// statement always serializes to identical bytes.
pub fn canonical_statement_bytes(statement: &InTotoStatement) -> Result<Vec<u8>, String> {
    serde_json::to_string(statement)
        .map(String::into_bytes)
        .map_err(|e| format!("serialize statement: {e}"))
}

/// Build an in-toto Statement v1 / SLSA-style provenance statement for the
/// prepared release at `root`.
///
/// The manifest (`nrea-manifest.json`) must already exist. The subject digest
/// is the SHA-256 of the raw manifest file bytes on disk, so any change to the
/// manifest file (even whitespace) breaks the binding.
pub fn create_statement(
    root: &Path,
    policy: &Policy,
    metadata_prefix: &str,
) -> Result<InTotoStatement, String> {
    let manifest_path = root.join(MANIFEST_FILE);
    if !manifest_path.is_file() {
        return Err(format!(
            "{MANIFEST_FILE} not found in '{}'; run `nrea protect` before `nrea attest`",
            path_label(root)
        ));
    }
    let manifest_bytes = read_bounded(&manifest_path, MANIFEST_FILE)?;
    let manifest: Manifest = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| format!("{MANIFEST_FILE} is not valid UTF-8"))
        .and_then(|text| {
            let value =
                parse_unique_json(text).map_err(|e| format!("parse {MANIFEST_FILE}: {e}"))?;
            serde_json::from_value(value).map_err(|e| format!("parse {MANIFEST_FILE}: {e}"))
        })?;
    let semantic_issues = manifest_semantic_issues(&manifest);
    if !semantic_issues.is_empty() {
        return Err(semantic_issues.join("; "));
    }
    let manifest_sha256 = sha256_bytes(&manifest_bytes);
    let file_count = manifest
        .files
        .iter()
        .filter(|entry| !is_metadata_file(&entry.path, metadata_prefix))
        .count();
    let generated_utc = utc_now();
    let root_label = path_label(root);
    let invocation_seed = format!("{manifest_sha256}:{generated_utc}");
    let invocation_id = format!("nrea-{}", &sha256_bytes(invocation_seed.as_bytes())[..32]);
    let mut digest = BTreeMap::new();
    digest.insert("sha256".to_string(), manifest_sha256.clone());
    Ok(InTotoStatement {
        _type: IN_TOTO_STATEMENT_TYPE.into(),
        subject: vec![Subject {
            name: root_label,
            digest,
        }],
        predicate_type: SLSA_PROVENANCE_PREDICATE_TYPE.into(),
        predicate: ProvenancePredicate {
            build_definition: BuildDefinition {
                build_type: NREA_BUILD_TYPE.into(),
                external_parameters: ExternalParameters {
                    profile: policy.profile.as_str().into(),
                    policy_name: policy.name.clone(),
                    tool: ToolIdentity {
                        name: TOOL_NAME.into(),
                        version: TOOL_VERSION.into(),
                    },
                    manifest_sha256: Some(manifest_sha256),
                    file_count,
                },
            },
            run_details: RunDetails {
                builder: Builder {
                    id: TOOL_NAME.into(),
                },
                metadata: RunMetadata {
                    invocation_id,
                    started_on: None,
                    generated_utc,
                },
            },
        },
    })
}

/// Sign the canonical statement bytes with Ed25519 and wrap them in a
/// verifiable provenance envelope.
pub fn sign_statement(
    statement: &InTotoStatement,
    key: &SigningKey,
) -> Result<ProvenanceEnvelope, String> {
    let bytes = canonical_statement_bytes(statement)?;
    let statement_sha256 = sha256_bytes(&bytes);
    let sig = key.sign(&bytes);
    Ok(ProvenanceEnvelope {
        schema_version: PROVENANCE_SCHEMA_VERSION.into(),
        payload_type: PROVENANCE_PAYLOAD_TYPE.into(),
        public_key: hex::encode(key.verifying_key().to_bytes()),
        statement_sha256,
        signature: hex::encode(sig.to_bytes()),
        statement: statement.clone(),
    })
}

/// Write `nrea-provenance.json` at the root of the prepared release.
pub fn write_provenance(root: &Path, env: &ProvenanceEnvelope) -> Result<(), String> {
    let text = serde_json::to_string_pretty(env).map_err(|e| e.to_string())?;
    write_atomic(&root.join(PROVENANCE_FILE), format!("{text}\n").as_bytes())
}

/// Read the provenance envelope from the root of a prepared release.
pub fn read_provenance(root: &Path) -> Result<ProvenanceEnvelope, String> {
    let path = root.join(PROVENANCE_FILE);
    let bytes = read_bounded(&path, PROVENANCE_FILE)?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| format!("{PROVENANCE_FILE} is not valid UTF-8"))?;
    let value = parse_unique_json(text).map_err(|e| format!("parse {PROVENANCE_FILE}: {e}"))?;
    serde_json::from_value(value).map_err(|e| format!("parse {PROVENANCE_FILE}: {e}"))
}

/// Verify the provenance attestation in `root`.
///
/// Checks the envelope schema version and payload type, the in-toto statement
/// and SLSA predicate types, the canonical statement hash, the binding between
/// the manifest file bytes and the statement subject, and the Ed25519
/// signature. When `trusted_public_key` is supplied it must match the embedded
/// key; otherwise the signature is only checked against the embedded key and
/// `signature_trusted` stays `None` with an explanatory note.
pub fn verify_provenance(
    root: &Path,
    trusted_public_key: Option<&VerifyingKey>,
    require_signature: bool,
) -> Result<ProvenanceVerification, String> {
    let path = root.join(PROVENANCE_FILE);
    let mut issues: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let signature_valid: Option<bool>;
    let mut signature_trusted: Option<bool> = None;
    let mut subject_digest_matches_manifest = false;

    if !path.is_file() {
        if require_signature {
            issues.push(format!(
                "[provenance_invalid] {PROVENANCE_FILE}: provenance file is missing"
            ));
        } else {
            notes.push(format!(
                "{PROVENANCE_FILE} is not present; provenance was not checked."
            ));
        }
        return Ok(ProvenanceVerification {
            present: false,
            valid: false,
            signature_valid: None,
            signature_trusted: None,
            subject_digest_matches_manifest: false,
            issues,
            notes,
        });
    }

    let env: ProvenanceEnvelope = match read_bounded(&path, PROVENANCE_FILE).and_then(|bytes| {
        let text =
            std::str::from_utf8(&bytes).map_err(|_| "provenance is not valid UTF-8".to_string())?;
        let value = parse_unique_json(text).map_err(|e| format!("parse provenance: {e}"))?;
        serde_json::from_value::<ProvenanceEnvelope>(value)
            .map_err(|e| format!("parse provenance: {e}"))
    }) {
        Ok(env) => env,
        Err(e) => {
            issues.push(format!("[provenance_invalid] {PROVENANCE_FILE}: {e}"));
            return Ok(ProvenanceVerification {
                present: true,
                valid: false,
                signature_valid: None,
                signature_trusted: None,
                subject_digest_matches_manifest: false,
                issues,
                notes,
            });
        }
    };

    if env.schema_version != PROVENANCE_SCHEMA_VERSION {
        issues.push(format!(
            "[provenance_invalid] unsupported schema_version '{}' (expected {PROVENANCE_SCHEMA_VERSION})",
            env.schema_version
        ));
    }
    if env.payload_type != PROVENANCE_PAYLOAD_TYPE {
        issues.push(format!(
            "[provenance_invalid] unsupported payload_type '{}' (expected {PROVENANCE_PAYLOAD_TYPE})",
            env.payload_type
        ));
    }
    if env.statement._type != IN_TOTO_STATEMENT_TYPE {
        issues.push(format!(
            "[provenance_invalid] unsupported statement _type '{}' (expected {IN_TOTO_STATEMENT_TYPE})",
            env.statement._type
        ));
    }
    if env.statement.predicate_type != SLSA_PROVENANCE_PREDICATE_TYPE {
        issues.push(format!(
            "[provenance_invalid] unsupported predicate_type '{}' (expected {SLSA_PROVENANCE_PREDICATE_TYPE})",
            env.statement.predicate_type
        ));
    }

    let canonical = canonical_statement_bytes(&env.statement)?;
    let computed_statement_sha = sha256_bytes(&canonical);
    if computed_statement_sha != env.statement_sha256 {
        issues.push(format!(
            "[provenance_invalid] statement_sha256 does not match canonical statement bytes (envelope {}, computed {})",
            env.statement_sha256, computed_statement_sha
        ));
    }

    let manifest_path = root.join(MANIFEST_FILE);
    let manifest_sha = if manifest_path.is_file() {
        match read_bounded(&manifest_path, MANIFEST_FILE) {
            Ok(bytes) => Some(sha256_bytes(&bytes)),
            Err(e) => {
                issues.push(format!(
                    "[provenance_invalid] cannot read {MANIFEST_FILE}: {e}"
                ));
                None
            }
        }
    } else {
        issues.push(format!(
            "[provenance_invalid] {MANIFEST_FILE}: manifest file is missing"
        ));
        None
    };

    if let Some(manifest_sha) = &manifest_sha {
        let subject_match = env.statement.subject.iter().any(|s| {
            s.digest
                .get("sha256")
                .map(|d| d == manifest_sha)
                .unwrap_or(false)
        });
        subject_digest_matches_manifest = subject_match;
        if !subject_match {
            issues.push(format!(
                "[provenance_invalid] subject sha256 digest does not match {MANIFEST_FILE} bytes ({manifest_sha})"
            ));
        }
        if let Some(pred_sha) = &env
            .statement
            .predicate
            .build_definition
            .external_parameters
            .manifest_sha256
        {
            if pred_sha != manifest_sha {
                issues.push(format!(
                    "[provenance_invalid] predicate manifest_sha256 does not match {MANIFEST_FILE} bytes"
                ));
            }
        }
    }

    let embedded = match hex::decode(env.public_key.trim()) {
        Ok(bytes) => match <[u8; 32]>::try_from(bytes) {
            Ok(arr) => match VerifyingKey::from_bytes(&arr) {
                Ok(k) => Some(k),
                Err(e) => {
                    issues.push(format!("[provenance_invalid] invalid public_key: {e}"));
                    None
                }
            },
            Err(_) => {
                issues.push("[provenance_invalid] public_key must be 32 bytes".into());
                None
            }
        },
        Err(_) => {
            issues.push("[provenance_invalid] public_key is not valid hex".into());
            None
        }
    };

    if let Some(embedded) = &embedded {
        if let Some(trusted) = trusted_public_key {
            if trusted.to_bytes() == embedded.to_bytes() {
                signature_trusted = Some(true);
            } else {
                signature_trusted = Some(false);
                issues.push(
                    "[provenance_invalid] provenance was signed with a different public key than the trusted key"
                        .into(),
                );
            }
        }
        let sig = hex::decode(env.signature.trim())
            .ok()
            .and_then(|b| <[u8; 64]>::try_from(b).ok())
            .map(|arr| Signature::from_bytes(&arr));
        match sig {
            Some(sig) => match embedded.verify(&canonical, &sig) {
                Ok(()) => {
                    signature_valid = Some(true);
                    if trusted_public_key.is_none() {
                        notes.push(
                            "Provenance signature is cryptographically valid against the embedded public key, but no trusted --public-key was supplied. Pass --public-key to establish trust."
                                .into(),
                        );
                    }
                }
                Err(_) => {
                    signature_valid = Some(false);
                    issues.push(
                        "[provenance_invalid] Ed25519 signature verification over the canonical statement failed"
                            .into(),
                    );
                }
            },
            None => {
                signature_valid = Some(false);
                issues.push(
                    "[provenance_invalid] signature must be 128 hex characters (64 bytes)".into(),
                );
            }
        }
    } else {
        signature_valid = Some(false);
    }

    if signature_valid == Some(true) && signature_trusted.is_none() {
        if require_signature {
            issues.push(
                "[provenance_untrusted] provenance signature is valid only against the embedded public key; pass --public-key to establish publisher trust".into(),
            );
        } else {
            notes.push(
                "Provenance signature is cryptographically valid against the embedded public key, but no trusted --public-key was supplied; publisher trust is not established.".into(),
            );
        }
    }
    let valid = issues.is_empty()
        && signature_valid == Some(true)
        && signature_trusted != Some(false)
        && (!require_signature || signature_trusted == Some(true))
        && subject_digest_matches_manifest;

    Ok(ProvenanceVerification {
        present: true,
        valid,
        signature_valid,
        signature_trusted,
        subject_digest_matches_manifest,
        issues,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{build_manifest, write_manifest};
    use nrea_core::fsutil::WalkOptions;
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
                "nrea-prov-{}-{}-{}",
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

    fn prepared_release(tag: &str) -> (TempDir, Policy, SigningKey) {
        let tmp = TempDir::new(tag);
        fs::write(tmp.path.join("runtime.bin"), b"runtime-data").unwrap();
        fs::create_dir_all(tmp.path.join("bin")).unwrap();
        fs::write(tmp.path.join("bin/app.dat"), b"asset-data").unwrap();
        let policy = Policy::for_profile(Profile::Standard);
        let opts = WalkOptions {
            compute_hashes: true,
            ..WalkOptions::default()
        };
        let manifest = build_manifest(&tmp.path, &policy.protect.metadata_prefix, &opts).unwrap();
        write_manifest(&tmp.path, &manifest).unwrap();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        (tmp, policy, key)
    }

    #[test]
    fn canonical_bytes_are_deterministic_and_signature_roundtrips() {
        let (tmp, policy, key) = prepared_release("roundtrip");
        let statement =
            create_statement(&tmp.path, &policy, &policy.protect.metadata_prefix).unwrap();
        let bytes_a = canonical_statement_bytes(&statement).unwrap();
        let bytes_b = canonical_statement_bytes(&statement).unwrap();
        assert_eq!(bytes_a, bytes_b);
        let text = String::from_utf8(bytes_a.clone()).unwrap();
        assert!(text.contains("\"_type\":\"https://in-toto.io/Statement/v1\""));
        assert!(text.contains("\"predicate_type\":\"https://slsa.dev/provenance/v1\""));
        assert!(!text.contains(&tmp.path.display().to_string()));

        let env = sign_statement(&statement, &key).unwrap();
        assert_eq!(env.schema_version, "1.0");
        assert_eq!(env.payload_type, "application/vnd.in-toto+json");
        assert_eq!(env.statement_sha256, sha256_bytes(&bytes_a));
        write_provenance(&tmp.path, &env).unwrap();
        assert!(tmp.path.join(PROVENANCE_FILE).is_file());

        let vk = key.verifying_key();
        let result = verify_provenance(&tmp.path, Some(&vk), true).unwrap();
        assert!(result.present);
        assert!(result.valid, "issues: {:?}", result.issues);
        assert_eq!(result.signature_valid, Some(true));
        assert_eq!(result.signature_trusted, Some(true));
        assert!(result.subject_digest_matches_manifest);
        assert!(result.issues.is_empty());
    }

    #[test]
    fn embedded_key_verifies_but_is_untrusted_without_trusted_key() {
        let (tmp, policy, key) = prepared_release("untrusted");
        let statement =
            create_statement(&tmp.path, &policy, &policy.protect.metadata_prefix).unwrap();
        let env = sign_statement(&statement, &key).unwrap();
        write_provenance(&tmp.path, &env).unwrap();
        let result = verify_provenance(&tmp.path, None, true).unwrap();
        assert!(!result.valid);
        assert_eq!(result.signature_valid, Some(true));
        assert_eq!(result.signature_trusted, None);
        assert!(result
            .issues
            .iter()
            .any(|i| i.contains("provenance_untrusted")));
    }

    #[test]
    fn wrong_trusted_key_fails() {
        let (tmp, policy, key) = prepared_release("wrongkey");
        let statement =
            create_statement(&tmp.path, &policy, &policy.protect.metadata_prefix).unwrap();
        let env = sign_statement(&statement, &key).unwrap();
        write_provenance(&tmp.path, &env).unwrap();
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let result = verify_provenance(&tmp.path, Some(&other.verifying_key()), true).unwrap();
        assert!(!result.valid);
        assert_eq!(result.signature_trusted, Some(false));
        assert!(!result.issues.is_empty());
    }

    #[test]
    fn tampered_statement_and_manifest_are_detected() {
        let (tmp, policy, key) = prepared_release("tamper");
        let statement =
            create_statement(&tmp.path, &policy, &policy.protect.metadata_prefix).unwrap();
        let env = sign_statement(&statement, &key).unwrap();
        write_provenance(&tmp.path, &env).unwrap();
        let vk = key.verifying_key();

        // Tamper the statement inside the envelope.
        let prov_path = tmp.path.join(PROVENANCE_FILE);
        let original = fs::read(&prov_path).unwrap();
        let mut tampered: ProvenanceEnvelope = serde_json::from_slice(&original).unwrap();
        tampered
            .statement
            .predicate
            .build_definition
            .external_parameters
            .profile = "tampered".into();
        fs::write(&prov_path, serde_json::to_string_pretty(&tampered).unwrap()).unwrap();
        let result = verify_provenance(&tmp.path, Some(&vk), true).unwrap();
        assert!(!result.valid);
        assert_eq!(result.signature_valid, Some(false));
        fs::write(&prov_path, &original).unwrap();

        // Append whitespace to the manifest: manifest JSON still parses, but
        // the raw manifest file bytes no longer match the subject digest.
        let manifest_path = tmp.path.join(MANIFEST_FILE);
        let manifest_bytes = fs::read(&manifest_path).unwrap();
        let mut extended = manifest_bytes.clone();
        extended.extend_from_slice(b"\n");
        fs::write(&manifest_path, &extended).unwrap();
        let result = verify_provenance(&tmp.path, Some(&vk), true).unwrap();
        assert!(!result.valid);
        assert!(!result.subject_digest_matches_manifest);
        assert_eq!(result.signature_valid, Some(true));
        assert!(result
            .issues
            .iter()
            .any(|i| i.contains("subject sha256 digest")));
    }

    #[test]
    fn missing_provenance_reports_presence_and_required_issue() {
        let (tmp, _policy, _key) = prepared_release("missing");
        let optional = verify_provenance(&tmp.path, None, false).unwrap();
        assert!(!optional.present);
        assert!(!optional.valid);
        assert!(optional.issues.is_empty());
        let required = verify_provenance(&tmp.path, None, true).unwrap();
        assert!(!required.present);
        assert!(!required.valid);
        assert!(required
            .issues
            .iter()
            .any(|i| i.contains("provenance_invalid")));
    }
}
