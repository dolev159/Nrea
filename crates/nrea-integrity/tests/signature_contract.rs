use ed25519_dalek::VerifyingKey;
use nrea_core::json::parse_unique_json_bytes;
use nrea_core::model::{Manifest, SignatureEnvelope};
use nrea_integrity::{canonical_manifest_bytes, verify_manifest_bytes};

const MANIFEST: &[u8] = include_bytes!("../../../fixtures/archive-contract/nrea-manifest.json");
const ENVELOPE: &[u8] = include_bytes!("../../../fixtures/archive-contract/nrea-manifest.sig.json");

#[test]
fn fixed_signature_verifies_against_canonical_inventory() {
    let mut manifest: Manifest = parse_unique_json_bytes(MANIFEST).unwrap();
    let envelope: SignatureEnvelope = parse_unique_json_bytes(ENVELOPE).unwrap();
    let public_bytes: [u8; 32] = hex::decode(&envelope.public_key)
        .unwrap()
        .try_into()
        .unwrap();
    let pin = VerifyingKey::from_bytes(&public_bytes).unwrap();
    manifest.files.reverse();
    let canonical = canonical_manifest_bytes(&manifest).unwrap();
    assert_eq!(canonical, MANIFEST);
    verify_manifest_bytes(&canonical, &envelope, Some(&pin)).unwrap();
    let compact = serde_json::to_vec(&manifest).unwrap();
    assert!(verify_manifest_bytes(&compact, &envelope, Some(&pin)).is_err());
    manifest.files[0].size += 1;
    let changed = canonical_manifest_bytes(&manifest).unwrap();
    assert!(verify_manifest_bytes(&changed, &envelope, Some(&pin)).is_err());
}

#[test]
fn unsupported_envelope_versions_fail_even_with_a_valid_signature() {
    let mut envelope: SignatureEnvelope = parse_unique_json_bytes(ENVELOPE).unwrap();
    verify_manifest_bytes(MANIFEST, &envelope, None).unwrap();
    for version in ["", "1.1", "2.0"] {
        envelope.schema_version = version.into();
        let error = verify_manifest_bytes(MANIFEST, &envelope, None).unwrap_err();
        assert!(error.contains("schema_version"), "{error}");
    }
}
