use ed25519_dalek::VerifyingKey;
use nrea_core::json::parse_unique_json_bytes;
use nrea_core::model::{Manifest, SignatureEnvelope};
use nrea_integrity::{canonical_manifest_bytes, verify_manifest_bytes};
use serde::de::DeserializeOwned;
use serde::Serialize;

const INVENTORY: &[u8] = include_bytes!("../../../fixtures/archive-contract/nrea-manifest.json");
const ENVELOPE: &[u8] = include_bytes!("data/archive-signature.json");

fn fixture() -> (Manifest, SignatureEnvelope, VerifyingKey) {
    let manifest: Manifest = parse_unique_json_bytes(INVENTORY).unwrap();
    let envelope: SignatureEnvelope = parse_unique_json_bytes(ENVELOPE).unwrap();
    let bytes = hex::decode(&envelope.public_key).unwrap();
    let key = VerifyingKey::from_bytes(&bytes.try_into().unwrap()).unwrap();
    verify_manifest_bytes(INVENTORY, &envelope, Some(&key)).unwrap();
    (manifest, envelope, key)
}

fn check_wire<T: DeserializeOwned + Serialize>(value: &T) {
    let mut wire = serde_json::to_vec(value).unwrap();
    assert!(parse_unique_json_bytes::<T>(&wire).is_ok());
    for offset in 0..wire.len() {
        assert!(parse_unique_json_bytes::<T>(&wire[..offset]).is_err());
        let original = wire[offset];
        wire[offset] = 0xff;
        assert!(parse_unique_json_bytes::<T>(&wire).is_err());
        wire[offset] = original;
    }
    wire.extend_from_slice(b"\r\n\t ");
    assert!(parse_unique_json_bytes::<T>(&wire).is_ok());
    wire.extend_from_slice(b"{}");
    assert!(parse_unique_json_bytes::<T>(&wire).is_err());
}

#[test]
fn compact_documents_require_a_complete_single_object() {
    let (manifest, envelope, _) = fixture();
    check_wire(&manifest);
    check_wire(&envelope);
}

#[test]
fn escaped_duplicate_names_are_not_extensions() {
    let manifest = std::str::from_utf8(INVENTORY).unwrap();
    let extra = r#""s\u0069ze": 0, "size":"#;
    let duplicate = manifest.replacen("\"size\":", extra, 1);
    assert!(parse_unique_json_bytes::<Manifest>(duplicate.as_bytes()).is_err());
    let envelope = std::str::from_utf8(ENVELOPE).unwrap();
    let extra = r#""sign\u0061ture": "", "signature":"#;
    let duplicate = envelope.replacen("\"signature\":", extra, 1);
    assert!(parse_unique_json_bytes::<SignatureEnvelope>(duplicate.as_bytes()).is_err());
}

#[test]
fn each_inventory_record_is_bound_to_the_signature() {
    let (manifest, envelope, key) = fixture();
    for index in 0..manifest.files.len() {
        let mut changed = manifest.clone();
        changed.files[index].size += 1;
        let bytes = canonical_manifest_bytes(&changed).unwrap();
        let parsed: Manifest = parse_unique_json_bytes(&bytes).unwrap();
        assert_eq!(parsed.total_bytes, manifest.total_bytes + 1);
        assert!(verify_manifest_bytes(&bytes, &envelope, Some(&key)).is_err());
    }
}

#[test]
fn changing_any_hex_digit_breaks_pinned_verification() {
    let (_, envelope, key) = fixture();
    let original = serde_json::to_value(envelope).unwrap();
    for field in ["public_key", "manifest_sha256", "signature"] {
        let digits = original[field].as_str().unwrap();
        for (offset, digit) in digits.bytes().enumerate() {
            let mut changed = digits.to_owned();
            let replacement = if digit == b'0' { "1" } else { "0" };
            changed.replace_range(offset..=offset, replacement);
            let mut document = original.clone();
            document[field] = changed.into();
            let bytes = serde_json::to_vec(&document).unwrap();
            let parsed: SignatureEnvelope = parse_unique_json_bytes(&bytes).unwrap();
            let result = verify_manifest_bytes(INVENTORY, &parsed, Some(&key));
            assert!(result.is_err(), "{field} digit {offset}");
        }
    }
}
