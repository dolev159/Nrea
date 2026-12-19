use ed25519_dalek::SigningKey;
use getrandom::SysRng;
use nrea_core::json::parse_unique_json_bytes;
use nrea_core::model::{Manifest, SignatureEnvelope};
use nrea_integrity::{canonical_manifest_bytes, sign_manifest, verify_manifest_bytes};
use rand_core::UnwrapErr;

const INVENTORY: &[u8] = include_bytes!("../../../fixtures/archive-contract/nrea-manifest.json");

#[test]
fn publisher_rollover_binds_key_signature_and_archive_paths() {
    let mut manifest: Manifest = parse_unique_json_bytes(INVENTORY).unwrap();
    let keys = [(); 2].map(|_| SigningKey::generate(&mut UnwrapErr(SysRng)));
    let pins = keys.each_ref().map(SigningKey::verifying_key);
    assert_ne!(pins[0], pins[1]);
    let envelopes = keys
        .each_ref()
        .map(|key| sign_manifest(&manifest, key).unwrap());
    manifest.files.reverse();
    let wire = serde_json::to_vec(&manifest).unwrap();
    let parsed: Manifest = parse_unique_json_bytes(&wire).unwrap();
    assert_eq!(canonical_manifest_bytes(&parsed).unwrap(), INVENTORY);

    for (embedded, template) in envelopes.iter().enumerate() {
        for (signer, source) in envelopes.iter().enumerate() {
            let mut candidate = template.clone();
            candidate.signature.clone_from(&source.signature);
            let wire = serde_json::to_vec(&candidate).unwrap();
            let envelope: SignatureEnvelope = parse_unique_json_bytes(&wire).unwrap();
            for (trusted, pin) in pins.iter().enumerate() {
                let result = verify_manifest_bytes(INVENTORY, &envelope, Some(pin));
                let valid = embedded == signer && signer == trusted;
                assert_eq!(result.is_ok(), valid, "{embedded}/{signer}/{trusted}");
            }
        }
    }

    for (index, record) in parsed.files.iter().enumerate() {
        for (other, peer) in parsed.files.iter().enumerate().skip(index + 1) {
            let mut renamed = parsed.clone();
            renamed.files[index].path.clone_from(&peer.path);
            renamed.files[other].path.clone_from(&record.path);
            let bytes = canonical_manifest_bytes(&renamed).unwrap();
            assert_ne!(bytes, INVENTORY);
            for (envelope, pin) in envelopes.iter().zip(&pins) {
                assert!(verify_manifest_bytes(&bytes, envelope, Some(pin)).is_err());
            }
        }
    }
}
