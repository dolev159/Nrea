use ed25519_dalek::SigningKey;
use getrandom::SysRng;
use nrea_core::fsutil::sha256_bytes;
use nrea_core::json::parse_unique_json_bytes;
use nrea_core::model::{FileRecord, Manifest, SignatureEnvelope};
use nrea_integrity::{canonical_manifest_bytes, sign_manifest, verify_manifest_bytes};
use rand_core::UnwrapErr;

fn inventory() -> Manifest {
    let files = [("\u{e000}.bin", &[0, 255][..]), ("🚀.txt", &[][..])]
        .into_iter()
        .map(|(path, bytes)| FileRecord {
            path: path.into(),
            size: bytes.len() as u64,
            sha256: sha256_bytes(bytes),
        })
        .collect();
    Manifest {
        schema_version: "1.0".into(),
        algorithm: "sha256".into(),
        file_count: 2,
        total_bytes: 2,
        files,
    }
}

fn encodings(value: serde_json::Value) -> [String; 3] {
    let compact = value.to_string();
    let escaped = compact
        .replace('\u{e000}', "\\ue000")
        .replace('🚀', "\\ud83d\\ude80")
        .replace('/', "\\/");
    let pretty = serde_json::to_string_pretty(&value).unwrap();
    [
        compact,
        escaped,
        format!("{}\r\n", pretty.replace('\n', "\r\n")),
    ]
}

#[test]
fn equivalent_json_encodings_keep_the_same_signed_bytes() {
    let mut manifest = inventory();
    let key = SigningKey::generate(&mut UnwrapErr(SysRng));
    let canonical = canonical_manifest_bytes(&manifest).unwrap();
    let signature = sign_manifest(&manifest, &key).unwrap();
    let mut envelope = serde_json::to_value(&signature).unwrap();
    envelope["extension"] = "optional/🚀".into();
    let signatures = encodings(envelope);
    for _ in 0..2 {
        manifest.files.reverse();
        let mut candidate = serde_json::to_value(&manifest).unwrap();
        candidate["extension"] = "optional/🚀".into();
        for wire in encodings(candidate) {
            let parsed: Manifest = parse_unique_json_bytes(wire.as_bytes()).unwrap();
            assert_eq!(parsed, manifest);
            let bytes = canonical_manifest_bytes(&parsed).unwrap();
            assert_eq!(bytes, canonical);
            assert_eq!(sign_manifest(&parsed, &key).unwrap(), signature);
            for encoded in &signatures {
                let parsed: SignatureEnvelope =
                    parse_unique_json_bytes(encoded.as_bytes()).unwrap();
                assert_eq!(parsed, signature);
                verify_manifest_bytes(&bytes, &parsed, Some(&key.verifying_key())).unwrap();
            }
        }
    }
}
