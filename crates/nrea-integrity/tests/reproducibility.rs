use ed25519_dalek::SigningKey;
use getrandom::SysRng;
use nrea_core::METADATA_PREFIX;
use nrea_integrity::manifest::default_walk_opts;
use nrea_integrity::{build_manifest, canonical_manifest_bytes, sign_manifest, write_manifest};
use rand_core::{Rng, UnwrapErr};
use std::fs;
use std::path::PathBuf;

const EMPTY: &[u8] = include_bytes!("../../../fixtures/manifest-contract/empty.json");
const NESTED: &[u8] = include_bytes!("../../../fixtures/manifest-contract/nested.json");

struct Release(PathBuf);

impl Drop for Release {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn creation_order_and_hash_strategy_do_not_change_signed_inventory() {
    let binary: Vec<u8> = (0..=255).collect();
    let mut entries: [(&str, &[u8]); 5] = [
        ("Z.bin", &binary),
        ("assets-1.txt", b""),
        ("assets/nrea-banner.txt", b"hello\r\n"),
        ("assets/scene 10.txt", b"hello\n"),
        ("assets/scene 2.txt", b"hello\n"),
    ];
    let mut rng = UnwrapErr(SysRng);
    let key = SigningKey::generate(&mut rng);
    let mut signatures = Vec::new();
    for compute_hashes in [false, true] {
        let path = std::env::temp_dir().join(format!("nrea-contract-{}", rng.next_u64()));
        fs::create_dir(&path).unwrap();
        let root = Release(path.canonicalize().unwrap());
        let mut options = default_walk_opts();
        options.compute_hashes = compute_hashes;
        let inventory = || build_manifest(&root.0, METADATA_PREFIX, &options).unwrap();
        fs::create_dir(root.0.join("assets")).unwrap();
        fs::write(root.0.join("nrea-actions.json"), b"{}").unwrap();
        assert_eq!(canonical_manifest_bytes(&inventory()).unwrap(), EMPTY);
        for (name, data) in entries {
            fs::write(root.0.join(name), data).unwrap();
        }
        let manifest = inventory();
        assert_eq!(canonical_manifest_bytes(&manifest).unwrap(), NESTED);
        write_manifest(&root.0, &manifest).unwrap();
        assert_eq!(fs::read(root.0.join("nrea-manifest.json")).unwrap(), NESTED);
        assert_eq!(inventory(), manifest);
        signatures.push(sign_manifest(&manifest, &key).unwrap());
        entries.reverse();
    }
    assert_eq!(signatures[0], signatures[1]);
}
