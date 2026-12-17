use nrea_core::fsutil::sha256_file;
use nrea_core::json::parse_unique_json_bytes;
use nrea_core::model::Manifest;
use nrea_core::policy::Policy;
use nrea_integrity::canonical_manifest_bytes;
use nrea_scan::{godot::scan_pck_file, jar::scan_jar_file};
use std::path::Path;

const INVENTORY: &[u8] = include_bytes!("../../../fixtures/archive-contract/nrea-manifest.json");
const ARCHIVES: [&str; 6] = [
    "android-demo/release/nrea-android-demo.apk",
    "electron-demo/resources/app.asar",
    "godot-demo/release/game.pck",
    "ios-demo/release/nrea-ios-demo.ipa",
    "java-demo/release/app.jar",
    "unreal-demo/release/Game/Content/Paks/Game-Windows.pak",
];

#[test]
fn archive_inventory_round_trips_and_matches_parser_coverage() {
    let mut manifest: Manifest = parse_unique_json_bytes(INVENTORY).unwrap();
    assert_eq!(manifest.files.len(), ARCHIVES.len());
    assert!(manifest.total_bytes <= 32 * 1024);
    assert_eq!(canonical_manifest_bytes(&manifest).unwrap(), INVENTORY);
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let policy = Policy::default();
    for (entry, name) in manifest.files.iter().zip(ARCHIVES) {
        assert_eq!(entry.path, name);
        let path = fixtures.join(name);
        let metadata = path.symlink_metadata().unwrap();
        assert!(metadata.is_file() && metadata.len() <= 8192, "{name}");
        let (digest, size) = sha256_file(&path).unwrap();
        assert_eq!(size, entry.size, "{name}");
        assert_eq!(digest, entry.sha256, "{name}");
        if name.ends_with(".jar") {
            let audit = scan_jar_file(name, &path, &policy).unwrap();
            assert!(!audit.truncated && !audit.incomplete, "{:?}", audit.notes);
            assert_eq!(
                (audit.entries, audit.class_files, audit.inspected_entries),
                (7, 3, 3)
            );
        } else if name.ends_with(".pck") {
            let audit = scan_pck_file(name, &path, &policy).unwrap();
            assert!(!audit.truncated && !audit.incomplete, "{:?}", audit.notes);
            assert_eq!((audit.entries, audit.inspected_entries), (10, 6));
        }
    }
    manifest.files.reverse();
    let compact = serde_json::to_vec(&manifest).unwrap();
    let reordered: Manifest = parse_unique_json_bytes(&compact).unwrap();
    assert_eq!(canonical_manifest_bytes(&reordered).unwrap(), INVENTORY);
}
