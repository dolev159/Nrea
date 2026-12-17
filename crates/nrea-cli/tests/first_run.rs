use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct Demo(PathBuf);

impl Demo {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nrea first run {} {nonce}", std::process::id()));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        builder.create(&root).unwrap();
        Self(root)
    }

    fn run(&self, args: &str, expected: i32) {
        let result = Command::new(env!("CARGO_BIN_EXE_nrea"))
            .args(args.split_ascii_whitespace())
            .current_dir(&self.0)
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(expected),
            "{args}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    fn report(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.0.join(name)).unwrap()).unwrap()
    }
}

impl Drop for Demo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn first_run_guide_matches_cli() {
    const SCAN: &str = "--no-config scan release --fail-on medium --json scan.json";
    const PLAN: &str = "--no-config protect release --output staged --private-dir symbols --dry-run --json plan.json";
    const KEYGEN: &str = "--no-config keygen --out demo-private.json --public-out demo-public.json";
    const STAGE: &str = "--no-config protect release --output staged --private-dir symbols --sign-key demo-private.json";
    const VERIFY: &str = "--no-config verify staged --public-key demo-public.json --require-signature --json verified.json";
    const CHANGED: &str = "--no-config verify staged --public-key demo-public.json --require-signature --json changed.json";
    let documented: Vec<_> = include_str!("../../../docs/first-run.md")
        .lines()
        .filter_map(|line| line.strip_prefix("nrea "))
        .collect();
    assert_eq!(documented, [SCAN, PLAN, KEYGEN, STAGE, VERIFY, CHANGED]);

    let demo = Demo::new();
    let source = demo.0.join("release");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("game.dat"), b"playable\n").unwrap();
    fs::write(source.join("game.pdb"), b"placeholder\n").unwrap();
    demo.run(SCAN, 1);
    let scan = demo.report("scan.json");
    assert_eq!(scan["completeness"]["complete"], true);
    assert!(scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| { finding["rule_id"] == "NREA-DBG-001" && finding["path"] == "game.pdb" }));
    demo.run(PLAN, 0);
    let plan = demo.report("plan.json");
    assert!(plan["actions"].as_array().unwrap().iter().any(|action| {
        action["kind"] == "archive" && action["path"] == "game.pdb" && action["status"] == "planned"
    }));
    assert!(!demo.0.join("staged").exists());
    assert!(!demo.0.join("symbols").exists());

    demo.run(KEYGEN, 0);
    demo.run(STAGE, 0);
    assert!(!demo.0.join("staged/game.pdb").exists());
    assert_eq!(
        fs::read(demo.0.join("symbols/game.pdb")).unwrap(),
        b"placeholder\n"
    );
    demo.run(VERIFY, 0);
    let verified = demo.report("verified.json");
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["signature_trusted"], true);

    fs::write(demo.0.join("staged/game.dat"), b"playable\nchanged\n").unwrap();
    demo.run(CHANGED, 1);
    let changed = demo.report("changed.json");
    assert_eq!(changed["ok"], false);
    assert!(changed["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| { issue["kind"] == "modified" && issue["path"] == "game.dat" }));
    assert_eq!(fs::read(source.join("game.dat")).unwrap(), b"playable\n");
    assert_eq!(fs::read(source.join("game.pdb")).unwrap(), b"placeholder\n");
}
