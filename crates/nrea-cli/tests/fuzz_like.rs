use nrea_core::fsutil::{validate_rel, walk, WalkOptions};
use nrea_core::glob::{glob_match, glob_match_ci};
use nrea_core::policy::{Policy, Profile};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Deterministic PRNG (xorshift64*) - no external dependencies.
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        assert!(seed != 0, "xorshift seed must be nonzero");
        Rng(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0);
        (self.next_u64() % n as u64) as usize
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    fn bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }
}

fn nrea_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nrea"))
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "nrea-fuzz-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            seq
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

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn run(args: &[&str]) -> Output {
    Command::new(nrea_bin())
        .args(args)
        .output()
        .expect("run nrea")
}

fn assert_clean_exit(out: &Output, context: &str) {
    let code = out.status.code();
    assert!(
        matches!(code, Some(0) | Some(1) | Some(2)),
        "{context}: unexpected exit code {:?}\nstderr: {}",
        code,
        String::from_utf8_lossy(&out.stderr)
    );
}

// ---------------------------------------------------------------------------
// 1. validate_rel fuzz
// ---------------------------------------------------------------------------

#[test]
fn fuzz_validate_rel_never_panics_and_only_accepts_normal_components() {
    let long_atom = "long".repeat(20);
    let atoms: &[&str] = &[
        "a",
        "b",
        "file.txt",
        "dir",
        "..",
        ".",
        "",
        " ",
        "a.",
        "a ",
        ".. ",
        "...",
        "CON",
        "NUL.txt",
        "COM1",
        "C:",
        "C:foo",
        "\\\\server",
        "\\\\?\\C:",
        "share",
        "foo:bar",
        "文件",
        "файл",
        "🚀",
        "with space",
        "a\u{0000}b",
        "a\nb",
        "a\u{0007}b",
        long_atom.as_str(),
    ];
    let seps: &[&str] = &["/", "\\", "", "//", "/./"];

    // Fixed edge cases.
    for bad in [
        "../etc/passwd",
        "/abs/path",
        "a/../../b",
        ".",
        "..",
        "",
        "C:\\Windows\\win.ini",
        "C:relative",
        "\\\\server\\share\\file",
        "\\\\?\\C:\\temp\\x",
    ] {
        assert!(validate_rel(bad).is_err(), "expected rejection: {bad:?}");
    }
    for good in ["a/b.txt", "folder/文件/файл.txt", "dir/sub/file.txt"] {
        let p = validate_rel(good).unwrap_or_else(|e| panic!("expected ok for {good:?}: {e}"));
        assert!(p.components().all(|c| matches!(c, Component::Normal(_))));
    }

    let mut rng = Rng::new(0x9E37_79B9_7F4A_7C15);
    let mut accepted = 0usize;
    for i in 0..8000 {
        let parts = rng.below(7);
        let mut s = String::new();
        if rng.bool() {
            s.push_str(rng.pick(&["", "/", "\\", "C:", "\\\\server\\share\\", "./", "../"]));
        }
        for j in 0..parts {
            if j > 0 {
                s.push_str(rng.pick(seps));
            }
            // Avoid a temporary `&str` dangling issue from `.repeat` atom by handling it here.
            let atom = *rng.pick(atoms);
            s.push_str(atom);
        }
        if rng.bool() {
            s.push_str(rng.pick(&["/", "\\", "/.", "/.."]));
        }

        let result = validate_rel(&s);
        if let Ok(p) = result {
            accepted += 1;
            assert!(!s.is_empty(), "iteration {i}: empty accepted");
            let parsed = Path::new(&s);
            assert!(
                !parsed.is_absolute(),
                "iteration {i}: absolute accepted: {s:?}"
            );
            let comps: Vec<Component> = parsed.components().collect();
            assert!(!comps.is_empty(), "iteration {i}: zero components: {s:?}");
            assert!(
                comps.iter().all(|c| matches!(c, Component::Normal(_))),
                "iteration {i}: non-normal component accepted: {s:?} -> {comps:?}"
            );
            for c in parsed.components() {
                if let Component::Normal(name) = c {
                    let name = name.to_string_lossy();
                    assert!(name != "." && name != "..", "iteration {i}: {s:?}");
                }
            }
            assert!(!p.is_absolute());
            assert!(p.components().all(|c| matches!(c, Component::Normal(_))));
        }
    }
    assert!(
        accepted > 100,
        "PRNG produced too few accepted paths ({accepted}); test input looks broken"
    );
}

// ---------------------------------------------------------------------------
// 2. glob fuzz
// ---------------------------------------------------------------------------

fn random_name_without_slash(rng: &mut Rng) -> String {
    let alphabet: &[char] = &[
        'a', 'b', 'A', 'B', '.', ' ', '-', '_', '*', '?', '文', 'é', '🚀', '0',
    ];
    let len = 1 + rng.below(8);
    let mut s = String::new();
    for _ in 0..len {
        s.push(*rng.pick(alphabet));
    }
    s
}

#[test]
fn fuzz_glob_match_never_panics_and_preserves_invariants() {
    let pat_segs: &[&str] = &[
        "*", "**", "?", "a", "b", "ab", "abc", "a*b", "a?c", "*.rs", "文件", "A", "B", "**a",
        "***", "", "?", "**", "x*y*z",
    ];
    let path_segs: &[&str] = &[
        "a", "b", "ab", "abc", "x.rs", "文件", "A", "B", ".", "..", "", "a b", "é", "🚀",
    ];
    let seps: &[&str] = &["/", "/", "/", "//", ""];

    // Fixed invariants.
    assert!(glob_match("**", ""));
    assert!(glob_match("**", "a/b/c"));
    assert!(glob_match("**/**", "a/b/c"));
    assert!(glob_match("a/**/b", "a/b"));
    assert!(glob_match("a/**/b", "a/x/b"));
    assert!(glob_match("a/**/b", "a/x/y/b"));
    assert!(!glob_match("a/**/b", "a/x/c"));
    assert!(glob_match("*", "single"));
    assert!(!glob_match("*", "a/b"));
    assert!(!glob_match("*", ""));
    assert!(glob_match("", ""));
    assert!(!glob_match("", "a"));
    assert!(glob_match("**/*.rs", "src/🚀.rs"));
    assert!(glob_match_ci("**/Docs/Notes.md", "docs/notes.md"));

    let mut rng = Rng::new(0xD1B5_4A32_D192_ED03);
    for i in 0..6000 {
        let pcount = rng.below(7);
        let mut pat = String::new();
        for j in 0..pcount {
            if j > 0 {
                pat.push_str(rng.pick(seps));
            }
            pat.push_str(rng.pick(pat_segs));
        }
        if rng.bool() {
            pat.push_str(rng.pick(&["/", "//", "/**", "/*"]));
        }
        if rng.bool() {
            pat.insert_str(0, rng.pick(&["/", "//", "**/"]));
        }

        let ncount = rng.below(7);
        let mut path = String::new();
        for j in 0..ncount {
            if j > 0 {
                path.push_str(rng.pick(seps));
            }
            path.push_str(rng.pick(path_segs));
        }
        if rng.bool() {
            path.push_str(rng.pick(&["/", "//", "/."]));
        }

        let first = glob_match(&pat, &path);
        let second = glob_match(&pat, &path);
        assert_eq!(first, second, "iteration {i}: nondeterministic glob");
        assert!(
            glob_match("**", &path),
            "iteration {i}: ** must match every path, path={path:?}"
        );
        assert!(
            glob_match("**/**", &path),
            "iteration {i}: **/** must match every path, path={path:?}"
        );
        assert_eq!(
            glob_match_ci(&pat, &path),
            glob_match(&pat.to_ascii_lowercase(), &path.to_ascii_lowercase()),
            "iteration {i}: glob_match_ci differs from lowercase behavior"
        );

        // "*" matches any non-empty single-segment name without '/'.
        let name = random_name_without_slash(&mut rng);
        assert!(glob_match("*", &name), "iteration {i}: * vs {name:?}");
        assert!(!name.contains('/'));

        // Unicode and literal matching sanity: pattern equal to path matches itself.
        assert!(
            glob_match(&name, &name),
            "iteration {i}: literal pattern must match itself: {name:?}"
        );
    }

    // Many globstar segments must stay fast and not overflow the stack.
    let many = vec!["**"; 32].join("/");
    let long_path = (0..32)
        .map(|i| format!("seg{i}"))
        .collect::<Vec<_>>()
        .join("/");
    assert!(glob_match(&many, &long_path));
    assert!(glob_match(
        &format!("{many}/end"),
        &format!("{long_path}/end")
    ));
    assert!(glob_match(&format!("{many}/end"), "end"));
}

// ---------------------------------------------------------------------------
// 3. CLI fuzz: random policy bytes/JSON and report inputs
// ---------------------------------------------------------------------------

fn snapshot_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let meta = fs::symlink_metadata(&p).unwrap();
            if meta.is_dir() {
                walk(&p, root, out);
            } else {
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out
}

fn random_bytes(rng: &mut Rng, max_len: usize) -> Vec<u8> {
    let len = rng.below(max_len + 1);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push((rng.next_u64() & 0xFF) as u8);
    }
    out
}

fn random_json_snippet(rng: &mut Rng) -> Vec<u8> {
    let tokens: &[&str] = &[
        "{",
        "}",
        "[",
        "]",
        ":",
        ",",
        "\"",
        "null",
        "true",
        "false",
        "1e999",
        "-1",
        "\"schema_version\"",
        "\"1.0\"",
        "\"limits\"",
        "\"max_depth\"",
        "\"protect\"",
        "\"metadata_prefix\"",
        "\"../evil\"",
        "\"scan\"",
        "\"profile\"",
        "\"standard\"",
        "\"findings\"",
        "\"summary\"",
        "\"root_label\"",
        "\\u0000",
        "\u{00e9}",
        "\u{1F680}",
    ];
    let n = rng.below(40);
    let mut s = String::new();
    for _ in 0..n {
        s.push_str(rng.pick(tokens));
        if rng.bool() {
            s.push(' ');
        }
    }
    s.into_bytes()
}

#[test]
fn fuzz_cli_malformed_policy_and_report_inputs_fail_cleanly() {
    let base = TempDir::new("cli");
    let work = base.path.join("work");
    let canary = base.path.join("canary");
    let fixture = work.join("release");
    let out_dir = work.join("out");
    fs::create_dir_all(&fixture).unwrap();
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(&canary).unwrap();
    write_file(&fixture.join("runtime.txt"), b"runtime payload\n");
    write_file(&fixture.join("src/main.c"), b"int main(void){return 0;}\n");
    write_file(&fixture.join("config/dev.json"), b"{\"dev\":true}\n");
    let fixture_before = snapshot_tree(&fixture);
    let work_canon = work.canonicalize().unwrap();

    let mut rng = Rng::new(0xA5A5_5A5A_1234_5678);
    let policy_path = work.join("policy.json");

    // 16 random-byte policies + 16 randomized structured policies.
    for i in 0..32 {
        let bytes = if i % 2 == 0 {
            random_bytes(&mut rng, 256)
        } else {
            let mut p = Policy::for_profile(Profile::Standard);
            p.scan.secret_scan = false;
            match rng.below(8) {
                0 => p.schema_version = (*rng.pick(&["1.0", "1.1", "", "999"])).into(),
                1 => {
                    p.limits.max_depth = *rng.pick(&[0usize, 1, 2, 32, 256, 257, usize::MAX]);
                }
                2 => {
                    p.limits.max_files =
                        *rng.pick(&[0usize, 1, 10, 20_000, 1_000_000, 1_000_001, usize::MAX]);
                }
                3 => {
                    p.limits.max_total_bytes =
                        *rng.pick(&[0u64, 1, 8, 4 * 1024 * 1024 * 1024, u64::MAX]);
                }
                4 => {
                    p.limits.max_file_read_bytes = *rng.pick(&[0u64, 1, 16, 1024 * 1024, u64::MAX]);
                }
                5 => {
                    p.protect.metadata_prefix = (*rng.pick(&[
                        "",
                        "/",
                        "\\",
                        "..",
                        "a/b",
                        "a\\b",
                        "../evil",
                        "nrea:",
                        "bad\u{0000}x",
                        "nrea-",
                        "ok-",
                    ]))
                    .into();
                }
                6 => {
                    p.protect.private_dir_suffix =
                        (*rng.pick(&["", "..", "/abs", "a/b", "a\\b", "-private", "-private."]))
                            .into();
                }
                _ => {
                    p.limits.max_depth = 1 + rng.below(16);
                    p.limits.max_files = 1 + rng.below(100);
                    p.limits.max_total_bytes = 1024 + (rng.next_u64() % 1024);
                    p.limits.max_file_read_bytes = 512 + (rng.next_u64() % 512);
                    p.scan.deny_source_globs = vec![
                        "**".into(),
                        "**/**".into(),
                        "a/**/b".into(),
                        "*".into(),
                        "".into(),
                        "**/*.rs".into(),
                    ];
                }
            }
            p.to_pretty_json().into_bytes()
        };
        fs::write(&policy_path, &bytes).unwrap();
        let scan_json = out_dir.join(format!("scan-{i}.json"));
        let html = out_dir.join(format!("scan-{i}.html"));
        let sarif = out_dir.join(format!("scan-{i}.sarif"));
        let out = run(&[
            "scan",
            fixture.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--json",
            scan_json.to_str().unwrap(),
            "--html",
            html.to_str().unwrap(),
            "--sarif",
            sarif.to_str().unwrap(),
        ]);
        assert_clean_exit(&out, &format!("scan iteration {i}"));
        for p in [&scan_json, &html, &sarif] {
            if p.exists() {
                let canon = p.canonicalize().unwrap();
                assert!(
                    canon.starts_with(&work_canon),
                    "scan iteration {i}: output escaped work dir: {}",
                    canon.display()
                );
            }
        }
    }

    // 20 random report inputs (raw bytes and JSON snippets).
    for i in 0..20 {
        let input = work.join(format!("report-input-{i}.json"));
        let bytes = if i % 2 == 0 {
            random_bytes(&mut rng, 256)
        } else {
            random_json_snippet(&mut rng)
        };
        fs::write(&input, &bytes).unwrap();
        let out_html = out_dir.join(format!("report-{i}.html"));
        let format = *rng.pick(&["html", "sarif", "json", "xml"]);
        let out = run(&[
            "report",
            "--input",
            input.to_str().unwrap(),
            "--format",
            format,
            "--output",
            out_html.to_str().unwrap(),
        ]);
        assert_clean_exit(&out, &format!("report iteration {i}"));
        if out_html.exists() {
            let canon = out_html.canonicalize().unwrap();
            assert!(
                canon.starts_with(&work_canon),
                "report iteration {i}: output escaped work dir: {}",
                canon.display()
            );
        }
    }

    // Fixture and canary must be untouched; nothing written outside work/.
    assert_eq!(fixture_before, snapshot_tree(&fixture));
    assert!(fs::read_dir(&canary).unwrap().next().is_none());
    let base_entries: Vec<_> = fs::read_dir(&base.path)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        base_entries.iter().all(|n| n == "work" || n == "canary"),
        "unexpected files created next to work dir: {base_entries:?}"
    );
}

// ---------------------------------------------------------------------------
// 4. walk() limits, unicode, symlink/junction
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn make_dir_link(link: &Path, target: &Path) -> bool {
    Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            link.to_str().unwrap(),
            target.to_str().unwrap(),
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn make_dir_link(link: &Path, target: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn remove_dir_link(link: &Path) {
    let _ = fs::remove_dir(link);
}

#[cfg(not(windows))]
fn remove_dir_link(link: &Path) {
    let _ = fs::remove_file(link);
}

#[test]
fn fuzz_walk_limits_unicode_and_links() {
    let base = TempDir::new("walk");
    let root = base.path.join("release");
    fs::create_dir_all(&root).unwrap();
    write_file(&root.join("file one.txt"), b"hello world");
    write_file(&root.join("файл 名 🚀.txt"), b"unicode content");
    write_file(
        &root.join("d1/d2/d3/d4/d5/d6/deep.txt"),
        b"deep content here",
    );
    write_file(&root.join(".git/hidden.txt"), b"excluded");
    let outside = base.path.join("outside");
    write_file(&outside.join("outside.txt"), b"outside secret");
    let link = root.join("linked-outside");
    let link_made = make_dir_link(&link, &outside);

    let base_opts = WalkOptions {
        max_depth: 6,
        max_files: 100,
        max_total_bytes: 1 << 20,
        compute_hashes: true,
        exclude_dirs: vec![".git".into()],
    };
    let full = walk(&root, &base_opts).unwrap();
    let full_again = walk(&root, &base_opts).unwrap();
    let rels: Vec<String> = full.files.iter().map(|f| f.rel.clone()).collect();
    let rels_again: Vec<String> = full_again.files.iter().map(|f| f.rel.clone()).collect();
    assert_eq!(rels, rels_again, "walk must be deterministic");
    assert!(
        rels.windows(2).all(|w| w[0] <= w[1]),
        "files must be sorted"
    );
    assert!(full.files.iter().all(|f| !f.rel.contains('\\')));
    assert!(full.files.iter().all(|f| f.sha256.is_some()));
    for expected in [
        "file one.txt",
        "файл 名 🚀.txt",
        "d1/d2/d3/d4/d5/d6/deep.txt",
    ] {
        assert!(
            rels.iter().any(|r| r == expected),
            "missing expected file {expected:?} in {rels:?}"
        );
    }
    assert!(!rels.iter().any(|r| r.starts_with(".git")));
    assert!(full
        .skipped
        .iter()
        .any(|s| s.path == ".git" && s.reason.contains("excluded")));
    assert!(full.directories >= 7);
    if link_made {
        assert!(full.skipped.iter().any(|s| {
            s.path == "linked-outside" && s.reason.contains("symlink or reparse point")
        }));
        assert!(!rels
            .iter()
            .any(|r| r.contains("linked-outside") || r.contains("outside.txt")));
    }

    // max_files bound.
    let max_files = WalkOptions {
        max_files: 2,
        ..base_opts.clone()
    };
    let res = walk(&root, &max_files).unwrap();
    assert!(res.files.len() <= 2);
    assert!(res.truncated);
    assert!(res.skipped.iter().any(|s| s.reason.contains("max files")));

    // max_total_bytes bound (all files here are larger than 3 bytes).
    let max_bytes = WalkOptions {
        max_total_bytes: 3,
        ..base_opts.clone()
    };
    let res = walk(&root, &max_bytes).unwrap();
    assert!(res.total_bytes <= 3);
    assert!(res.files.is_empty());
    assert!(res.truncated);
    assert!(res
        .skipped
        .iter()
        .any(|s| s.reason.contains("max total bytes")));

    // max_depth bound.
    let max_depth = WalkOptions {
        max_depth: 2,
        ..base_opts.clone()
    };
    let res = walk(&root, &max_depth).unwrap();
    assert!(res.truncated);
    assert!(res
        .skipped
        .iter()
        .any(|s| { s.path == "d1/d2/d3" && s.reason.contains("max depth") }));
    assert!(!res
        .files
        .iter()
        .any(|f| f.rel == "d1/d2/d3/d4/d5/d6/deep.txt"));

    // max_depth = 0 still scans root files but no subdirectories.
    let depth0 = WalkOptions {
        max_depth: 0,
        ..base_opts.clone()
    };
    let res = walk(&root, &depth0).unwrap();
    assert!(res.truncated);
    assert!(res.files.iter().all(|f| !f.rel.contains('/')));
    assert!(res
        .skipped
        .iter()
        .any(|s| s.path == "d1" && s.reason.contains("max depth")));

    if link_made {
        remove_dir_link(&link);
    }
}

// ---------------------------------------------------------------------------
// 5. Policy::validate randomized malformed fields
// ---------------------------------------------------------------------------

#[test]
fn fuzz_policy_validate_random_malformed_fields() {
    let bad_prefixes: &[&str] = &[
        "",
        ".",
        "..",
        "/",
        "\\",
        "a/b",
        "a\\b",
        "../evil",
        "foo:bar",
        "bad\u{0000}prefix",
        "bad\nprefix",
        "bad*prefix",
        "bad?prefix",
        "bad\"prefix",
        "bad<prefix>",
    ];
    let bad_suffixes: &[&str] = &[
        "",
        "..",
        "/abs",
        "a/b",
        "a\\b",
        "-private:",
        "-private.",
        "-private ",
        "x*y",
        "bad\u{0000}suffix",
        "bad\nsuffix",
    ];

    // Explicit known-invalid cases.
    for prefix in bad_prefixes {
        let mut p = Policy::for_profile(Profile::Standard);
        p.protect.metadata_prefix = (*prefix).into();
        assert!(
            p.validate().is_err(),
            "metadata_prefix {prefix:?} should be rejected"
        );
    }
    for suffix in bad_suffixes {
        let mut p = Policy::for_profile(Profile::Standard);
        p.protect.private_dir_suffix = (*suffix).into();
        assert!(
            p.validate().is_err(),
            "private_dir_suffix {suffix:?} should be rejected"
        );
    }

    let mut rng = Rng::new(0x0123_4567_89AB_CDEF);
    for i in 0..3000 {
        let mut p = Policy::for_profile(Profile::Standard);
        let invalid = match rng.below(10) {
            0 => {
                p.limits.max_depth = *rng.pick(&[0usize, 257, 1_000, usize::MAX]);
                true
            }
            1 => {
                p.limits.max_files = *rng.pick(&[0usize, 1_000_001, 2_000_000, usize::MAX]);
                true
            }
            2 => {
                p.limits.max_total_bytes = *rng.pick(&[0u64, (1u64 << 40) + 1, u64::MAX]);
                true
            }
            3 => {
                p.limits.max_file_read_bytes = *rng.pick(&[0u64, (1u64 << 30) + 1, u64::MAX]);
                true
            }
            4 => {
                p.protect.metadata_prefix = (*rng.pick(bad_prefixes)).into();
                true
            }
            5 => {
                p.protect.private_dir_suffix = (*rng.pick(bad_suffixes)).into();
                true
            }
            6 => {
                p.schema_version = (*rng.pick(&["", "1", "1.1", "2.0", "x"])).into();
                true
            }
            7 => {
                // Random huge/zero combination across all limits.
                p.limits.max_depth = if rng.bool() { 0 } else { usize::MAX };
                p.limits.max_files = if rng.bool() { 0 } else { usize::MAX };
                p.limits.max_total_bytes = if rng.bool() { 0 } else { u64::MAX };
                p.limits.max_file_read_bytes = if rng.bool() { 0 } else { u64::MAX };
                true
            }
            _ => {
                // Valid randomized policy.
                p.limits.max_depth = 1 + rng.below(256);
                p.limits.max_files = 1 + rng.below(1_000_000);
                p.limits.max_total_bytes = 1 + (rng.next_u64() % (1u64 << 40));
                p.limits.max_file_read_bytes = 1 + (rng.next_u64() % (1u64 << 30));
                p.protect.metadata_prefix = "nrea-".into();
                p.protect.private_dir_suffix = "-private".into();
                false
            }
        };
        let res = p.validate();
        assert_eq!(
            res.is_ok(),
            !invalid,
            "iteration {i}: invalid={invalid}, result={res:?}"
        );
    }

    // Random malformed JSON deserialized into Policy must never panic.
    let snippets: &[&str] = &[
        "{}",
        "[]",
        "null",
        "{\"limits\":{\"max_depth\":-1}}",
        "{\"limits\":{\"max_files\":1e999}}",
        "{\"protect\":{\"metadata_prefix\":123}}",
        "{\"schema_version\":\"1.0\",\"profile\":\"standard\",\"limits\":{\"max_depth\":0}}",
        "{\"schema_version\":\"1.0\",\"profile\":\"bogus\"}",
    ];
    for snippet in snippets {
        if let Ok(p) = serde_json::from_str::<Policy>(snippet) {
            let _ = p.validate();
        }
    }
    for _ in 0..500 {
        let s = String::from_utf8_lossy(&random_json_snippet(&mut rng)).into_owned();
        if let Ok(p) = serde_json::from_str::<Policy>(&s) {
            let _ = p.validate();
        }
    }
}

#[test]
fn fuzz_malformed_vm_modules_and_scan_formats_never_panic() {
    let work = TempDir::new("vm-format");
    let mut rng = Rng::new(0xC0FFEE_u64);
    for i in 0..24 {
        let path = work.path.join(format!("mod-{i}.nreavm"));
        let bytes = if i % 3 == 0 {
            let max_len = 1 + rng.below(512);
            random_bytes(&mut rng, max_len)
        } else if i % 3 == 1 {
            let mut b = b"NREAVM1\n".to_vec();
            let max_len = rng.below(256);
            b.extend(random_bytes(&mut rng, max_len));
            b
        } else {
            Vec::new()
        };
        fs::write(&path, bytes).unwrap();
        let inspect = run(&["--no-config", "vm", "inspect", path.to_str().unwrap()]);
        assert_clean_exit(&inspect, &format!("vm inspect {i}"));
        let run_out = run(&[
            "--no-config",
            "vm",
            "run",
            path.to_str().unwrap(),
            "--func",
            "main",
        ]);
        assert_clean_exit(&run_out, &format!("vm run {i}"));
    }

    let fixture = work.path.join("release");
    fs::create_dir_all(fixture.join("src")).unwrap();
    fs::write(fixture.join("src/main.c"), b"int x;\n").unwrap();
    for format in ["json", "sarif", "html", "xml", ""] {
        let output = work.path.join(format!("scan-{format}.out"));
        let mut args = vec![
            "--no-config".to_string(),
            "scan".to_string(),
            fixture.to_string_lossy().into_owned(),
            "--format".to_string(),
            format.to_string(),
        ];
        if format == "sarif" || format == "html" {
            args.push("--output".into());
            args.push(output.to_string_lossy().into_owned());
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run(&arg_refs);
        assert_clean_exit(&out, &format!("scan format {format:?}"));
    }
}
