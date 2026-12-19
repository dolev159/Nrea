use std::path::PathBuf;
use std::process::{Command, Output};

fn nrea_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nrea"))
}

fn run(args: &[&str]) -> Output {
    Command::new(nrea_bin())
        .args(args)
        .output()
        .expect("run nrea")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

const SHELLS: [&str; 4] = ["bash", "zsh", "fish", "powershell"];

const TOP_LEVEL_SUBCOMMANDS: [&str; 17] = [
    "init",
    "doctor",
    "keygen",
    "scan",
    "plan",
    "protect",
    "vm",
    "harden",
    "assets",
    "attest",
    "verify",
    "compare",
    "benchmark",
    "sbom",
    "report",
    "ai",
    "completions",
];

const NESTED_SUBCOMMANDS: [&str; 14] = [
    "manifest",
    "verify",
    "keygen",
    "encrypt",
    "decrypt",
    "rotate",
    "scan",
    "benchmark",
    "compare",
    "report",
    "compile",
    "run",
    "eval",
    "inspect",
];

const LONG_FLAGS: [&str; 49] = [
    "--dir",
    "--profile",
    "--preset",
    "--list-presets",
    "--generate-keys",
    "--force",
    "--json",
    "--out",
    "--public-out",
    "--policy",
    "--baseline",
    "--sarif",
    "--html",
    "--fail-on",
    "--platform",
    "--markdown",
    "--output",
    "--dry-run",
    "--private-dir",
    "--sign-key",
    "--adapter",
    "--target",
    "--tool-dir",
    "--mapping-dir",
    "--public-key",
    "--require-signature",
    "--key-file",
    "--keyring",
    "--aad",
    "--old-key-file",
    "--new-key-file",
    "--provenance",
    "--provenance-json",
    "--command",
    "--runs",
    "--input",
    "--format",
    "--format-output",
    "--protect",
    "--compare",
    "--verify",
    "--benchmark",
    "--ai",
    "--llm-dir",
    "--llm-baseline",
    "--llm-protected",
    "--tasks",
    "--protected",
    "--scan",
];

fn flag_marker(shell: &str, flag: &str) -> String {
    if shell == "fish" {
        format!("-l '{}'", flag.trim_start_matches("--"))
    } else {
        flag.to_string()
    }
}

#[test]
fn each_shell_prints_deterministic_script_with_commands_and_flags() {
    for shell in SHELLS {
        let first = run(&["completions", shell]);
        assert!(
            first.status.success(),
            "completions {shell} failed: {}",
            String::from_utf8_lossy(&first.stderr)
        );
        let second = run(&["completions", shell]);
        assert!(second.status.success());
        let text = stdout(&first);
        assert!(!text.trim().is_empty(), "empty script for {shell}");
        assert_eq!(
            text,
            stdout(&second),
            "non-deterministic output for {shell}"
        );

        for subcommand in TOP_LEVEL_SUBCOMMANDS {
            assert!(
                text.contains(subcommand),
                "{shell} script missing subcommand '{subcommand}'"
            );
        }
        for subcommand in NESTED_SUBCOMMANDS {
            assert!(
                text.contains(subcommand),
                "{shell} script missing nested subcommand '{subcommand}'"
            );
        }
        for flag in LONG_FLAGS {
            let marker = flag_marker(shell, flag);
            assert!(
                text.contains(&marker),
                "{shell} script missing flag '{marker}'"
            );
        }
        assert!(
            text.contains("bash") && text.contains("powershell"),
            "{shell} script missing completions shell values"
        );
    }
}

#[test]
fn shell_scripts_have_expected_headers_and_registration() {
    let bash = stdout(&run(&["completions", "bash"]));
    assert!(bash.contains("complete -F _nrea_completions nrea"));

    let zsh = stdout(&run(&["completions", "zsh"]));
    assert!(zsh.starts_with("#compdef nrea"));
    assert!(zsh.contains("compdef _nrea nrea"));

    let fish = stdout(&run(&["completions", "fish"]));
    assert!(fish.contains("complete -c nrea"));
    assert!(fish.contains("function __nrea_command_path"));

    let powershell = stdout(&run(&["completions", "powershell"]));
    assert!(powershell.contains("Register-ArgumentCompleter -Native -CommandName 'nrea'"));
}

#[test]
fn unknown_shell_exits_2_with_usage_error() {
    let out = run(&["completions", "tcsh"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("tcsh"),
        "usage error should mention the invalid shell: {stderr}"
    );
    assert!(
        stderr.contains("bash") && stderr.contains("powershell"),
        "usage error should list valid shells: {stderr}"
    );
}

#[test]
fn missing_shell_exits_2() {
    let out = run(&["completions"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).is_empty());
}

#[test]
fn completions_help_lists_supported_shells() {
    let out = run(&["completions", "--help"]);
    assert!(out.status.success());
    let text = stdout(&out);
    for shell in SHELLS {
        assert!(text.contains(shell), "help missing shell '{shell}'");
    }
}
