#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

fn dotnet() -> Command {
    let mut command = Command::new("dotnet");
    command
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .env("DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE", "true");
    command
}

#[test]
fn dotnet_requires_verified_publisher_for_cargo_release() {
    let ready = dotnet().arg("--list-sdks").output().is_ok_and(|output| {
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.starts_with("10."))
    });
    if !ready {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "Linux Actions requires the .NET 10 SDK"
        );
        eprintln!(".NET 10 SDK unavailable; publisher replay not measured");
        return;
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let project = root.join("../../integrations/dotnet/NreaVerifierSelfTest");
    let work = std::env::temp_dir().join(format!("nrea-dotnet-sdk-{}", std::process::id()));
    std::fs::create_dir(&work).expect("create isolated build directory");
    let result = run_self_test(&project, &work);
    std::fs::remove_dir_all(&work).expect("clean .NET build directory");
    let result = result.expect("run .NET verifier self-test");
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success()
            && stdout.contains("PASS: mandatory signatures require verified publisher trust"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn run_self_test(project: &Path, work: &Path) -> std::io::Result<std::process::Output> {
    let output = work.join("out");
    let build = dotnet()
        .current_dir(project)
        .args(["build", "-c", "Release", "--disable-build-servers"])
        .args(["-p:NuGetAudit=false", "--source"])
        .arg(work)
        .arg("--artifacts-path")
        .arg(work.join("build"))
        .arg("--output")
        .arg(&output)
        .status()?;
    if !build.success() {
        return Err(std::io::Error::other("could not compile .NET verifier"));
    }
    dotnet()
        .arg(output.join("NreaVerifierSelfTest.dll"))
        .arg(env!("CARGO_BIN_EXE_nrea"))
        .output()
}
