use clap::{Parser, Subcommand, ValueEnum};
use nrea_assets::{
    asset_key_id, build_asset_manifest, canonical_asset_manifest_bytes, decrypt_file,
    decrypt_file_with_keyring, encrypt_file, generate_asset_key, load_asset_key, load_keyring,
    rotate_file, save_asset_key, sign_asset_manifest, verify_asset_manifest_with_policy,
    write_asset_manifest_to, write_asset_signature_to, ASSET_MANIFEST_FILE, ASSET_SIGNATURE_FILE,
};
use nrea_benchmark::{
    ai_benchmark, ai_scan, benchmark_artifact_with_timeout, compare_directories, split_command,
};
use nrea_core::fsutil::{
    path_label, sha256_bytes, sha256_file, utc_now, walk, write_atomic, WalkOptions,
};
use nrea_core::model::{
    BenchmarkResult, CompareReport, DoctorReport, ProtectReport, ScanReport, Severity, ToolCheck,
    ToolInfo, VerificationReport,
};
use nrea_core::policy::{Policy, Preset, Profile};
use nrea_core::{POLICY_FILE, REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION};
use nrea_harden::{harden_release, HardenOptions};
use nrea_integrity::{
    build_manifest, create_statement, generate_keypair, load_public_key, load_signing_key,
    save_private_key, save_public_key, sign_manifest, sign_statement, verify_directory,
    verify_provenance, write_manifest, write_provenance, write_signature, PROVENANCE_FILE,
};
use nrea_plan::{plan_from_json_str, render_markdown, PlanOptions, MAX_PLAN_INPUT_BYTES};
use nrea_protect::{predicted_remaining_findings, protect_release, ProtectOptions};
use nrea_report::{render_dashboard, to_sarif, DashboardExtras};
use nrea_scan::scan_directory;
use nrea_scan::tools::{find_tool, tool_version};
use nrea_vm::{
    compile_file, find_virtualizable, format_value, module_contains, open_module, parse_arg,
    run_module, unprotected_eval, verify_native_release, virtualize_release, RunOptions,
    MAX_MODULE_BYTES, NATIVE_MANIFEST_FILE,
};
use serde_json::json;
use std::fs;
use std::io::IsTerminal;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

mod baseline;
mod completions;
mod config;

use config::Config;

const EXIT_OK: u8 = 0;
const EXIT_GATE: u8 = 1;
const EXIT_ERROR: u8 = 2;
/// The scan did not inspect every input and strict completeness was requested.
const EXIT_INCOMPLETE: u8 = 3;

static COLOR_ENABLED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ColorChoice {
    Auto,
    Always,
    Never,
}

fn resolve_color(choice: ColorChoice) -> bool {
    match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
        }
    }
}

fn paint(code: &str, text: &str) -> String {
    if COLOR_ENABLED.load(Ordering::Relaxed) {
        format!("\u{1b}[{code}m{text}\u{1b}[0m")
    } else {
        text.to_string()
    }
}

fn remediation_hint(err: &str) -> Option<&'static str> {
    let lower = err.to_ascii_lowercase();
    if lower.contains("policy") && lower.contains("not found") {
        Some("pass --policy <file> or run `nrea init` to create nrea.policy.json")
    } else if lower.contains("manifest") && lower.contains("missing") {
        Some("run `nrea protect <release> --output <staged>` to write nrea-manifest.json, then verify the staged directory")
    } else if lower.contains("signing key") {
        Some("generate a key with `nrea keygen --out nrea-signing-key.json` and keep the private key outside the release")
    } else if lower.contains("incomplete") {
        Some("re-run with a complete readable tree, raise policy limits if needed, and use --fail-on-incomplete in CI")
    } else if lower.contains("dry-run") {
        Some("omit --dry-run to write outputs")
    } else {
        None
    }
}

#[derive(Parser)]
#[command(
    name = "nrea",
    version,
    about = "NREA — Open-source Anti-Reverse-Engineering & AI-Reconstruction Resistance.",
    long_about = "NREA audits release artifacts for exposure, stages reversible hardening, virtualizes critical logic into a custom bytecode VM, writes and signs Ed25519 integrity manifests, verifies artifacts, and measures reconstruction resistance with a deterministic exposure oracle.\n\nTypical workflow: init → doctor → scan → plan → protect → verify → compare → report → sbom.\n\nExit codes: 0 ok, 1 policy/verification gate failed, 2 usage or IO error, 3 scan incomplete in strict mode (--fail-on-incomplete).\n\nColor: --color auto|always|never. NO_COLOR disables color in auto mode."
)]
struct Cli {
    /// Optional JSON config file (default: ./nrea.config.json if present)
    #[arg(long, global = true, value_name = "PATH", conflicts_with = "no_config")]
    config: Option<PathBuf>,
    /// Ignore ./nrea.config.json auto-discovery (cannot be combined with --config)
    #[arg(long, global = true, default_value_t = false)]
    no_config: bool,
    /// Colorize status output: auto | always | never (NO_COLOR disables auto color)
    #[arg(long, global = true, value_enum, default_value_t = ColorChoice::Auto)]
    color: ColorChoice,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a starter policy file (and optional signing keys) in a directory
    Init {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Policy profile: audit | standard | hardened | custom (default: standard; not with --preset)
        #[arg(long)]
        profile: Option<String>,
        /// Named starter preset: game | app | agent | strict (see --list-presets)
        #[arg(long)]
        preset: Option<String>,
        /// List available policy presets and exit without writing files
        #[arg(long, default_value_t = false)]
        list_presets: bool,
        /// Generate an Ed25519 keypair in this directory (keep the private key secret)
        #[arg(long)]
        generate_keys: bool,
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Print planned writes without creating files
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Check available tooling and environment
    Doctor {
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Generate an Ed25519 signing keypair
    Keygen {
        /// Output path for the private key JSON (must not exist)
        #[arg(long)]
        out: PathBuf,
        /// Optional output path for the public key JSON
        #[arg(long)]
        public_out: Option<PathBuf>,
        /// Print planned key paths without writing files
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Scan a release directory for intellectual-property exposure
    Scan {
        dir: PathBuf,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Previous nrea scan JSON report; findings with the same stable id are suppressed
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long)]
        json: Option<PathBuf>,
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
        /// Report format: json | sarif | html. Combine with --output, or omit --output to print JSON.
        #[arg(long)]
        format: Option<String>,
        /// Output path for --format (required for sarif and html)
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        fail_on: Option<String>,
        /// Exit 3 when the scan is incomplete (skipped, unreadable or partially inspected inputs)
        #[arg(long, default_value_t = false)]
        fail_on_incomplete: bool,
    },
    /// Build a deterministic, read-only protection plan from a scan report
    Plan {
        /// Scan report JSON (from `nrea scan` or a platform adapter)
        scan_report: PathBuf,
        /// Planning policy profile: audit | standard | hardened | custom
        #[arg(long)]
        policy: Option<String>,
        /// Platform hint: auto | js | electron | tauri | dotnet | unity | unreal | godot | android | ios | python | web | java | native | generic
        #[arg(long, default_value = "auto")]
        platform: String,
        #[arg(long)]
        json: Option<PathBuf>,
        #[arg(long)]
        markdown: Option<PathBuf>,
    },
    /// Stage a protected copy of a release directory (never modifies the source)
    Protect {
        dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        private_dir: Option<PathBuf>,
        #[arg(long)]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        json: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Report format: json | sarif | html. Combine with --format-output.
        #[arg(long)]
        format: Option<String>,
        /// Output path for --format on protect (required for sarif and html)
        #[arg(long = "format-output")]
        format_output: Option<PathBuf>,
        /// Exit 3 when the before or after scan is incomplete
        #[arg(long, default_value_t = false)]
        fail_on_incomplete: bool,
        /// Virtualize `.nrea`, `// nrea-vm` JavaScript, and supported `.wasm` logic into signed bytecode modules
        #[arg(long, default_value_t = false)]
        vm: bool,
    },
    /// Compile, inspect, and run custom bytecode virtualized modules
    Vm {
        #[command(subcommand)]
        command: VmCommands,
    },
    /// Transform actual executable code in a staged copy (JS minify/obfuscate, .NET obfuscate)
    Harden {
        dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Adapter: js-terser | js-obfuscator | dotnet-obfuscar
        #[arg(long)]
        adapter: String,
        /// Relative target file inside the release (repeatable, e.g. app.js or Nrea.Demo.dll)
        #[arg(long = "target")]
        targets: Vec<String>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Directory containing the adapter tool/wrapper scripts (or env NREA_JS_HARDENING_DIR / NREA_OBFUSCAR)
        #[arg(long)]
        tool_dir: Option<PathBuf>,
        /// Private directory for tool mapping files (never inside public output)
        #[arg(long)]
        mapping_dir: Option<PathBuf>,
        #[arg(long)]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Build and verify signed asset distribution manifests
    Assets {
        #[command(subcommand)]
        command: AssetsCommands,
    },
    /// Create and sign an in-toto Statement v1 / SLSA-style provenance attestation for a prepared release
    Attest {
        /// Prepared release directory containing nrea-manifest.json
        dir: PathBuf,
        /// Path to the Ed25519 private signing key JSON
        #[arg(long)]
        sign_key: PathBuf,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Write a copy of the signed provenance envelope JSON to this path
        #[arg(long)]
        json: Option<PathBuf>,
        /// Build and print the attestation without writing nrea-provenance.json
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Verify an artifact's manifest, signatures, and file integrity
    Verify {
        dir: PathBuf,
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        require_signature: bool,
        #[arg(long)]
        json: Option<PathBuf>,
        /// Also verify nrea-provenance.json; fail if it is missing or invalid
        #[arg(long, default_value_t = false)]
        provenance: bool,
        /// Write the provenance verification result JSON to this path
        #[arg(long)]
        provenance_json: Option<PathBuf>,
    },
    /// Compare an original release with a prepared release
    Compare {
        left: PathBuf,
        right: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        json: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
    },
    /// Measure artifact size, functional compatibility, and timing on an artifact
    Benchmark {
        dir: PathBuf,
        /// Command used as a functional smoke test, e.g. "app.exe --self-test"
        #[arg(long)]
        command: Option<String>,
        #[arg(long, default_value_t = 3, value_parser = parse_benchmark_runs)]
        runs: usize,
        /// Per-run timeout for --command in seconds (1-3600; default 30)
        #[arg(long, default_value_t = 30, value_parser = parse_timeout_secs)]
        timeout_secs: u64,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        json: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
    },
    /// Generate a CycloneDX-style SBOM (file inventory; syft not required)
    Sbom {
        dir: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Convert a stored JSON report into HTML, SARIF, or JSON
    Report {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value = "html")]
        format: String,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        protect: Option<PathBuf>,
        #[arg(long)]
        compare: Option<PathBuf>,
        #[arg(long)]
        verify: Option<PathBuf>,
        #[arg(long)]
        benchmark: Option<PathBuf>,
        #[arg(long)]
        ai: Option<PathBuf>,
        /// Directory containing llm-baseline.json and llm-protected.json (each loaded if present)
        #[arg(long)]
        llm_dir: Option<PathBuf>,
        /// Path to an LLM baseline benchmark JSON (overrides --llm-dir baseline)
        #[arg(long)]
        llm_baseline: Option<PathBuf>,
        /// Path to an LLM protected benchmark JSON (overrides --llm-dir protected)
        #[arg(long)]
        llm_protected: Option<PathBuf>,
    },
    /// Deterministic exposure oracle (does not call an LLM). Optional LLM reconstruction uses scripts/run-ai-benchmark.py
    Ai {
        #[command(subcommand)]
        command: AiCommands,
    },
    /// Print a shell completion script to stdout
    Completions {
        /// Target shell: bash | zsh | fish | powershell
        #[arg(value_enum)]
        shell: completions::Shell,
    },
}

#[derive(Subcommand)]
enum VmCommands {
    /// Compile a `.nrea`, marked `.js`, or supported `.wasm` file into a signed `.nreavm` module
    Compile {
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Ed25519 private signing key JSON
        #[arg(long)]
        sign_key: PathBuf,
        /// Report the output path without writing a module
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Execute a virtualized module with the runtime interpreter
    Run {
        module: PathBuf,
        /// Function name to invoke
        #[arg(long = "func")]
        func: String,
        /// Function argument (repeatable). Integers parse as i64; otherwise strings
        #[arg(long = "arg")]
        args: Vec<String>,
        /// Trusted Ed25519 public key (hex or JSON file)
        #[arg(long)]
        public_key: Option<String>,
        /// Fail closed if a debugger is attached
        #[arg(long, default_value_t = false)]
        strict_runtime: bool,
    },
    /// Evaluate unprotected source with the same semantics as the VM (oracle)
    Eval {
        input: PathBuf,
        #[arg(long = "func")]
        func: String,
        #[arg(long = "arg")]
        args: Vec<String>,
    },
    /// Inspect a module without printing decrypted strings or source
    Inspect {
        module: PathBuf,
        #[arg(long)]
        public_key: Option<String>,
    },
}

#[derive(Subcommand)]
enum AssetsCommands {
    /// Build a deterministic asset distribution manifest (optionally signed)
    Manifest {
        dir: PathBuf,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Output manifest path (default: <dir>/nrea-assets.json)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Ed25519 private signing key JSON; writes nrea-assets.sig.json next to the manifest
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Write a JSON summary report of the generated manifest
        #[arg(long)]
        json: Option<PathBuf>,
        /// Compute the manifest without writing files
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Verify an asset manifest, its asset hashes/coverage, and optional signature
    Verify {
        dir: PathBuf,
        /// Trusted Ed25519 public key (64-char hex or JSON/hex file)
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long, default_value_t = false)]
        require_signature: bool,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Generate a random AES-256-GCM key for encrypting private assets at rest
    Keygen {
        /// Output path for the asset encryption key JSON (must not exist; use a .key suffix)
        #[arg(long)]
        out: PathBuf,
        /// Print the planned key path without writing a file
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Encrypt a private asset at rest with AES-256-GCM in streaming chunks (never overwrites output)
    Encrypt {
        /// Input asset file to encrypt
        input: PathBuf,
        /// Output encrypted asset file in chunked streaming format (must not exist)
        #[arg(long)]
        output: PathBuf,
        /// Asset encryption key JSON (from `nrea assets keygen`; keep secret)
        #[arg(long)]
        key_file: PathBuf,
        /// Optional associated data (UTF-8) authenticated with every chunk
        #[arg(long)]
        aad: Option<String>,
        /// Optional path to write a JSON encryption outcome report (never contains the key)
        #[arg(long)]
        json: Option<PathBuf>,
        /// Validate inputs without writing the encrypted output
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Decrypt a streaming or legacy encrypted asset (never overwrites output)
    Decrypt {
        /// Input encrypted asset (chunked streaming format or legacy JSON envelope)
        input: PathBuf,
        /// Output decrypted asset file (must not exist)
        #[arg(long)]
        output: PathBuf,
        /// Asset encryption key JSON (from `nrea assets keygen`; keep secret)
        #[arg(long, conflicts_with = "keyring", required_unless_present = "keyring")]
        key_file: Option<PathBuf>,
        /// Directory of asset encryption key files (bounded keyring; matches by key_id)
        #[arg(long, conflicts_with = "key_file")]
        keyring: Option<PathBuf>,
        /// Associated data (UTF-8) that must match the value used at encryption
        #[arg(long)]
        aad: Option<String>,
        /// Optional path to write a JSON decryption outcome report (never contains the key)
        #[arg(long)]
        json: Option<PathBuf>,
        /// Validate inputs without writing the decrypted output
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Re-encrypt an encrypted asset under a new key (streaming output, no plaintext temp file)
    Rotate {
        /// Input encrypted asset (streaming format or legacy JSON envelope)
        input: PathBuf,
        /// Output re-encrypted asset file in chunked streaming format (must not exist)
        #[arg(long)]
        output: PathBuf,
        /// Existing asset encryption key JSON that decrypts the input (keep secret)
        #[arg(long)]
        old_key_file: PathBuf,
        /// New asset encryption key JSON to encrypt the output (keep secret)
        #[arg(long)]
        new_key_file: PathBuf,
        /// Associated data (UTF-8) that must match the input and is preserved on the output
        #[arg(long)]
        aad: Option<String>,
        /// Optional path to write a JSON rotation outcome report (never contains a key)
        #[arg(long)]
        json: Option<PathBuf>,
        /// Validate keys and input without writing the rotated output
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum AiCommands {
    /// Deterministic exposure oracle for a release directory (does not run an LLM)
    Scan {
        dir: PathBuf,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Previous nrea scan JSON report; findings with the same stable id are suppressed
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long)]
        tasks: Option<PathBuf>,
        #[arg(long)]
        json: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
        #[arg(long)]
        fail_on: Option<String>,
    },
    /// Deterministic exposure-oracle benchmark (does not run an LLM)
    Benchmark {
        dir: PathBuf,
        #[arg(long)]
        protected: Option<PathBuf>,
        #[arg(long)]
        tasks: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        json: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
    },
    /// Compare baseline and protected artifacts with identical AI Shield tasks
    Compare {
        baseline: PathBuf,
        protected: PathBuf,
        #[arg(long)]
        tasks: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        json: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
    },
    /// Render an AI Shield HTML report from an AI benchmark JSON (and optional scan JSON)
    Report {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        scan: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
}

fn resolve_policy(
    profile: Option<&str>,
    policy_path: &Option<PathBuf>,
    config: Option<&Config>,
) -> Result<Policy, String> {
    if let Some(p) = policy_path {
        return Policy::load(p);
    }
    if let Some(cfg) = config {
        if let Some(p) = cfg.policy_path() {
            return Policy::load(&p);
        }
    }
    let profile_name = profile
        .map(str::to_owned)
        .or_else(|| config.and_then(|c| c.profile_name().map(str::to_owned)))
        .unwrap_or_else(|| "standard".to_string());
    let prof: Profile = profile_name.parse()?;
    Ok(Policy::for_profile(prof))
}

fn resolve_policy_file_or_default(
    policy_path: &Option<PathBuf>,
    config: Option<&Config>,
) -> Result<Policy, String> {
    if let Some(p) = policy_path {
        return Policy::load(p);
    }
    if let Some(cfg) = config {
        if let Some(p) = cfg.policy_path() {
            return Policy::load(&p);
        }
    }
    Ok(Policy::for_profile(Profile::Standard))
}

/// Print the machine-readable completeness reasons to stderr, bounded.
fn report_incomplete(report: &ScanReport) {
    const SHOWN: usize = 20;
    for item in report.completeness.skipped.iter().take(SHOWN) {
        eprintln!("  [incomplete] {}: {}", item.path, item.reason);
    }
    let more = report.completeness.skipped.len().saturating_sub(SHOWN);
    if more > 0 {
        eprintln!(
            "  [incomplete] ... and {more} more (see completeness.skipped in the JSON report)"
        );
    }
}

fn effective_fail_on(
    cli_value: &Option<String>,
    config: Option<&Config>,
    default: Severity,
) -> Result<Severity, String> {
    if let Some(v) = cli_value {
        return v.parse::<Severity>();
    }
    if let Some(cfg) = config {
        if let Some(v) = cfg.fail_on_name() {
            return v.parse::<Severity>();
        }
    }
    Ok(default)
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    write_atomic(path, format!("{text}\n").as_bytes())
}

fn write_text(path: &Path, text: &str) -> Result<(), String> {
    write_atomic(path, text.as_bytes())
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

fn load_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    const MAX_JSON_INPUT_BYTES: u64 = 64 * 1024 * 1024;
    let file = fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_JSON_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_JSON_INPUT_BYTES {
        return Err(format!(
            "JSON input exceeds size limit ({MAX_JSON_INPUT_BYTES} bytes): {}",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("JSON input {} is not valid UTF-8", path.display()))?;
    let value = nrea_core::json::parse_unique_json(&text)
        .map_err(|e| format!("parse {}: {e}", path.display()))?;
    serde_json::from_value(value).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn load_baseline_report(path: &Path) -> Result<ScanReport, String> {
    let baseline: ScanReport = load_json(path)?;
    if baseline.schema_version != REPORT_SCHEMA_VERSION {
        return Err(format!(
            "baseline report schema_version '{}' is not supported (expected {REPORT_SCHEMA_VERSION})",
            baseline.schema_version
        ));
    }
    Ok(baseline)
}

type ScanFormatOutputs = (Option<PathBuf>, Option<PathBuf>, Option<PathBuf>, bool);

#[allow(clippy::too_many_arguments)]
fn apply_scan_format(
    format: &Option<String>,
    output: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    sarif_out: &Option<PathBuf>,
    html_out: &Option<PathBuf>,
) -> Result<ScanFormatOutputs, String> {
    let mut json = json_out.clone();
    let mut sarif = sarif_out.clone();
    let mut html = html_out.clone();
    let mut json_stdout = false;
    if let Some(fmt) = format {
        match fmt.as_str() {
            "json" => {
                if let Some(path) = output {
                    json = Some(path.clone());
                } else if json.is_none() {
                    json_stdout = true;
                }
            }
            "sarif" => {
                let path = output.clone().or_else(|| sarif.clone()).ok_or_else(|| {
                    "--format sarif requires --output PATH or --sarif PATH".to_string()
                })?;
                sarif = Some(path);
            }
            "html" => {
                let path = output.clone().or_else(|| html.clone()).ok_or_else(|| {
                    "--format html requires --output PATH or --html PATH".to_string()
                })?;
                html = Some(path);
            }
            other => {
                return Err(format!(
                    "unsupported scan format '{other}' (use json, sarif, html)"
                ));
            }
        }
    } else if output.is_some() {
        return Err("--output requires --format".into());
    }
    Ok((json, sarif, html, json_stdout))
}

#[allow(clippy::too_many_arguments)]
fn cmd_scan(
    dir: &Path,
    profile: Option<&str>,
    policy_path: &Option<PathBuf>,
    baseline_path: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    sarif_out: &Option<PathBuf>,
    html_out: &Option<PathBuf>,
    format: &Option<String>,
    format_output: &Option<PathBuf>,
    fail_on: &Option<String>,
    fail_on_incomplete: bool,
    config: Option<&Config>,
) -> Result<u8, String> {
    let (json_out, sarif_out, html_out, json_stdout) =
        apply_scan_format(format, format_output, json_out, sarif_out, html_out)?;
    let policy = resolve_policy(profile, policy_path, config)?;
    let strict_incomplete = fail_on_incomplete
        || config.and_then(Config::fail_on_incomplete).unwrap_or(false)
        || policy.verification.fail_on_incomplete;
    let mut report = scan_directory(dir, &policy)?;
    if let Some(path) = baseline_path {
        let baseline = load_baseline_report(path)?;
        let suppressed = baseline::apply_baseline(&mut report, &baseline);
        let label = path_label(path);
        report.completeness.notes.push(format!(
            "Suppressed {suppressed} finding(s) matching baseline report '{label}' (matched by finding id)."
        ));
        println!(
            "baseline '{label}': suppressed {suppressed} previously reported finding(s), {} new finding(s) remain",
            report.findings.len()
        );
    }
    if json_stdout {
        print_json(&report)?;
    }
    if let Some(p) = &json_out {
        write_json(p, &report)?;
    }
    if let Some(p) = &sarif_out {
        let sarif = to_sarif(&report);
        write_json(p, &sarif)?;
    }
    if let Some(p) = &html_out {
        let html = render_dashboard(
            &format!("NREA Exposure Report — {}", report.root_label),
            &report,
            &DashboardExtras::default(),
        );
        write_text(p, &html)?;
    }
    println!(
        "scanned {} files ({} bytes) in '{}': {} findings (critical {}, high {}, medium {}, low {}, info {})",
        report.files_scanned,
        report.total_bytes,
        report.root_label,
        report.summary.total,
        report.summary.critical,
        report.summary.high,
        report.summary.medium,
        report.summary.low,
        report.summary.info
    );
    if !report.completeness.complete {
        println!("WARNING: scan was incomplete; see completeness in the JSON report.");
        report_incomplete(&report);
    }
    let threshold = effective_fail_on(fail_on, config, policy.verification.fail_on)?;
    let failing = report.findings_at_or_above(threshold);
    if strict_incomplete && !report.completeness.complete {
        eprintln!(
            "incomplete scan: {} input(s) not fully inspected; strict completeness is on, so this result is not a verified release (exit {EXIT_INCOMPLETE})",
            report.completeness.skipped.len()
        );
        Ok(EXIT_INCOMPLETE)
    } else if failing > 0 {
        eprintln!("policy gate: {failing} finding(s) at or above '{threshold}'");
        Ok(EXIT_GATE)
    } else {
        Ok(EXIT_OK)
    }
}

fn cmd_plan(
    scan_report: &Path,
    policy: Option<&str>,
    platform: &str,
    json_out: &Option<PathBuf>,
    markdown_out: &Option<PathBuf>,
    config: Option<&Config>,
) -> Result<u8, String> {
    let file = fs::File::open(scan_report)
        .map_err(|e| format!("read scan report {}: {e}", scan_report.display()))?;
    let mut bytes = Vec::new();
    file.take((MAX_PLAN_INPUT_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read scan report {}: {e}", scan_report.display()))?;
    if bytes.len() > MAX_PLAN_INPUT_BYTES {
        return Err(format!(
            "scan report exceeds planner size limit ({MAX_PLAN_INPUT_BYTES} bytes): {}",
            scan_report.display()
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("scan report {} is not valid UTF-8", scan_report.display()))?;
    let policy_profile = policy
        .map(str::to_owned)
        .or_else(|| config.and_then(|c| c.profile_name().map(str::to_owned)))
        .unwrap_or_else(|| "standard".to_string());
    let opts = PlanOptions::new(&policy_profile, platform);
    let plan = plan_from_json_str(&text, &opts)?;
    if let Some(p) = json_out {
        write_json(p, &plan)?;
    }
    if let Some(p) = markdown_out {
        write_text(p, &render_markdown(&plan))?;
    }
    let s = &plan.summary;
    println!(
        "plan {}: '{}' (platform {}, policy {}): risk {}, {} findings, {} actions (P0 {}, P1 {}, P2 {}, P3 {}; automated {})",
        &plan.plan_id[..12],
        plan.source.root_label,
        plan.platform.selected,
        plan.policy.profile,
        s.risk_level,
        s.findings_total,
        s.actions_total,
        s.actions_by_priority.p0,
        s.actions_by_priority.p1,
        s.actions_by_priority.p2,
        s.actions_by_priority.p3,
        s.automated_actions
    );
    if let Some(p) = json_out {
        println!("wrote plan JSON to {}", p.display());
    }
    if let Some(p) = markdown_out {
        println!("wrote plan Markdown to {}", p.display());
    }
    Ok(EXIT_OK)
}

#[allow(clippy::too_many_arguments)]
fn cmd_protect(
    dir: &Path,
    output: &Path,
    dry_run: bool,
    profile: Option<&str>,
    policy_path: &Option<PathBuf>,
    private_dir: &Option<PathBuf>,
    sign_key: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    html_out: &Option<PathBuf>,
    sarif_out: &Option<PathBuf>,
    format: &Option<String>,
    format_output: &Option<PathBuf>,
    fail_on_incomplete: bool,
    vm: bool,
    config: Option<&Config>,
) -> Result<u8, String> {
    let (json_out, sarif_out, html_out, json_stdout) =
        apply_scan_format(format, format_output, json_out, sarif_out, html_out)?;
    let policy = resolve_policy(profile, policy_path, config)?;
    let strict_incomplete = fail_on_incomplete
        || config.and_then(Config::fail_on_incomplete).unwrap_or(false)
        || policy.verification.fail_on_incomplete;
    let opts = ProtectOptions {
        output: output.to_path_buf(),
        private_dir: private_dir.clone(),
        dry_run,
        sign_key: sign_key.clone(),
    };
    let mut outcome = protect_release(dir, &policy, &opts)?;
    if vm {
        if dry_run {
            let planned = find_virtualizable(dir)?;
            println!(
                "dry-run: would virtualize {} logic file(s) into signed .nreavm modules",
                planned.len()
            );
        } else {
            apply_vm_virtualization(dir, output, sign_key, &policy)?;
            outcome.after_scan = Some(scan_directory(output, &policy)?);
            outcome.report.after_findings = outcome
                .after_scan
                .as_ref()
                .map(|s| s.summary.clone())
                .unwrap_or(outcome.report.after_findings);
            outcome.report.notes.push(
                "Virtualized critical logic into signed .nreavm modules; plaintext sources were removed from the staged copy. Native ELF/PE/Mach-O files were debug/symbol stripped where safe and sealed with a signed integrity manifest. Native machine code is not lifted into the VM.".into(),
            );
        }
    }
    if json_stdout {
        print_json(&outcome.report)?;
    }
    if let Some(p) = &json_out {
        write_json(p, &outcome.report)?;
    }
    let predicted_scan = if dry_run && outcome.after_scan.is_none() {
        let mut scan = outcome.before_scan.clone();
        scan.findings = predicted_remaining_findings(&outcome.before_scan, &outcome.report.actions);
        scan.summary = nrea_core::model::SeverityCounts::from_findings(&scan.findings);
        Some(scan)
    } else {
        None
    };
    if let Some(p) = &sarif_out {
        let scan = outcome
            .after_scan
            .as_ref()
            .or(predicted_scan.as_ref())
            .unwrap_or(&outcome.before_scan);
        write_json(p, &to_sarif(scan))?;
    }
    if let Some(p) = &html_out {
        let scan = outcome
            .after_scan
            .as_ref()
            .or(predicted_scan.as_ref())
            .unwrap_or(&outcome.before_scan);
        let extras = DashboardExtras {
            protect: Some(&outcome.report),
            ..DashboardExtras::default()
        };
        let html = render_dashboard(
            &format!("NREA protection report — {}", outcome.report.source_label),
            scan,
            &extras,
        );
        write_text(p, &html)?;
    }
    let r = &outcome.report;
    if dry_run {
        println!(
            "dry-run: planned {} action(s) for '{}' -> '{}' (zero output/archive writes; optional external adapters may use OS temp files)",
            r.actions.len(),
            r.source_label,
            r.output_label
        );
        println!(
            "predicted findings: {} -> {} (critical {}, high {})",
            r.before_findings.total,
            r.after_findings.total,
            r.after_findings.critical,
            r.after_findings.high
        );
        return Ok(EXIT_OK);
    }
    println!(
        "protected '{}' -> '{}': copied {} files ({} bytes), removed {}, archived {}, manifest written: {}, signed: {}",
        r.source_label,
        r.output_label,
        r.files_copied,
        r.bytes_copied,
        r.files_removed,
        r.files_archived,
        r.manifest_written,
        r.manifest_signed
    );
    println!(
        "findings: {} -> {} (critical {}, high {}, medium {}, low {}, info {})",
        r.before_findings.total,
        r.after_findings.total,
        r.after_findings.critical,
        r.after_findings.high,
        r.after_findings.medium,
        r.after_findings.low,
        r.after_findings.info
    );
    let incomplete_scans = std::iter::once(&outcome.before_scan)
        .chain(outcome.after_scan.as_ref())
        .filter(|s| !s.completeness.complete)
        .count();
    if incomplete_scans > 0 {
        println!("WARNING: a protect scan was incomplete; see completeness in the JSON report.");
        if strict_incomplete {
            eprintln!(
                "incomplete scan: strict completeness requires complete inspection, so this staged output is not a verified release (exit {EXIT_INCOMPLETE})"
            );
            return Ok(EXIT_INCOMPLETE);
        }
    }
    let remaining = outcome
        .after_scan
        .as_ref()
        .map(|s| s.findings_at_or_above(policy.verification.fail_on))
        .unwrap_or(0);
    if remaining > 0 {
        eprintln!(
            "policy gate: {remaining} finding(s) at or above '{}' remain in staged output",
            policy.verification.fail_on
        );
        Ok(EXIT_GATE)
    } else {
        Ok(EXIT_OK)
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_harden(
    dir: &Path,
    output: &Path,
    adapter: &str,
    targets: &[String],
    dry_run: bool,
    profile: Option<&str>,
    policy_path: &Option<PathBuf>,
    tool_dir: &Option<PathBuf>,
    mapping_dir: &Option<PathBuf>,
    sign_key: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    config: Option<&Config>,
) -> Result<u8, String> {
    let policy = resolve_policy(profile, policy_path, config)?;
    let opts = HardenOptions {
        output: output.to_path_buf(),
        adapter: adapter.to_string(),
        targets: targets.to_vec(),
        dry_run,
        tool_dir: tool_dir.clone(),
        mapping_dir: mapping_dir.clone(),
        sign_key: sign_key.clone(),
    };
    let outcome = harden_release(dir, &policy, &opts)?;
    if let Some(p) = json_out {
        write_json(p, &outcome.report)?;
    }
    let r = &outcome.report;
    if dry_run {
        println!(
            "harden dry-run: adapter '{}' via {} would transform {} target(s) in '{}' -> '{}' (zero output/mapping writes; optional external adapters may use OS temp files)",
            r.adapter,
            r.tool_command,
            r.targets.len(),
            r.source_label,
            r.output_label
        );
        return Ok(EXIT_OK);
    }
    println!(
        "hardened '{}' -> '{}' with adapter '{}' ({}): {} file(s), {} -> {} bytes",
        r.source_label,
        r.output_label,
        r.adapter,
        r.adapter_version.as_deref().unwrap_or("version unknown"),
        r.artifact_files,
        r.artifact_bytes_before,
        r.artifact_bytes_after
    );
    for c in &r.changes {
        println!(
            "  {} {}: {} -> {} bytes ({})",
            c.status, c.path, c.before_size, c.after_size, c.detail
        );
    }
    println!(
        "manifest written: {}, signed: {}, mapping archive: {}",
        r.manifest_written,
        r.manifest_signed,
        r.mapping_archive.as_deref().unwrap_or("none")
    );
    for n in &r.notes {
        println!("  note: {n}");
    }
    Ok(EXIT_OK)
}

fn cmd_attest(
    dir: &Path,
    sign_key: &Path,
    profile: Option<&str>,
    policy_path: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    dry_run: bool,
    config: Option<&Config>,
) -> Result<u8, String> {
    let policy = resolve_policy(profile, policy_path, config)?;
    if !sign_key.is_file() {
        return Err(format!("signing key not found: {}", sign_key.display()));
    }
    let key = load_signing_key(sign_key)?;
    let statement = create_statement(dir, &policy, &policy.protect.metadata_prefix)?;
    let envelope = sign_statement(&statement, &key)?;
    if dry_run {
        println!(
            "dry-run: would write {} in {}",
            PROVENANCE_FILE,
            path_label(dir)
        );
        if let Some(p) = json_out {
            write_json(p, &envelope)?;
        }
        return Ok(EXIT_OK);
    }
    write_provenance(dir, &envelope)?;
    if let Some(p) = json_out {
        write_json(p, &envelope)?;
    }
    let subject_name = statement
        .subject
        .first()
        .map(|s| s.name.as_str())
        .unwrap_or("artifact");
    let digest = statement
        .subject
        .first()
        .and_then(|s| s.digest.get("sha256"))
        .map(|s| s.as_str())
        .unwrap_or("");
    println!(
        "attested '{}': wrote {} (subject sha256 {}, files {}, signed by {})",
        subject_name,
        PROVENANCE_FILE,
        digest,
        statement
            .predicate
            .build_definition
            .external_parameters
            .file_count,
        envelope.public_key
    );
    Ok(EXIT_OK)
}

#[allow(clippy::too_many_arguments)]
fn cmd_assets_manifest(
    dir: &Path,
    profile: Option<&str>,
    policy_path: &Option<PathBuf>,
    output: &Option<PathBuf>,
    sign_key: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    dry_run: bool,
    config: Option<&Config>,
) -> Result<u8, String> {
    let policy = resolve_policy(profile, policy_path, config)?;
    if dry_run {
        let manifest = build_asset_manifest(dir, &policy, &policy.protect.metadata_prefix)?;
        println!(
            "dry-run: would write asset manifest for '{}' ({} assets, {} bytes)",
            manifest.artifact_label, manifest.asset_count, manifest.total_bytes
        );
        return Ok(EXIT_OK);
    }
    // Validate/load signing key before writing any manifest side effects.
    let signing_key = match sign_key {
        Some(key_path) => {
            if !key_path.is_file() {
                return Err(format!("signing key not found: {}", key_path.display()));
            }
            Some(load_signing_key(key_path)?)
        }
        None => None,
    };
    let manifest = build_asset_manifest(dir, &policy, &policy.protect.metadata_prefix)?;
    let manifest_path = output
        .clone()
        .unwrap_or_else(|| dir.join(ASSET_MANIFEST_FILE));
    let sig_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let sig_path = sig_dir.join(ASSET_SIGNATURE_FILE);
    write_asset_manifest_to(&manifest_path, &manifest)?;
    let signed = if let Some(key) = signing_key {
        let envelope = sign_asset_manifest(&manifest, &key)?;
        write_asset_signature_to(&sig_path, &envelope)?;
        true
    } else {
        // Remove a stale signature when regenerating an unsigned manifest.
        if sig_path.exists() {
            fs::remove_file(&sig_path)
                .map_err(|e| format!("remove stale signature {}: {e}", sig_path.display()))?;
        }
        false
    };
    let mut public_assets = 0usize;
    let mut authenticated_assets = 0usize;
    let mut private_assets = 0usize;
    for asset in &manifest.assets {
        match asset.distribution.as_str() {
            "public" => public_assets += 1,
            "authenticated" => authenticated_assets += 1,
            "private" => private_assets += 1,
            _ => {}
        }
    }
    if let Some(p) = json_out {
        let canonical = canonical_asset_manifest_bytes(&manifest)?;
        let manifest_sha256 = sha256_bytes(&canonical);
        let report = json!({
            "schema_version": "1.0",
            "tool": { "name": TOOL_NAME, "version": TOOL_VERSION },
            "artifact_label": &manifest.artifact_label,
            "generated_utc": &manifest.generated_utc,
            "asset_count": manifest.asset_count,
            "total_bytes": manifest.total_bytes,
            "public_assets": public_assets,
            "authenticated_assets": authenticated_assets,
            "private_assets": private_assets,
            "manifest_sha256": manifest_sha256,
            "signed": signed,
            "signature_present": signed,
        });
        write_json(p, &report)?;
    }
    println!(
        "asset manifest '{}': {} assets ({} bytes) -> {} (public: {}, authenticated: {}, private: {})",
        manifest.artifact_label,
        manifest.asset_count,
        manifest.total_bytes,
        manifest_path.display(),
        public_assets,
        authenticated_assets,
        private_assets
    );
    if signed {
        println!("signature: signed -> {}", sig_path.display());
    } else {
        println!("signature: unsigned (pass --sign-key to sign)");
    }
    Ok(EXIT_OK)
}

fn cmd_assets_verify(
    dir: &Path,
    public_key: &Option<String>,
    require_signature: bool,
    profile: Option<&str>,
    policy_path: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    config: Option<&Config>,
) -> Result<u8, String> {
    let policy = resolve_policy(profile, policy_path, config)?;
    let mut key_error: Option<String> = None;
    let trusted = match public_key {
        Some(spec) => match load_public_key(spec) {
            Ok(key) => Some(key),
            Err(e) => {
                key_error = Some(e);
                None
            }
        },
        None => None,
    };
    let mut report =
        verify_asset_manifest_with_policy(dir, trusted.as_ref(), require_signature, &policy)?;
    if let Some(e) = key_error {
        report.valid = false;
        report.signature_trusted = Some(false);
        report
            .notes
            .retain(|n| !n.contains("no trusted --public-key was supplied"));
        report.issues.push(format!(
            "[signature_invalid] {ASSET_SIGNATURE_FILE}: cannot load trusted public key: {e}"
        ));
    }
    if let Some(p) = json_out {
        write_json(p, &report)?;
    }
    println!(
        "assets verify '{}': {} (assets {}: public {}, authenticated {}, private {}; signature: {}, trusted: {})",
        path_label(dir),
        if report.valid { "OK" } else { "FAILED" },
        report.asset_count,
        report.public_assets,
        report.authenticated_assets,
        report.private_assets,
        match report.signature_ok {
            Some(true) => "valid",
            Some(false) => "INVALID",
            None => "none",
        },
        match report.signature_trusted {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        }
    );
    for n in &report.notes {
        println!("  note: {n}");
    }
    for i in &report.issues {
        eprintln!("  {i}");
    }
    Ok(if report.valid { EXIT_OK } else { EXIT_GATE })
}

fn cmd_assets_keygen(out: &Path, dry_run: bool) -> Result<u8, String> {
    if dry_run {
        println!(
            "dry-run: would write asset encryption key {}",
            out.display()
        );
        return Ok(EXIT_OK);
    }
    let key = generate_asset_key();
    save_asset_key(out, &key)?;
    println!(
        "wrote asset encryption key {} (KEEP SECRET, never commit or ship; AES-256-GCM, key_id {})",
        out.display(),
        asset_key_id(&key)
    );
    println!(
        "Keep it server-side or offline with a .key suffix (covered by .gitignore), rotate on exposure, and never ship it in release artifacts."
    );
    Ok(EXIT_OK)
}

fn cmd_assets_encrypt(
    input: &Path,
    output: &Path,
    key_file: &Path,
    aad: &Option<String>,
    json_out: &Option<PathBuf>,
    dry_run: bool,
) -> Result<u8, String> {
    let key = load_asset_key(key_file)?;
    if dry_run {
        println!(
            "dry-run: would encrypt '{}' -> '{}'",
            path_label(input),
            path_label(output)
        );
        return Ok(EXIT_OK);
    }
    let aad_bytes = aad.as_deref().unwrap_or("").as_bytes();
    let outcome = encrypt_file(input, output, &key, aad_bytes)?;
    if let Some(p) = json_out {
        write_json(p, &outcome)?;
    }
    println!(
        "encrypted '{}' -> '{}': algorithm {}, format {}, key_id {}, plaintext {} bytes, envelope {} bytes, chunks {}, aad_sha256 {}, plaintext_sha256 {}",
        path_label(input),
        path_label(output),
        outcome.algorithm,
        outcome.format,
        outcome.key_id,
        outcome.plaintext_bytes,
        outcome.envelope_bytes,
        outcome.chunks,
        outcome.aad_sha256,
        outcome.plaintext_sha256
    );
    println!(
        "note: encryption at rest only; a client that can decrypt the asset can still be observed at runtime."
    );
    Ok(EXIT_OK)
}

fn cmd_assets_decrypt(
    input: &Path,
    output: &Path,
    key_file: &Option<PathBuf>,
    keyring: &Option<PathBuf>,
    aad: &Option<String>,
    json_out: &Option<PathBuf>,
    dry_run: bool,
) -> Result<u8, String> {
    if dry_run {
        println!(
            "dry-run: would decrypt '{}' -> '{}'",
            path_label(input),
            path_label(output)
        );
        return Ok(EXIT_OK);
    }
    let aad_bytes = aad.as_deref().unwrap_or("").as_bytes();
    let result = match (key_file, keyring) {
        (Some(key_file), None) => {
            let key = load_asset_key(key_file)?;
            decrypt_file(input, output, &key, aad_bytes)
        }
        (None, Some(keyring_dir)) => {
            let keyring = load_keyring(keyring_dir)?;
            decrypt_file_with_keyring(input, output, &keyring, aad_bytes)
        }
        _ => {
            return Err("provide exactly one of --key-file or --keyring".to_string());
        }
    };
    match result {
        Ok(outcome) => {
            if let Some(p) = json_out {
                write_json(p, &outcome)?;
            }
            println!(
                "decrypted '{}' -> '{}': algorithm {}, format {}, key_id {}, envelope {} bytes, plaintext {} bytes, chunks {}, plaintext_sha256 {}, aad_sha256 {}",
                path_label(input),
                path_label(output),
                outcome.algorithm,
                outcome.format,
                outcome.key_id,
                outcome.envelope_bytes,
                outcome.plaintext_bytes,
                outcome.chunks,
                outcome.plaintext_sha256,
                outcome.aad_sha256
            );
            Ok(EXIT_OK)
        }
        Err(e)
            if e.starts_with("authentication failed")
                || e.starts_with("invalid encrypted asset") =>
        {
            eprintln!("nrea: error: {e}");
            Ok(EXIT_GATE)
        }
        Err(e) => Err(e),
    }
}

fn cmd_assets_rotate(
    input: &Path,
    output: &Path,
    old_key_file: &Path,
    new_key_file: &Path,
    aad: &Option<String>,
    json_out: &Option<PathBuf>,
    dry_run: bool,
) -> Result<u8, String> {
    let old_key = load_asset_key(old_key_file)?;
    let new_key = load_asset_key(new_key_file)?;
    if dry_run {
        println!(
            "dry-run: would rotate '{}' -> '{}'",
            path_label(input),
            path_label(output)
        );
        return Ok(EXIT_OK);
    }
    let aad_bytes = aad.as_deref().unwrap_or("").as_bytes();
    match rotate_file(input, output, &old_key, &new_key, aad_bytes) {
        Ok(outcome) => {
            if let Some(p) = json_out {
                write_json(p, &outcome)?;
            }
            println!(
                "rotated '{}' -> '{}': algorithm {}, input_format {}, format {}, old_key_id {}, new_key_id {}, envelope {} bytes, plaintext {} bytes, chunks {}, plaintext_sha256 {}, aad_sha256 {}",
                path_label(input),
                path_label(output),
                outcome.algorithm,
                outcome.input_format,
                outcome.format,
                outcome.old_key_id,
                outcome.new_key_id,
                outcome.envelope_bytes,
                outcome.plaintext_bytes,
                outcome.chunks,
                outcome.plaintext_sha256,
                outcome.aad_sha256
            );
            Ok(EXIT_OK)
        }
        Err(e)
            if e.starts_with("authentication failed")
                || e.starts_with("invalid encrypted asset") =>
        {
            eprintln!("nrea: error: {e}");
            Ok(EXIT_GATE)
        }
        Err(e) => Err(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_vm_virtualization(
    source: &Path,
    output: &Path,
    sign_key: &Option<PathBuf>,
    policy: &Policy,
) -> Result<(), String> {
    let key_path = sign_key.as_ref().ok_or_else(|| {
        "protect --vm requires --sign-key so virtualized modules and the release manifest are Ed25519-signed"
            .to_string()
    })?;
    let signing = load_signing_key(key_path)?;
    let report = virtualize_release(source, output, &signing)?;
    println!(
        "virtualized {} logic file(s) into signed bytecode modules",
        report.modules.len()
    );
    for module in &report.modules {
        println!("  {} -> {}", module.source, module.output);
    }
    if output.join(NATIVE_MANIFEST_FILE).is_file() {
        println!(
            "native hardening: stripped debug/symbol metadata where safe and wrote a signed integrity manifest (not native lifting)"
        );
    }
    let opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: true,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let manifest = build_manifest(output, &policy.protect.metadata_prefix, &opts)?;
    write_manifest(output, &manifest)?;
    let env = sign_manifest(&manifest, &signing)?;
    write_signature(output, &env)?;
    Ok(())
}

fn parse_vm_args(args: &[String]) -> Vec<nrea_vm::Value> {
    args.iter().map(|a| parse_arg(a)).collect()
}

fn cmd_vm_compile(
    input: &Path,
    output: &Path,
    sign_key: &Path,
    dry_run: bool,
) -> Result<u8, String> {
    let signing = load_signing_key(sign_key)?;
    if dry_run {
        println!(
            "dry-run: would compile '{}' -> '{}'",
            path_label(input),
            path_label(output)
        );
        return Ok(EXIT_OK);
    }
    let module = compile_file(input, output, &signing)?;
    println!(
        "compiled '{}' -> '{}' ({} bytes, pubkey {})",
        path_label(input),
        path_label(output),
        module.bytes.len(),
        module.public_key_hex
    );
    Ok(EXIT_OK)
}

fn read_module_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to read symlink module: {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!("module is not a regular file: {}", path.display()));
    }
    if meta.len() > MAX_MODULE_BYTES {
        return Err(format!(
            "virtualized module exceeds size limit ({MAX_MODULE_BYTES} bytes): {}",
            path.display()
        ));
    }
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_MODULE_BYTES {
        return Err(format!(
            "virtualized module exceeds size limit ({MAX_MODULE_BYTES} bytes): {}",
            path.display()
        ));
    }
    Ok(bytes)
}

fn cmd_vm_run(
    module: &Path,
    func: &str,
    args: &[String],
    public_key: Option<&str>,
    strict_runtime: bool,
) -> Result<u8, String> {
    let bytes = read_module_bounded(module)?;
    let trusted = match public_key {
        Some(spec) => Some(load_public_key(spec)?),
        None => None,
    };
    let value = run_module(
        &bytes,
        func,
        &parse_vm_args(args),
        trusted.as_ref(),
        &RunOptions {
            strict_debugger: strict_runtime,
        },
    )?;
    println!("{}", format_value(&value));
    Ok(EXIT_OK)
}

fn cmd_vm_eval(input: &Path, func: &str, args: &[String]) -> Result<u8, String> {
    let value = unprotected_eval(input, func, &parse_vm_args(args))?;
    println!("{}", format_value(&value));
    Ok(EXIT_OK)
}

fn cmd_vm_inspect(module: &Path, public_key: Option<&str>) -> Result<u8, String> {
    let bytes = read_module_bounded(module)?;
    let trusted = match public_key {
        Some(spec) => Some(load_public_key(spec)?),
        None => None,
    };
    let program = open_module(&bytes, trusted.as_ref())?;
    let leaked = ["NREA-DEMO-LICENSE-OK", "check_license", "fn "]
        .iter()
        .any(|s| module_contains(&bytes, s.as_bytes()));
    println!("module: {}", path_label(module));
    println!("functions: {}", program.functions.len());
    println!("strings: {} (encrypted at rest)", program.strings.len());
    println!(
        "static inspection: {}",
        if leaked {
            "FAILED: recognizable source strings remain"
        } else {
            "no recognizable source strings in the sealed module"
        }
    );
    if leaked {
        return Ok(EXIT_GATE);
    }
    Ok(EXIT_OK)
}

#[allow(clippy::too_many_arguments)]
fn cmd_verify(
    dir: &Path,
    public_key: &Option<String>,
    policy_path: &Option<PathBuf>,
    require_signature: bool,
    json_out: &Option<PathBuf>,
    provenance: bool,
    provenance_json: &Option<PathBuf>,
    config: Option<&Config>,
) -> Result<u8, String> {
    let policy = resolve_policy_file_or_default(policy_path, config)?;
    let opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: true,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let req_sig = require_signature || policy.verification.require_signature;
    let report = verify_directory(
        dir,
        &policy.protect.metadata_prefix,
        public_key.as_deref(),
        req_sig,
        &opts,
    )?;
    if let Some(p) = json_out {
        write_json(p, &report)?;
    }
    println!(
        "verify '{}': {} (expected {}, verified {}, missing {}, modified {}, unexpected {}, signature: {})",
        report.root_label,
        if report.ok { "OK" } else { "FAILED" },
        report.files_expected,
        report.files_verified,
        report.files_missing,
        report.files_modified,
        report.files_unexpected,
        match report.signature_ok {
            Some(true) if report.signature_trusted == Some(true) => "valid, trusted",
            Some(true) => "valid, publisher not trusted",
            Some(false) => "INVALID",
            None if !report.manifest_ok => "not checked",
            None => "none",
        }
    );
    if !report.manifest_present {
        eprintln!("  hint: verify the staged output containing nrea-manifest.json.");
    }
    for note in &report.notes {
        println!("  note: {note}");
    }
    for i in &report.issues {
        eprintln!("  [{}] {}: {}", i.kind, i.path, i.detail);
    }
    let trusted_vk = public_key
        .as_deref()
        .and_then(|spec| load_public_key(spec).ok());
    let pv = verify_provenance(dir, trusted_vk.as_ref(), provenance)?;
    if let Some(p) = provenance_json {
        write_json(p, &pv)?;
    }
    let provenance_line = if pv.present {
        if pv.valid {
            "OK"
        } else {
            "FAILED"
        }
    } else if provenance {
        "FAILED"
    } else {
        "none"
    };
    println!("provenance: {provenance_line}");
    for n in &pv.notes {
        println!("  provenance note: {n}");
    }
    for i in &pv.issues {
        eprintln!("  provenance: {i}");
    }
    let provenance_ok = !provenance || (pv.present && pv.valid);
    let native_ok = if dir.join(NATIVE_MANIFEST_FILE).exists() {
        match verify_native_release(dir, trusted_vk.as_ref()) {
            Ok(manifest) => {
                println!(
                    "native integrity: OK ({} artifact(s); stripping + signed seal, not native lifting)",
                    manifest.artifacts.len()
                );
                true
            }
            Err(e) => {
                eprintln!("  native integrity: FAILED: {e}");
                false
            }
        }
    } else {
        true
    };
    Ok(if report.ok && provenance_ok && native_ok {
        EXIT_OK
    } else {
        EXIT_GATE
    })
}

fn cmd_compare(
    left: &Path,
    right: &Path,
    policy_path: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    html_out: &Option<PathBuf>,
    config: Option<&Config>,
) -> Result<u8, String> {
    let policy = resolve_policy_file_or_default(policy_path, config)?;
    let report = compare_directories(left, right, &policy)?;
    if let Some(p) = json_out {
        write_json(p, &report)?;
    }
    if let Some(p) = html_out {
        let scan = scan_directory(right, &policy)?;
        let extras = DashboardExtras {
            compare: Some(&report),
            ..DashboardExtras::default()
        };
        let html = render_dashboard(
            &format!(
                "NREA comparison — {} vs {}",
                report.left_label, report.right_label
            ),
            &scan,
            &extras,
        );
        write_text(p, &html)?;
    }
    println!(
        "compare '{}' vs '{}': files {} -> {}, bytes {} -> {} (delta {}), findings {} -> {} (resolved {}, remaining {})",
        report.left_label,
        report.right_label,
        report.left_files,
        report.right_files,
        report.left_bytes,
        report.right_bytes,
        report.bytes_delta,
        report.left_findings.total,
        report.right_findings.total,
        report.findings_resolved,
        report.findings_remaining
    );
    Ok(EXIT_OK)
}

fn parse_benchmark_runs(value: &str) -> Result<usize, String> {
    let parsed: usize = value
        .parse()
        .map_err(|_| "runs must be an integer between 1 and 50".to_string())?;
    if !(1..=50).contains(&parsed) {
        return Err("runs must be between 1 and 50".to_string());
    }
    Ok(parsed)
}

fn parse_timeout_secs(value: &str) -> Result<u64, String> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| "timeout must be an integer between 1 and 3600 seconds".to_string())?;
    if !(1..=3600).contains(&parsed) {
        return Err("timeout must be between 1 and 3600 seconds".to_string());
    }
    Ok(parsed)
}

#[allow(clippy::too_many_arguments)]
fn cmd_benchmark(
    dir: &Path,
    command: &Option<String>,
    runs: usize,
    timeout_secs: u64,
    policy_path: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    html_out: &Option<PathBuf>,
    config: Option<&Config>,
) -> Result<u8, String> {
    let policy = resolve_policy_file_or_default(policy_path, config)?;
    let cmd_vec = command.as_ref().map(|c| split_command(c));
    let result: BenchmarkResult = benchmark_artifact_with_timeout(
        dir,
        cmd_vec.as_deref(),
        runs,
        &policy,
        std::time::Duration::from_secs(timeout_secs),
    )?;
    if let Some(p) = json_out {
        write_json(p, &result)?;
    }
    if let Some(p) = html_out {
        let scan = scan_directory(dir, &policy)?;
        let extras = DashboardExtras {
            benchmark: Some(&result),
            functional: result.functional.as_ref(),
            ..DashboardExtras::default()
        };
        let html = render_dashboard(
            &format!("NREA benchmark — {}", result.artifact_label),
            &scan,
            &extras,
        );
        write_text(p, &html)?;
    }
    println!(
        "benchmark '{}': {} files, {} bytes, sha256 {}, functional: {}, startup: {}",
        result.artifact_label,
        result.artifact_files,
        result.artifact_bytes,
        result.artifact_sha256,
        result
            .functional
            .as_ref()
            .map(|f| format!("{}/{} passed (median {} ms)", f.passed, f.runs, f.median_ms))
            .unwrap_or_else(|| "NOT MEASURED".into()),
        result.startup_measurement
    );
    if let Some(f) = &result.functional {
        if f.failed > 0 || f.passed == 0 {
            return Ok(EXIT_GATE);
        }
    }
    Ok(EXIT_OK)
}

fn cmd_sbom(
    dir: &Path,
    output: &Option<PathBuf>,
    policy_path: &Option<PathBuf>,
    config: Option<&Config>,
) -> Result<u8, String> {
    let policy = resolve_policy_file_or_default(policy_path, config)?;
    let opts = WalkOptions {
        max_depth: policy.limits.max_depth,
        max_files: policy.limits.max_files,
        max_total_bytes: policy.limits.max_total_bytes,
        compute_hashes: true,
        exclude_dirs: policy.scan.excluded_dirs.clone(),
    };
    let walked = walk(dir, &opts)?;
    if walked.is_partial() {
        return Err("SBOM walk truncated by policy limits or hit unreadable entries".into());
    }
    let mut components = Vec::new();
    for f in &walked.files {
        if !f.rel.contains('/') && f.rel.starts_with(&policy.protect.metadata_prefix) {
            continue;
        }
        let sha = match &f.sha256 {
            Some(h) => h.clone(),
            None => sha256_file(&f.abs)?.0,
        };
        components.push(json!({
            "type": "file",
            "bom-ref": format!("file:{}", f.rel),
            "name": f.rel,
            "hashes": [{ "alg": "SHA-256", "content": sha }]
        }));
    }
    let label = path_label(dir);
    let mut metadata = json!({
        "tools": { "components": [{ "type": "application", "name": "nrea", "version": TOOL_VERSION }] },
        "component": { "type": "application", "name": label },
        "properties": [
            { "name": "nrea:note", "value": "Built-in file inventory SBOM. Dependency-level SBOM generation requires an external tool such as Syft (not installed = UNKNOWN/SKIPPED). Set SOURCE_DATE_EPOCH to emit a deterministic timestamp." }
        ]
    });
    if let Ok(epoch) = std::env::var("SOURCE_DATE_EPOCH") {
        if let Ok(secs) = epoch.parse::<u64>() {
            metadata["timestamp"] = json!(nrea_core::fsutil::format_utc(secs));
        }
    }
    let sbom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:nrea-{}", nrea_core::fsutil::sha256_bytes(label.as_bytes())),
        "version": 1,
        "metadata": metadata,
        "components": components
    });
    match output {
        Some(p) => {
            write_json(p, &sbom)?;
            println!(
                "wrote SBOM with {} file components to {}",
                components.len(),
                p.display()
            );
        }
        None => print_json(&sbom)?,
    }
    Ok(EXIT_OK)
}

fn resolve_llm_path(
    dir: &Option<PathBuf>,
    explicit: &Option<PathBuf>,
    file_name: &str,
) -> Result<Option<PathBuf>, String> {
    if let Some(p) = explicit {
        if !p.is_file() {
            return Err(format!("LLM benchmark file not found: {}", p.display()));
        }
        return Ok(Some(p.clone()));
    }
    if let Some(d) = dir {
        let candidate = d.join(file_name);
        if candidate.is_file() {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn load_llm_bundle(
    llm_dir: &Option<PathBuf>,
    llm_baseline: &Option<PathBuf>,
    llm_protected: &Option<PathBuf>,
) -> Result<Option<serde_json::Value>, String> {
    if let Some(d) = llm_dir {
        if !d.is_dir() {
            return Err(format!(
                "LLM benchmark directory not found: {}",
                d.display()
            ));
        }
    }
    let baseline_path = resolve_llm_path(llm_dir, llm_baseline, "llm-baseline.json")?;
    let protected_path = resolve_llm_path(llm_dir, llm_protected, "llm-protected.json")?;
    let baseline: Option<serde_json::Value> = match &baseline_path {
        Some(p) => Some(load_json(p)?),
        None => None,
    };
    let protected: Option<serde_json::Value> = match &protected_path {
        Some(p) => Some(load_json(p)?),
        None => None,
    };
    if baseline.is_none() && protected.is_none() {
        return Ok(None);
    }
    Ok(Some(json!({
        "baseline": baseline,
        "protected": protected
    })))
}

#[allow(clippy::too_many_arguments)]
fn cmd_report(
    input: &Path,
    format: &str,
    output: &Option<PathBuf>,
    protect: &Option<PathBuf>,
    compare: &Option<PathBuf>,
    verify: &Option<PathBuf>,
    benchmark: &Option<PathBuf>,
    ai: &Option<PathBuf>,
    llm_dir: &Option<PathBuf>,
    llm_baseline: &Option<PathBuf>,
    llm_protected: &Option<PathBuf>,
) -> Result<u8, String> {
    let scan: ScanReport = load_json(input)?;
    if scan.schema_version != REPORT_SCHEMA_VERSION {
        return Err(format!(
            "scan report schema_version '{}' is not supported (expected {REPORT_SCHEMA_VERSION})",
            scan.schema_version
        ));
    }
    let protect_r: Option<ProtectReport> = match protect {
        Some(p) => Some(load_json(p)?),
        None => None,
    };
    let compare_r: Option<CompareReport> = match compare {
        Some(p) => Some(load_json(p)?),
        None => None,
    };
    let verify_r: Option<VerificationReport> = match verify {
        Some(p) => Some(load_json(p)?),
        None => None,
    };
    let bench_r: Option<BenchmarkResult> = match benchmark {
        Some(p) => Some(load_json(p)?),
        None => None,
    };
    let ai_v: Option<serde_json::Value> = match ai {
        Some(p) => Some(load_json(p)?),
        None => None,
    };
    let llm_v = load_llm_bundle(llm_dir, llm_baseline, llm_protected)?;
    let text = match format {
        "html" => {
            let extras = DashboardExtras {
                protect: protect_r.as_ref(),
                compare: compare_r.as_ref(),
                verification: verify_r.as_ref(),
                benchmark: bench_r.as_ref(),
                functional: bench_r.as_ref().and_then(|b| b.functional.as_ref()),
                ai_benchmark: ai_v.as_ref(),
                human_benchmark: None,
                llm: llm_v.as_ref(),
                sbom_status: None,
                provenance_status: None,
            };
            render_dashboard(
                &format!("NREA security report — {}", scan.root_label),
                &scan,
                &extras,
            )
        }
        "sarif" => serde_json::to_string_pretty(&to_sarif(&scan)).map_err(|e| e.to_string())?,
        "json" => serde_json::to_string_pretty(&scan).map_err(|e| e.to_string())?,
        other => {
            return Err(format!(
                "unsupported report format '{other}' (use html, sarif, json)"
            ))
        }
    };
    match output {
        Some(p) => {
            write_text(p, &text)?;
            println!("wrote {} report to {}", format, p.display());
        }
        None => println!("{text}"),
    }
    Ok(EXIT_OK)
}

fn cmd_list_presets() -> Result<u8, String> {
    println!("Available policy presets for `nrea init --preset <name>`:");
    for preset in Preset::ALL {
        println!(
            "  {:<7} profile={:<8} {}",
            preset.as_str(),
            preset.base_profile().as_str(),
            preset.summary()
        );
    }
    println!("No preset: same as --profile standard (nrea-standard).");
    Ok(EXIT_OK)
}

fn cmd_init(
    dir: &Path,
    profile: &Option<String>,
    preset: &Option<String>,
    generate_keys: bool,
    force: bool,
    dry_run: bool,
) -> Result<u8, String> {
    if profile.is_some() && preset.is_some() {
        return Err(
            "--preset and --profile cannot be combined; presets choose their own base profile"
                .into(),
        );
    }
    let (policy, preset_label) = match (profile, preset) {
        (Some(profile), None) => {
            let prof: Profile = profile.parse()?;
            (Policy::for_profile(prof), None)
        }
        (None, Some(preset)) => {
            let preset: Preset = preset.parse()?;
            (
                Policy::for_preset(preset),
                Some(format!(
                    "{} (base profile {})",
                    preset.as_str(),
                    preset.base_profile().as_str()
                )),
            )
        }
        (None, None) => (Policy::for_profile(Profile::Standard), None),
        (Some(_), Some(_)) => unreachable!("conflict checked above"),
    };
    let policy_path = dir.join(POLICY_FILE);
    if policy_path.exists() && !force {
        return Err(format!(
            "{} already exists; pass --force to overwrite",
            policy_path.display()
        ));
    }
    policy.validate()?;
    if dry_run {
        println!("dry-run: would write {}", policy_path.display());
        if generate_keys {
            println!(
                "dry-run: would write {} and {}",
                dir.join("nrea-signing-key.json").display(),
                dir.join("nrea-public-key.json").display()
            );
        }
        return Ok(EXIT_OK);
    }
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    write_text(&policy_path, &format!("{}\n", policy.to_pretty_json()))?;
    println!("wrote {}", policy_path.display());
    if let Some(label) = preset_label {
        println!("preset: {label}");
    }
    if generate_keys {
        let key = generate_keypair();
        let priv_path = dir.join("nrea-signing-key.json");
        let pub_path = dir.join("nrea-public-key.json");
        save_private_key(&priv_path, &key)?;
        save_public_key(&pub_path, &key)?;
        println!(
            "wrote private key {} (KEEP SECRET, never commit or ship)",
            priv_path.display()
        );
        println!("wrote public key {}", pub_path.display());
        println!("Add nrea-signing-key.json to .gitignore and store it in a secret manager.");
    }
    println!(
        "next: nrea scan <release-dir> --policy {}",
        policy_path.display()
    );
    Ok(EXIT_OK)
}

fn cmd_keygen(out: &Path, public_out: &Option<PathBuf>, dry_run: bool) -> Result<u8, String> {
    if dry_run {
        println!("dry-run: would write private key {}", out.display());
        if let Some(p) = public_out {
            println!("dry-run: would write public key {}", p.display());
        }
        return Ok(EXIT_OK);
    }
    let key = generate_keypair();
    save_private_key(out, &key)?;
    println!(
        "wrote private key {} (KEEP SECRET, never commit or ship)",
        out.display()
    );
    if let Some(p) = public_out {
        save_public_key(p, &key)?;
        println!("wrote public key {}", p.display());
    } else {
        println!("public key (hex): {}", key.public_key);
    }
    Ok(EXIT_OK)
}

fn cmd_doctor(json_out: &Option<PathBuf>) -> Result<u8, String> {
    let mut tools = Vec::new();
    for name in [
        "cargo",
        "rustc",
        "dotnet",
        "node",
        "python",
        "gitleaks",
        "syft",
        "osv-scanner",
        "trivy",
        "cosign",
    ] {
        let found = find_tool(name);
        let version = if found.is_some() {
            tool_version(name)
        } else {
            None
        };
        tools.push(ToolCheck {
            name: name.into(),
            found: found.is_some(),
            path: found.as_ref().map(|p| p.display().to_string()),
            version,
            detail: if found.is_some() {
                "found on PATH".into()
            } else {
                "missing: optional capability reported as UNKNOWN/SKIPPED".into()
            },
        });
    }
    let report = DoctorReport {
        schema_version: REPORT_SCHEMA_VERSION.into(),
        tool: ToolInfo {
            name: TOOL_NAME.into(),
            version: TOOL_VERSION.into(),
        },
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        tools,
        notes: vec![
            "NREA core protection, manifests, signing, verification, and reporting are built-in and need no external tools.".into(),
            "External scanners (gitleaks, syft, osv-scanner, trivy, cosign) are optional adapters; missing tools are UNKNOWN, not clean.".into(),
            "No telemetry and no network calls are made by these commands.".into(),
        ],
    };
    if let Some(p) = json_out {
        write_json(p, &report)?;
    }
    println!("nrea {} on {}/{}", TOOL_VERSION, report.os, report.arch);
    for t in &report.tools {
        println!(
            "  {:<12} {} {}",
            t.name,
            if t.found { "found" } else { "MISSING" },
            t.version.as_deref().unwrap_or("")
        );
    }
    Ok(EXIT_OK)
}

fn default_tasks_path(dir: &Path) -> PathBuf {
    // Look for benchmarks/tasks matching the fixture directory name, then generic default.
    let name = path_label(dir);
    let candidates = [
        PathBuf::from("benchmarks/tasks").join(format!("{name}.json")),
        dir.join("benchmarks/tasks").join("tasks.json"),
    ];
    for c in candidates {
        if c.is_file() {
            return c;
        }
    }
    PathBuf::from("benchmarks/tasks").join(format!("{name}.json"))
}

#[allow(clippy::too_many_arguments)]
fn cmd_ai_scan(
    dir: &Path,
    profile: Option<&str>,
    policy_path: &Option<PathBuf>,
    baseline_path: &Option<PathBuf>,
    tasks: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    html_out: &Option<PathBuf>,
    fail_on: &Option<String>,
    config: Option<&Config>,
) -> Result<u8, String> {
    let policy = resolve_policy(profile, policy_path, config)?;
    let baseline = match baseline_path {
        Some(path) => Some((load_baseline_report(path)?, path_label(path))),
        None => None,
    };
    let tasks_path = tasks.clone().unwrap_or_else(|| default_tasks_path(dir));
    let tp = if tasks_path.is_file() {
        Some(tasks_path.as_path())
    } else {
        None
    };
    let mut shield = ai_scan(dir, &policy, tp)?;
    if let Some((baseline_report, label)) = &baseline {
        let suppressed = baseline::filter_findings(&mut shield.findings, baseline_report);
        let marker_total = shield.summary["logic_markers_total"].as_u64().unwrap_or(0) as usize;
        let marker_exposed = shield.summary["logic_markers_exposed"]
            .as_u64()
            .unwrap_or(0) as usize;
        shield.summary =
            nrea_benchmark::ai_scan_summary(&shield.findings, marker_total, marker_exposed);
        shield.recommendations = nrea_benchmark::ai_scan_recommendations(
            &shield.findings,
            &policy,
            marker_exposed,
            marker_total,
        );
        shield.limitations.push(format!(
            "Suppressed {suppressed} finding(s) matching baseline report '{label}' (matched by finding id)."
        ));
        println!(
            "baseline '{label}': suppressed {suppressed} previously reported finding(s), {} new finding(s) remain",
            shield.findings.len()
        );
    }
    if let Some(p) = json_out {
        write_json(p, &shield)?;
    }
    if let Some(p) = html_out {
        let mut scan = scan_directory(dir, &policy)?;
        if let Some((baseline_report, label)) = &baseline {
            let suppressed = baseline::apply_baseline(&mut scan, baseline_report);
            scan.completeness.notes.push(format!(
                "Suppressed {suppressed} finding(s) matching baseline report '{label}' (matched by finding id)."
            ));
        }
        let ai_val = serde_json::to_value(&shield).map_err(|e| e.to_string())?;
        let extras = DashboardExtras {
            ai_benchmark: Some(&ai_val),
            ..DashboardExtras::default()
        };
        let html = render_dashboard(
            &format!("NREA AI Shield scan \u{2014} {}", shield.root_label),
            &scan,
            &extras,
        );
        write_text(p, &html)?;
    }
    println!(
        "AI Shield deterministic exposure oracle '{}': {} findings, logic markers exposed {}/{} (no LLM)",
        shield.root_label,
        shield.findings.len(),
        shield.summary["logic_markers_exposed"],
        shield.summary["logic_markers_total"]
    );
    for r in &shield.recommendations {
        println!("  recommendation: {r}");
    }
    let threshold = effective_fail_on(fail_on, config, policy.verification.fail_on)?;
    let failing = shield
        .findings
        .iter()
        .filter(|f| f.severity >= threshold)
        .count();
    if failing > 0 {
        eprintln!("policy gate: {failing} finding(s) at or above '{threshold}'");
        Ok(EXIT_GATE)
    } else {
        Ok(EXIT_OK)
    }
}

fn cmd_ai_benchmark(
    baseline: &Path,
    protected: &Option<PathBuf>,
    tasks: &Option<PathBuf>,
    policy_path: &Option<PathBuf>,
    json_out: &Option<PathBuf>,
    html_out: &Option<PathBuf>,
    config: Option<&Config>,
) -> Result<u8, String> {
    let policy = resolve_policy_file_or_default(policy_path, config)?;
    let tasks_path = tasks
        .clone()
        .unwrap_or_else(|| default_tasks_path(baseline));
    if !tasks_path.is_file() {
        return Err(format!(
            "tasks file not found: {} (pass --tasks)",
            tasks_path.display()
        ));
    }
    let result = ai_benchmark(baseline, protected.as_deref(), &tasks_path, &policy)?;
    if let Some(p) = json_out {
        write_json(p, &result)?;
    }
    if let Some(p) = html_out {
        let scan = scan_directory(protected.as_deref().unwrap_or(baseline), &policy)?;
        let ai_val = serde_json::to_value(&result).map_err(|e| e.to_string())?;
        let extras = DashboardExtras {
            ai_benchmark: Some(&ai_val),
            ..DashboardExtras::default()
        };
        let html = render_dashboard(
            &format!("NREA AI Shield benchmark — {}", result.suite_name),
            &scan,
            &extras,
        );
        write_text(p, &html)?;
    }
    println!(
        "AI Shield benchmark '{}' ({} tasks): baseline exposed {}/{}",
        result.suite_name,
        result.summary.total_tasks,
        result.summary.baseline_exposed,
        result.summary.total_tasks
    );
    if let Some(pe) = result.summary.protected_exposed {
        println!(
            "  protected exposed {}/{} (reduction {} tasks); deterministic oracle MEASURED, LLM model runs NOT MEASURED",
            pe, result.summary.total_tasks, result.summary.exposure_reduction_tasks.unwrap_or(0)
        );
    }
    Ok(EXIT_OK)
}

fn cmd_ai_report(input: &Path, scan_path: &Option<PathBuf>, output: &Path) -> Result<u8, String> {
    let ai_val: serde_json::Value = load_json(input)?;
    let scan: ScanReport = match scan_path {
        Some(p) => load_json(p)?,
        None => {
            let label = ai_val
                .get("protected_label")
                .or_else(|| ai_val.get("baseline_label"))
                .and_then(|v| v.as_str())
                .unwrap_or("artifact")
                .to_string();
            ScanReport {
                schema_version: REPORT_SCHEMA_VERSION.into(),
                tool: ToolInfo {
                    name: TOOL_NAME.into(),
                    version: TOOL_VERSION.into(),
                },
                generated_utc: utc_now(),
                root_label: label,
                profile: "standard".into(),
                policy_name: "nrea-standard".into(),
                policy_schema_version: nrea_core::POLICY_SCHEMA_VERSION.into(),
                files_scanned: 0,
                directories_scanned: 0,
                total_bytes: 0,
                findings: Vec::new(),
                summary: Default::default(),
                assets: Vec::new(),
                capabilities: Vec::new(),
                external_sbom: None,
                completeness: nrea_core::model::Completeness {
                    // No artifact was scanned, so this shell must not claim completeness.
                    complete: false,
                    skipped: Vec::new(),
                    notes: vec![
                        "Minimal scan shell for AI report; pass --scan for full artifact findings."
                            .into(),
                    ],
                },
                limitations: vec!["See AI Shield limitations in the benchmark notes.".into()],
            }
        }
    };
    let extras = DashboardExtras {
        ai_benchmark: Some(&ai_val),
        ..DashboardExtras::default()
    };
    let html = render_dashboard(
        &format!("NREA AI Shield report — {}", scan.root_label),
        &scan,
        &extras,
    );
    write_text(output, &html)?;
    println!("wrote AI Shield HTML report to {}", output.display());
    Ok(EXIT_OK)
}

fn command_uses_config(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Scan { .. }
            | Commands::Plan { .. }
            | Commands::Protect { .. }
            | Commands::Harden { .. }
            | Commands::Attest { .. }
            | Commands::Verify { .. }
            | Commands::Compare { .. }
            | Commands::Benchmark { .. }
            | Commands::Sbom { .. }
            | Commands::Assets {
                command: AssetsCommands::Manifest { .. } | AssetsCommands::Verify { .. }
            }
            | Commands::Ai {
                command: AiCommands::Scan { .. }
                    | AiCommands::Benchmark { .. }
                    | AiCommands::Compare { .. }
            }
    )
}

fn run(cli: Cli) -> Result<u8, String> {
    let Cli {
        config: config_path,
        no_config,
        color,
        command,
    } = cli;
    COLOR_ENABLED.store(resolve_color(color), Ordering::Relaxed);
    if no_config && config_path.is_some() {
        return Err("--config cannot be combined with --no-config".into());
    }
    let config = if config_path.is_some() || (command_uses_config(&command) && !no_config) {
        Config::load(config_path.as_deref())?
    } else {
        None
    };
    let config_ref = config.as_ref();
    match command {
        Commands::Init {
            dir,
            profile,
            preset,
            list_presets,
            generate_keys,
            force,
            dry_run,
        } => {
            if list_presets {
                cmd_list_presets()
            } else {
                cmd_init(&dir, &profile, &preset, generate_keys, force, dry_run)
            }
        }
        Commands::Doctor { json } => cmd_doctor(&json),
        Commands::Keygen {
            out,
            public_out,
            dry_run,
        } => cmd_keygen(&out, &public_out, dry_run),
        Commands::Scan {
            dir,
            profile,
            policy,
            baseline,
            json,
            sarif,
            html,
            format,
            output,
            fail_on,
            fail_on_incomplete,
        } => cmd_scan(
            &dir,
            profile.as_deref(),
            &policy,
            &baseline,
            &json,
            &sarif,
            &html,
            &format,
            &output,
            &fail_on,
            fail_on_incomplete,
            config_ref,
        ),
        Commands::Plan {
            scan_report,
            policy,
            platform,
            json,
            markdown,
        } => cmd_plan(
            &scan_report,
            policy.as_deref(),
            &platform,
            &json,
            &markdown,
            config_ref,
        ),
        Commands::Protect {
            dir,
            output,
            dry_run,
            profile,
            policy,
            private_dir,
            sign_key,
            json,
            html,
            sarif,
            format,
            format_output,
            fail_on_incomplete,
            vm,
        } => cmd_protect(
            &dir,
            &output,
            dry_run,
            profile.as_deref(),
            &policy,
            &private_dir,
            &sign_key,
            &json,
            &html,
            &sarif,
            &format,
            &format_output,
            fail_on_incomplete,
            vm,
            config_ref,
        ),
        Commands::Vm { command } => match command {
            VmCommands::Compile {
                input,
                output,
                sign_key,
                dry_run,
            } => cmd_vm_compile(&input, &output, &sign_key, dry_run),
            VmCommands::Run {
                module,
                func,
                args,
                public_key,
                strict_runtime,
            } => cmd_vm_run(&module, &func, &args, public_key.as_deref(), strict_runtime),
            VmCommands::Eval { input, func, args } => cmd_vm_eval(&input, &func, &args),
            VmCommands::Inspect { module, public_key } => {
                cmd_vm_inspect(&module, public_key.as_deref())
            }
        },
        Commands::Harden {
            dir,
            output,
            adapter,
            targets,
            dry_run,
            profile,
            policy,
            tool_dir,
            mapping_dir,
            sign_key,
            json,
        } => cmd_harden(
            &dir,
            &output,
            &adapter,
            &targets,
            dry_run,
            profile.as_deref(),
            &policy,
            &tool_dir,
            &mapping_dir,
            &sign_key,
            &json,
            config_ref,
        ),
        Commands::Assets { command } => match command {
            AssetsCommands::Manifest {
                dir,
                profile,
                policy,
                output,
                sign_key,
                json,
                dry_run,
            } => cmd_assets_manifest(
                &dir,
                profile.as_deref(),
                &policy,
                &output,
                &sign_key,
                &json,
                dry_run,
                config_ref,
            ),
            AssetsCommands::Verify {
                dir,
                public_key,
                require_signature,
                profile,
                policy,
                json,
            } => cmd_assets_verify(
                &dir,
                &public_key,
                require_signature,
                profile.as_deref(),
                &policy,
                &json,
                config_ref,
            ),
            AssetsCommands::Keygen { out, dry_run } => cmd_assets_keygen(&out, dry_run),
            AssetsCommands::Encrypt {
                input,
                output,
                key_file,
                aad,
                json,
                dry_run,
            } => cmd_assets_encrypt(&input, &output, &key_file, &aad, &json, dry_run),
            AssetsCommands::Decrypt {
                input,
                output,
                key_file,
                keyring,
                aad,
                json,
                dry_run,
            } => cmd_assets_decrypt(&input, &output, &key_file, &keyring, &aad, &json, dry_run),
            AssetsCommands::Rotate {
                input,
                output,
                old_key_file,
                new_key_file,
                aad,
                json,
                dry_run,
            } => cmd_assets_rotate(
                &input,
                &output,
                &old_key_file,
                &new_key_file,
                &aad,
                &json,
                dry_run,
            ),
        },
        Commands::Attest {
            dir,
            sign_key,
            profile,
            policy,
            json,
            dry_run,
        } => cmd_attest(
            &dir,
            &sign_key,
            profile.as_deref(),
            &policy,
            &json,
            dry_run,
            config_ref,
        ),
        Commands::Verify {
            dir,
            public_key,
            policy,
            require_signature,
            json,
            provenance,
            provenance_json,
        } => cmd_verify(
            &dir,
            &public_key,
            &policy,
            require_signature,
            &json,
            provenance,
            &provenance_json,
            config_ref,
        ),
        Commands::Compare {
            left,
            right,
            policy,
            json,
            html,
        } => cmd_compare(&left, &right, &policy, &json, &html, config_ref),
        Commands::Benchmark {
            dir,
            command,
            runs,
            timeout_secs,
            policy,
            json,
            html,
        } => cmd_benchmark(
            &dir,
            &command,
            runs,
            timeout_secs,
            &policy,
            &json,
            &html,
            config_ref,
        ),
        Commands::Sbom {
            dir,
            output,
            policy,
        } => cmd_sbom(&dir, &output, &policy, config_ref),
        Commands::Report {
            input,
            format,
            output,
            protect,
            compare,
            verify,
            benchmark,
            ai,
            llm_dir,
            llm_baseline,
            llm_protected,
        } => cmd_report(
            &input,
            &format,
            &output,
            &protect,
            &compare,
            &verify,
            &benchmark,
            &ai,
            &llm_dir,
            &llm_baseline,
            &llm_protected,
        ),
        Commands::Ai { command } => match command {
            AiCommands::Scan {
                dir,
                profile,
                policy,
                baseline,
                tasks,
                json,
                html,
                fail_on,
            } => cmd_ai_scan(
                &dir,
                profile.as_deref(),
                &policy,
                &baseline,
                &tasks,
                &json,
                &html,
                &fail_on,
                config_ref,
            ),
            AiCommands::Benchmark {
                dir,
                protected,
                tasks,
                policy,
                json,
                html,
            } => cmd_ai_benchmark(&dir, &protected, &tasks, &policy, &json, &html, config_ref),
            AiCommands::Compare {
                baseline,
                protected,
                tasks,
                policy,
                json,
                html,
            } => cmd_ai_benchmark(
                &baseline,
                &Some(protected),
                &tasks,
                &policy,
                &json,
                &html,
                config_ref,
            ),
            AiCommands::Report {
                input,
                scan,
                output,
            } => cmd_ai_report(&input, &scan, &output),
        },
        Commands::Completions { shell } => {
            print!("{}", completions::render(shell));
            Ok(EXIT_OK)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    COLOR_ENABLED.store(resolve_color(cli.color), Ordering::Relaxed);
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("{} {e}", paint("31", "nrea: error:"));
            if let Some(hint) = remediation_hint(&e) {
                eprintln!("  hint: {hint}");
            }
            ExitCode::from(EXIT_ERROR)
        }
    }
}
