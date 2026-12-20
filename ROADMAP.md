# Roadmap

Status labels match [docs/PLATFORMS.md](docs/PLATFORMS.md) and [docs/support-matrix.md](docs/support-matrix.md). Items move to Supported only with an acceptance test and honest evidence. This file does not promise dates.

## Available in 1.3.1

- Release-directory exposure scan, staged protect, Ed25519 manifests, tamper detection.
- Bytecode VM for `.nrea`, `// nrea-vm` JavaScript, and a documented WASM subset.
- Native ELF/PE/Mach-O debug stripping and signed integrity manifests. Not native lifting.
- JSON, SARIF, and HTML reports.
- Original samples and integration guides for Unity, Unreal, Godot, Electron, WASM, Rust, .NET, JavaScript/TypeScript, Android, and desktop natives.
- Reusable GitHub Actions workflow and copy-paste config templates.
- Charts generated from committed measurements.

## Next, when evidence exists

- Real engine exports in CI for Unity, Unreal, and Godot, replacing synthetic layouts where a license and toolchain are available.
- Core-CLI inspection of ASAR and APK/AAB, or a documented decision to keep those adapters separate.
- Clearer remediation text in HTML and SARIF for each rule id.
- Independent labelled corpora that the authors do not tune against.
- Human analyst sessions recorded with the existing harness. Today: NOT MEASURED.
- A third-party security review. Today: NOT DONE.

## Not planned

- Native x86_64/ARM64 virtualization presented as if it already exists.
- Malware concealment, EDR evasion, analyzer disruption, DRM bypass, or kernel components.
- Hiding secrets inside a client.
