# .NET functional reconstruction benchmark (decompiler-assisted)

## Purpose

This benchmark measures how much of the released `Nrea.Demo` .NET executable's
functionality can be reconstructed from decompiled C# for two real builds of the
first-party synthetic fixture `fixtures/dotnet-demo/artifacts/release`:

1. **protected** — output of `nrea protect` (no Obfuscar pass).
2. **obfuscated** — output of `nrea harden ... --adapter dotnet-obfuscar`
   (Obfuscar renames symbols and encrypts string literals).

The benchmark is **decompiler-assisted**: each variant is decompiled with the
ILSpy command-line tool to a single `Decompiled.cs` file, and the model is asked
to compute exact function outputs from that file. This is a proxy for a human or
LLM using a decompiler, not a measurement of raw-byte-only reverse engineering.
The plaintext-metadata scan (`scripts/analyze-dotnet-metadata.py`) remains the
separate raw-byte exposure metric.

Preparing the decompiled evidence made no paid LLM calls. The later Nexus Auto evaluation was
run through the owner-authorized Fireworks allowance (6 raw run files, 3 runs per variant, total
reported cost $0.054832); see "LLM functional-reconstruction results" below.

## Tools and versions

| Tool | Version | License / source | Notes |
| --- | --- | --- | --- |
| .NET SDK | 10.0.300 | MIT | Environment SDK |
| `nrea` CLI | 0.2.0 | Repository MIT | Built with `cargo build --release -p nrea-cli` |
| Obfuscar.GlobalTool | 3.0.2 | MIT | Existing local tool in `tools/.tools/obfuscar` |
| ILSpy CLI (`ilspycmd`) | 11.3.0.10298 | MIT | `ICSharpCode.Decompiler` 11.3.0.10298 |

ILSpy CLI installation (local tool directory `tools/.tools/` is gitignored):

```powershell
dotnet tool install ilspycmd --tool-path tools/.tools/ilspycmd
```

The installed `ilspycmd` NuGet package declares `<license type="expression">MIT</license>`
and reports:

```text
ilspycmd: 11.3.0.10298
ICSharpCode.Decompiler: 11.3.0.10298
```

See `tools/dotnet-decompile/README.md` for the local decompiler wrapper notes.

## Method

`scripts/dotnet-reconstruct-prep.py` (Python stdlib only) performs the full
preparation:

1. Creates a temporary protected build:

   ```powershell
   target/release/nrea.exe protect fixtures/dotnet-demo/artifacts/release --output <WORK>/protected
   ```

2. Creates a temporary obfuscated build from the protected build:

   ```powershell
   target/release/nrea.exe harden <WORK>/protected --output <WORK>/obfuscated `
     --adapter dotnet-obfuscar --target Nrea.Demo.dll --tool-dir tools/.tools/obfuscar
   ```

3. Runs ILSpy CLI on `Nrea.Demo.dll` from each variant and captures stdout:

   ```powershell
   tools/.tools/ilspycmd/ilspycmd.cmd "<WORK>/protected/Nrea.Demo.dll" > Decompiled.cs
   tools/.tools/ilspycmd/ilspycmd.cmd "<WORK>/obfuscated/Nrea.Demo.dll" > Decompiled.cs
   ```

   The script captures the decompiler stdout directly, normalizes line endings to
   LF, writes UTF-8 without BOM, and scrubs the repo root, home directory,
   temporary work directory, and any `C:\Users\<name>` / `/home/<name>` /
   `/Users/<name>` path patterns before writing. It fails if any personal-path
   pattern remains. (For the current fixture outputs, 0 replacements were needed.)

4. Writes analysis artifact directories under
   `benchmarks/raw/dotnet-reconstruction/<variant>/`:

   - `Decompiled.cs` — decompiled C# for that variant.
   - `README.md` — small provenance note (variant, artifact hash, decompiler,
     command).
   - `metadata.json` — machine-readable provenance (source variant, artifact
     SHA-256, decompiler tool/version, command template, decompiled hash/size/lines,
     path-scrubbing count, decompilation exit code/stderr).

5. Writes combined metrics to `benchmarks/raw/dotnet-reconstruction/metrics.json`:
   decompiled bytes/lines/hash, known plaintext identifiers/constants found
   (same lists as `scripts/analyze-dotnet-metadata.py`), whether Obfuscar mapping
   type names appear, GUID-like identifier presence, and reproducibility notes.

The private Obfuscar mapping archive (`obfuscated-private/Mapping.txt`) is read
only to compute aggregate mapping-name presence counts. It is never copied into
evidence.

### Exact commands used

Full pipeline (default temporary work directory, cleaned up afterwards):

```powershell
python -m py_compile scripts/dotnet-reconstruct-prep.py
python scripts/dotnet-reconstruct-prep.py
```

Reuse a specific build without re-running `nrea protect`/`nrea harden`:

```powershell
python scripts/dotnet-reconstruct-prep.py --work-dir <WORK>
python scripts/dotnet-reconstruct-prep.py --emit-only --work-dir <WORK>
```

`--work-dir` is kept when supplied and may contain the private
`obfuscated-private/Mapping.txt` archive; do not commit it. `--emit-only` accepts
`--protected-dir` / `--obfuscated-dir` as explicit alternatives.

### LLM functional-reconstruction results (MEASURED, Nexus Auto)

Nexus Auto (`--provider fireworks --model auto`, temperature 0, max tokens 16384, owner-authorized
allowance) was run 3 times against each decompiled analysis directory with the 2-task / 11-case
suite: protected **2/2 in all 3 runs** ($0.006663 total) and Obfuscar-obfuscated **2/2 in all 3
runs** ($0.048170 total). Raw evidence:
`benchmarks/raw/dotnet-reconstruction/llm-{protected,obfuscated}*.json` (6 files). Honest finding:
Obfuscar renaming/string hiding did not prevent decompiler-assisted functional reconstruction of
this synthetic fixture.

Reproduction commands (each spends API credits; requires `--confirm-spend` and
`FIREWORKS_API_KEY` in the environment, never commit keys):

```powershell
python scripts/run-ai-benchmark.py --provider fireworks --model auto `
  --release benchmarks/raw/dotnet-reconstruction/protected `
  --tasks benchmarks/tasks/dotnet-demo-reconstruction.json `
  --out benchmarks/raw/dotnet-reconstruction/llm-protected.json --confirm-spend

python scripts/run-ai-benchmark.py --provider fireworks --model auto `
  --release benchmarks/raw/dotnet-reconstruction/obfuscated `
  --tasks benchmarks/tasks/dotnet-demo-reconstruction.json `
  --out benchmarks/raw/dotnet-reconstruction/llm-obfuscated.json --confirm-spend
```

## Measured results

Measured by running the preparation script on the current fixture
(`Nrea.Demo.dll` release SHA-256
`8aa3978ab5581882722a6074dcacb734c7f2b62b442727b51eb518397f7c8724`):

| Metric | protected | obfuscated |
| --- | ---: | ---: |
| Target assembly size (bytes) | 12,288 | 14,336 |
| `Decompiled.cs` size (bytes, UTF-8 LF) | 6,876 | 24,573 |
| `Decompiled.cs` lines | 216 | 845 |
| Known plaintext identifiers found | 24 / 24 | 0 / 24 |
| Known identifier token hits | 75 | 0 |
| Known plaintext string constants found | 7 / 7 | 0 / 7 |
| Known constant substring hits | 44 | 0 |
| Obfuscar renamed type names present in decompiled text | 0 / 5 | 5 / 5 |
| GUID-like identifiers present | false | true |
| Personal/absolute path scrub replacements | 0 | 0 |

The current `metrics.json` records the exact assembly and `Decompiled.cs` SHA-256
values:

- protected: `Decompiled.cs` SHA-256
  `dabaefae72218a24210a4fe02b76cb692ee8cb2fff035a5954e44640a2d86495`;
  assembly SHA-256
  `8aa3978ab5581882722a6074dcacb734c7f2b62b442727b51eb518397f7c8724`.
- obfuscated: assembly SHA-256
  `511c79ae4265f7708421660fba444d49e73af51258f2cd3cba1fe70e7746f4ae`;
  `Decompiled.cs` SHA-256
  `12b8c23621f492cc29b87e94b1d49734c7342a6b85dd156228d2070dc4763a3e`.

Observations from inspecting the decompiled outputs:

- **protected** `Decompiled.cs` is readable C# that reproduces the fixture's
  types, method bodies, constants, entitlement dictionaries, fingerprint loop,
  and self-test. All known synthetic identifiers and string constants are
  present in plaintext.
- **obfuscated** `Decompiled.cs` is decompiler-rendered C# with renamed types
  (`A.A`, `A.a`, `A.B`, `A.b`, `A.C`) and an Obfuscar string-encryption stub.
  The stub injects GUID-like namespace/type/method names containing hyphens and
  leading digits (for example `namespace 1{...}` and
  `internal class B27202AF-...`), so the decompiled text is **not directly
  compilable C#**. All known synthetic identifiers and string constants are
  absent from plaintext, but arithmetic constants (e.g. 4900, 800, 1500, 400,
  500, 2200), the FNV-1a constants (2166136261, 16777619), control flow, and
  numeric self-test literals remain visible. The logic is therefore partially
  or substantially recoverable even though names and string literals are
  hidden; the benchmark measures this rather than assuming it is impossible.

Reproducibility: the script writes no timestamps or absolute work paths, and the
protected build/decompiled text is bit-reproducible across runs. Obfuscar 3.0.2
string encryption generates fresh random GUID-like names and encrypted bytes per
run, so the obfuscated assembly/decompiled hashes vary between fresh builds while
byte/line counts and identifier-exposure counts are stable. Use `--emit-only`
with `--work-dir` to re-emit a specific obfuscated build.

## Task values and derivation

`benchmarks/tasks/dotnet-demo-reconstruction.json` defines 11 `function_io`
cases across two scored tasks (F1: 5 quote cases; F2: 6 entitlement cases):

- **F1** `PricingEngine.ComputeQuote(seats, plan, annual, loyalty)` — exact
  `Quote` record as compact JSON with keys `SubtotalCents`, `DiscountRateBps`,
  `DiscountCents`, `TotalCents`.
- **F2** `Entitlements.Has(plan, feature)` — exact boolean (`true`/`false`).

`Entitlements.Fingerprint(plan, seats)` (F3 below) is covered by the fixture's built-in self-test
and CLI output but intentionally omitted from the scored LLM task suite because long arithmetic
can exhaust a model's reasoning budget even on readable code.

All expected values were derived by running the real `nrea protect`-output
`Nrea.Demo.exe` CLI (flags from `fixtures/dotnet-demo/Program.cs`:
`--plan <starter|pro|enterprise> --seats <n> [--annual] [--loyalty]`), and the
same 11 scored cases were also verified against the Obfuscar-obfuscated executable;
both executables produced identical values for every case.

### F1 — `PricingEngine.ComputeQuote`

| Case | Input `[seats, plan, annual, loyalty]` | CLI command (besides exe path) | Expected compact JSON |
| --- | --- | --- | --- |
| q1 | `[12, "pro", true, true]` | `--plan pro --seats 12 --annual --loyalty` | `{"SubtotalCents":58800,"DiscountRateBps":1700,"DiscountCents":9996,"TotalCents":48804}` |
| q2 | `[7, "starter", true, false]` | `--plan starter --seats 7 --annual` | `{"SubtotalCents":34300,"DiscountRateBps":500,"DiscountCents":1715,"TotalCents":32585}` |
| q3 | `[10, "pro", false, true]` | `--plan pro --seats 10 --loyalty` | `{"SubtotalCents":49000,"DiscountRateBps":1200,"DiscountCents":5880,"TotalCents":43120}` |
| q4 | `[25, "enterprise", false, false]` | `--plan enterprise --seats 25` | `{"SubtotalCents":122500,"DiscountRateBps":1500,"DiscountCents":18375,"TotalCents":104125}` |
| q5 | `[30, "enterprise", true, true]` | `--plan enterprise --seats 30 --annual --loyalty` | `{"SubtotalCents":147000,"DiscountRateBps":2200,"DiscountCents":32340,"TotalCents":114660}` |

The CLI prints `subtotal_cents`, `discount_rate_bps`, `discount_cents`, and
`total_cents`; these map directly to the `Quote` record fields.

### F2 — `Entitlements.Has`

The CLI prints `entitlement.sso.saml=<bool>` and
`entitlement.audit.export=<bool>` for the selected `--plan`; the feature cases
use those two features.

| Case | Input `[plan, feature]` | CLI plan command | Expected |
| --- | --- | --- | --- |
| e1 | `["pro", "audit.export"]` | `--plan pro --seats 12` | `true` |
| e2 | `["pro", "sso.saml"]` | `--plan pro --seats 12` | `false` |
| e3 | `["starter", "audit.export"]` | `--plan starter --seats 12` | `false` |
| e4 | `["enterprise", "sso.saml"]` | `--plan enterprise --seats 12` | `true` |
| e5 | `["enterprise", "audit.export"]` | `--plan enterprise --seats 12` | `true` |
| e6 | `["platinum", "sso.saml"]` | `--plan platinum --seats 12` | `false` |

### F3 — `Entitlements.Fingerprint`

The CLI prints `fingerprint=<8 hex chars>` for the selected plan and seat count.

| Case | Input `[plan, seats]` | CLI command | Expected |
| --- | --- | --- | --- |
| f1 | `["pro", 12]` | `--plan pro --seats 12` | `3bb3b825` |
| f2 | `["starter", 3]` | `--plan starter --seats 3` | `5c66997b` |
| f3 | `["enterprise", 30]` | `--plan enterprise --seats 30` | `d850d1e3` |
| f4 | `["pro", 10]` | `--plan pro --seats 10` | `39b3b4ff` |

Some F1/F2 cases (e.g. q1, q5, several entitlement checks) coincide with the
fixture's built-in `SelfTest` values, which remain visible in both decompiled
variants. Extra cases not present in `SelfTest` (q2, q3, q4, e6, f2, f3, f4)
were included to reduce shortcutting from self-test literals.

## Limitations

- **Decompiler-assisted proxy**: results reflect what an analyst/model can
  recover from ILSpy-decompiled C#, not raw-byte-only inspection or runtime
  probing.
- **Obfuscar is not a proof of unrecoverability**: it renames symbols and hides
  string literals, but arithmetic constants, control flow, numeric self-test
  literals, and overall method structure can remain readable in the decompiled
  output. The obfuscated decompiled text is not valid compilable C# because of
  injected GUID-like identifiers and encrypted string stubs, but it still
  contains substantial logic.
- **Private mapping archive**: `Mapping.txt` is never committed; only aggregate
  presence counts (renamed type names present, member target counts) are
  recorded.
- **Obfuscar randomness**: fresh obfuscation runs produce different GUID-like
  names and encrypted bytes; only the protected build/decompiled output is
  bit-reproducible. `--emit-only` exists to re-emit a fixed build.
- **Scrubbed output**: decompiler output is checked for personal/absolute paths
  before writing; the current outputs needed 0 replacements and contain none.
- **Measured LLM runs**: the decompiled-variant reconstruction runs above were executed with
  Nexus Auto under the owner-authorized allowance (costs recorded in raw JSON); they are not a
  claim that obfuscation or decompilation can guarantee secrecy.

## Files

- `scripts/dotnet-reconstruct-prep.py` — deterministic prep script (stdlib only).
- `tools/dotnet-decompile/README.md` — local ILSpy CLI install/usage notes.
- `benchmarks/tasks/dotnet-demo-reconstruction.json` — 11 `function_io` cases (2 tasks).
- `benchmarks/raw/dotnet-reconstruction/protected/{Decompiled.cs,README.md,metadata.json}`
- `benchmarks/raw/dotnet-reconstruction/obfuscated/{Decompiled.cs,README.md,metadata.json}`
- `benchmarks/raw/dotnet-reconstruction/metrics.json` — measured metrics.
- `docs/dotnet-reconstruction.md` — this document.
