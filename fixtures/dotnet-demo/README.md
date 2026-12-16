# Nrea.Demo - synthetic .NET fixture for NREA

A small first-party .NET 10 console app used to audit a real compiled Release
output with the NREA pipeline. Everything inside is synthetic: the pricing
rule, the entitlement model, the "leaked" developer notes, the rules data file
and the development marker value are invented for this fixture. No real
secrets, credentials or personal paths exist here.

## What the app does

`Nrea.Demo` computes a deterministic synthetic pricing quote and entitlement
check:

- base seat price 4900 cents, volume tiers at 10 seats (8%) and 25 seats (15%),
  loyalty bonus 4%, annual bonus 5%, total discount capped at 22%, rounded
  half-away-from-zero;
- plan entitlements: `starter` (0) < `pro` (1) < `enterprise` (2) against
  features `pricing.engine` (0), `audit.export` (1), `sso.saml` (2),
  `custom.contracts` (2);
- deterministic license fingerprint (FNV-1a 32-bit over `plan:seats`).

Default run prints the quote for `pro`, 12 seats, annual + loyalty.

`--self-test` runs deterministic assertions and exits `0` on pass, `1` on fail.

## Build and run

From this directory:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
```

(`pwsh -File build.ps1` works too when PowerShell 7 is installed.)

The script runs:

```powershell
dotnet publish -c Release -o artifacts/release
artifacts/release/Nrea.Demo.exe --self-test
```

and prints the self-test exit code. `bin/`, `obj/` and `artifacts/` are ignored
by the local `.gitignore`.

You can also run the published app directly:

```powershell
artifacts/release/Nrea.Demo.exe
artifacts/release/Nrea.Demo.exe --plan enterprise --seats 30 --annual --loyalty
```

## Intentional exposures (synthetic)

These are deliberately present in the publish output so NREA has something to
find:

| File in publish output | Why it is exposed |
| --- | --- |
| `Nrea.Demo.dll`, `Nrea.Demo.exe` | compiled app with the pricing constants and entitlement map baked in |
| `Nrea.Demo.pdb` | portable PDB (DebugType portable, DebugSymbols true) with source paths and symbols |
| `Nrea.Demo.deps.json` | dependency manifest |
| `docs/dev-notes.md` | developer notes describing the proprietary pricing and entitlement rules (`CopyToPublishDirectory=PreserveNewest`) |
| `config/appsettings.Development.json` | development settings with fake marker value `DEMO_ONLY_NOT_A_REAL_SECRET_0000` (`CopyToPublishDirectory=PreserveNewest`) |
| `proprietary-rules.dat` | synthetic rule constants in plain text (`CopyToPublishDirectory=PreserveNewest`) |

The marker value in `config/appsettings.Development.json` is intentionally not
shaped like any real API key or credential and must never be replaced with a
real one.

## Using the NREA CLI against this fixture

Run from this directory after `build.ps1` (or point at `artifacts/release`):

```powershell
# Audit the compiled Release output
nrea scan artifacts/release --json artifacts/scan.json

# Produce a protected copy
nrea protect artifacts/release --output artifacts/protected --profile standard

# Verify the protected copy still passes functional checks
nrea verify artifacts/protected

# Compare original vs protected output
nrea compare artifacts/release artifacts/protected

# Benchmark scan/protect/verify on the fixture
nrea benchmark artifacts/release
```

`build.ps1` writes the publish output to `artifacts/release`; reports and
protected copies under `artifacts/` stay local and untracked.

## MSBuild integration

See `integrations/dotnet/Nrea.targets` and `integrations/dotnet/README.md` for
opt-in MSBuild targets (`NreaScan`, `NreaVerify`) that call the CLI during a
build.
