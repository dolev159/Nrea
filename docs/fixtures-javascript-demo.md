# JavaScript demo fixture (synthetic)

A tiny first-party JS web app release folder for exercising Nrea. Everything here is synthetic; there is no install or build step.

## Contents

| Path | Purpose |
|---|---|
| `index.html` | Minimal page that loads `app.js` and shows a pricing preview. |
| `app.js` | Minified-ish copy of the pricing rule, ending with `sourceMappingURL=app.js.map`. |
| `app.js.map` | Source map with `sourcesContent` embedding the original `src/app.js` (intentional accidental exposure). |
| `src/app.js` | Original source with the pricing constant and `calculateTotal()` function. |
| `config/dev.json` | Development config copied into the release; holds a synthetic placeholder marker (not a real credential). |
| `dev-notes.md` | Internal dev notes left in the release. |
| `package.json` | Package metadata only; no dependencies. |

## Intentional exposures

- `app.js.map` reveals the original source via `sourcesContent`.
- `src/app.js` and `dev-notes.md` are development artifacts that should not ship.
- `config/dev.json` carries a development marker and a non-production config file.

For a signed walkthrough that needs no checkout, see [First run](first-run.md).

## Pipeline usage

Run from the repository root:

```sh
# See what a release folder exposes (exit 1 when findings reach the profile's fail-on gate)
nrea scan fixtures/javascript-demo --profile standard

# Stage a protected copy; the source fixture is never modified
nrea protect fixtures/javascript-demo --output out/javascript-demo-protected --profile standard

# Confirm the staged copy matches its manifest
nrea verify out/javascript-demo-protected

# Optional machine-readable and HTML reports
nrea scan fixtures/javascript-demo --profile standard --json out/javascript-demo-report.json --html out/javascript-demo-report.html
```

`out/` is a scratch output directory and is not part of the fixture. With the Node wrapper from `integrations/javascript/`:

```sh
node integrations/javascript/scan-release.mjs fixtures/javascript-demo --profile standard --fail-on-severity high --output out/javascript-demo-report.json
```
