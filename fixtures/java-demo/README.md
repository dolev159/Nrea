# Java demo - synthetic JAR fixture for NREA

A small first-party Java 21 console app used to audit a real compiled JAR
release with the NREA pipeline. Everything inside is synthetic: the pricing
rule, the entitlement model, the "leaked" design notes, the development
configuration and its marker value are invented for this fixture. No real
secrets, credentials or personal paths exist here.

## What the app does

- `demo.PricingEngine` computes a deterministic synthetic pricing quote:
  base seat price 4900 cents, volume tiers at 10 seats (8%) and 25 seats (15%),
  loyalty bonus 4%, annual bonus 5%, total discount capped at 22%, rounded
  half-away-from-zero to whole cents.
- `demo.Entitlements` maps `starter` (0) < `pro` (1) < `enterprise` (2) against
  features `pricing.engine` (0), `audit.export` (1), `sso.saml` (2),
  `custom.contracts` (2), and computes an FNV-1a 32-bit license fingerprint.
- `demo.Main --self-test` runs deterministic checks and prints `PASS` on success.

## Build and run

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
```

`build.ps1` compiles `src/demo/*.java` with `javac -g` (debug attributes are
intentionally present), packages `release/app.jar`, and runs `self-test.ps1`.
`self-test.ps1` runs:

```powershell
java -cp release/app.jar demo.Main --self-test
```

`build/` is ignored by the local `.gitignore`; `release/app.jar` is committed
so tests do not require a JDK.

## Intentional exposures (synthetic)

| File / archive entry | Why it is exposed |
| --- | --- |
| `release/app.jar` -> `demo/*.class` | compiled classes with debug attributes (`SourceFile`, `LineNumberTable`, `LocalVariableTable`) from `javac -g` -> `NREA-JAR-002` |
| `release/app.jar` -> `source/demo/PricingEngine.java` | accidentally packaged source -> `NREA-JAR-001` |
| `release/app.jar` -> `config/application-dev.properties` | accidentally packaged dev config -> `NREA-JAR-003` |
| `release/app.jar` -> `docs/design-notes.md` | accidentally packaged internal notes -> `NREA-JAR-004` |
| `release/src/demo/PricingEngine.java` | shipped source file in the release tree -> `NREA-SRC-001` |
| `release/config/dev.properties` | development config in the release tree (fake marker `DEMO_ONLY_NOT_A_REAL_SECRET_0000`) -> `NREA-CFG-001` |
| `release/docs/design-notes.md` | internal design notes in the release tree -> `NREA-DOC-001` |

`nrea protect` removes the loose source/config/docs from the staged release but
does not rewrite `app.jar`; the archive findings remain and are reported
honestly. Rebuild release classes with `javac -g:none` (and optionally
ProGuard/R8) and exclude source/config/docs from the archive to clear them.
See `docs/java-auditing.md`.
