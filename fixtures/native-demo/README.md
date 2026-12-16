# NREA native demo fixture (synthetic)

This directory is a first-party, synthetic C fixture used to measure real
native build-level hardening on Linux ELF executables. It contains no real
customer data, licensing secret, or network code.

`src/quote.c` implements a deterministic synthetic seat-pricing and
entitlement algorithm:

- tier base prices (starter/team/business/enterprise),
- volume, annual, and loyalty discounts computed in integer cents,
- a per-tier entitlement seat ceiling,
- an FNV-1a 32-bit fingerprint over a synthetic salt and quote fields.

## CLI

```bash
quote --self-test
quote --quote <seats> <tier 0-3> <annual 0|1> <loyalty 0-5>
```

`--self-test` exits 0 when all deterministic checks pass. `--quote` prints one
JSON object. Inputs that fail the entitlement check still print JSON with
`"entitlement":"denied"` and zero/`null` values.

## Build variants

```bash
bash build-baseline.sh [out-dir]   # gcc -O2 -g (symbols + debug info)
bash build-hardened.sh [out-dir]   # gcc -O2 -s -fvisibility=hidden ... (hardened)
make test                          # builds both and runs tests/test-quote.sh
```

Build outputs (`build-baseline/`, `build-hardened/`) are generated and
git-ignored. `scripts/native-e2e.sh` builds both variants into temporary
directories outside the repository and records NREA evidence.
