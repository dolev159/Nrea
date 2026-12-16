# Python demo fixture (synthetic)

A first-party, synthetic Python release tree used to demonstrate the optional
NREA Python release-audit adapter (`integrations/python/scan-python.mjs`).

This fixture is **not** a real Python application and contains no real secrets:

- `app-src/` holds the synthetic app, compiled/shipped source exposure, dev
  config, internal notes, tests and build metadata.
- `build_fixture.py` deterministically builds `release/` (ignored by git):
  - copies `app-src/` with LF-normalized text files;
  - writes a synthetic `.env` containing a runtime-assembled placeholder
    marker and a synthetic secret-like assignment (placeholder only);
  - compiles `src/pricing_engine.py` with `python -m py_compile` semantics in
    PEP 552 checked-hash mode into `release/pricing_engine.pyc` with the
    synthetic `co_filename` path `/home/ci/build/pricing_engine.py`;
  - compiles a second copy into
    `release/__pycache__/pricing_engine.<cache_tag>.pyc` with the relative
    `dfile` `src/pricing_engine.py`.
- `release/app.py --self-test` imports the sourceless `pricing_engine.pyc` and
  runs 10 synthetic checks. It prints no absolute paths.

Every sensitive-looking value is the synthetic placeholder
`DEMO_ONLY_NOT_A_REAL_SECRET_2026`. Nothing here is a credential. The `.env`
and `__pycache__/` artifacts are generated locally and are never committed.

## Build and self-test

From the repository root:

```powershell
python fixtures/python-demo/build_fixture.py
python fixtures/python-demo/release/app.py --self-test
node integrations/python/scan-python.mjs fixtures/python-demo/release --json benchmarks/raw/python-demo/adapter-scan.json --fail-on high
```

See `docs/python-auditing.md` for rules, limits, measured evidence and honest
limitations.
