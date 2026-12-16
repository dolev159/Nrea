# Design notes (synthetic fixture)

- These internal notes were accidentally shipped in the Python release tree.
- `src/pricing_engine.py` holds the flat 15% member discount and seat limits.
- Demo marker used by tooling checks: `DEMO_ONLY_NOT_A_REAL_SECRET_2026` (placeholder, not a credential).
- Before a real release: rebuild without `src/`, `tests/`, `config/dev.json`, `config/local.env`, `.env`, `docs/`, `pyproject.toml`, `*.egg-info`, `__pycache__` and stray `.pyc`.
