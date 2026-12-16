# Dev notes (synthetic fixture)

- These development notes were accidentally packed into `resources/app.asar`.
- `src/pricing.js` holds the flat 15% member discount and seat limits for the demo.
- Demo marker used by tooling checks: `DEMO_ONLY_NOT_A_REAL_SECRET_0000` (placeholder, not a credential).
- Before a real release: rebuild `app.asar` without `app.js.map`, `config/`, `docs/`, and `src/legacy/`.
