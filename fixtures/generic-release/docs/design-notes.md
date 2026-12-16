# Design notes (synthetic fixture)

Internal notes accidentally shipped inside the release folder.

- Economy tuning lives in `assets/private-design.dat` and should be marked sensitive.
- `level1.dat` is a public tutorial asset.
- Development builds load `config/settings.Development.json` with the debug overlay enabled.
- Demo marker for tooling checks: `DEMO_ONLY_NOT_A_REAL_SECRET_0000` (placeholder, not a credential).
