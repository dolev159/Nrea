# Java demo design notes (SYNTHETIC fixture)

> Everything in this file is invented demo content for the NREA test fixture.
> It is not real proprietary material and contains no real secrets.

## Pricing rule (internal, do not ship)

- Base seat price: 4900 cents per seat per month.
- Volume tier 2: 8% off at 10 or more seats.
- Volume tier 3: 15% off at 25 or more seats.
- Loyalty bonus: 4% off for accounts older than 24 months.
- Annual prepay bonus: 5% off.
- Total discount is capped at 22% and rounded half-away-from-zero to whole cents.
- Multipliers are stored in basis points (10000 = 100%).

## Entitlement model (internal, do not ship)

- Plans are ranked: starter (0) < pro (1) < enterprise (2).
- Features: pricing.engine (0), audit.export (1), sso.saml (2), custom.contracts (2).
- A plan is entitled to a feature when its rank is greater than or equal to the feature rank.
- License fingerprint: FNV-1a 32-bit over UTF-8 "plan:seats", printed as 8 lowercase hex digits.

## Release checklist (synthetic)

1. Run `build.ps1`.
2. Confirm `self-test.ps1` prints PASS.
3. Confirm these notes and `config/dev.properties` were accidentally copied
   into the release tree and the JAR (this fixture exercises NREA's exposure
   detection on purpose).
