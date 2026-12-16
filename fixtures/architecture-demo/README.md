# Architecture assessment demo fixture (synthetic)

A first-party, synthetic fixture for the optional NREA Secure Architecture
assessment adapter (`integrations/architecture/scan-architecture.mjs`).

Nothing here is a real application or a real credential. Every sensitive-looking
value is a clearly synthetic placeholder (`DEMO_ONLY_...`). The adapter never
executes these files; they are text inputs only.

## Layout

```
fixtures/architecture-demo/
  build-fixture.mjs          deterministic LF-only fixture builder (idempotent)
  fixture-self-test.mjs      self-test for markers, absences and path hygiene
  insecure/
    client/pricing.js        client-side pricing/tax/discount calculation
    client/licensing.js      client-side license validation and entitlement tiers
    client/feature-gate.js   client-side feature matrix and admin role checks
    client/config.js         synthetic API-key/admin/signing placeholders
  secure/
    client/api-client.js     thin client that calls /api/quote and /api/entitlement
    server/quote-server.js   server-side pricing/licensing/entitlement authority
```

## Build, self-test and audit

From the repository root:

```powershell
node fixtures/architecture-demo/build-fixture.mjs
node fixtures/architecture-demo/fixture-self-test.mjs
node integrations/architecture/scan-architecture.mjs fixtures/architecture-demo/insecure --fail-on high
node integrations/architecture/scan-architecture.mjs fixtures/architecture-demo/secure --fail-on high
```

The insecure fixture is expected to produce high findings (`NREA-ARCHA-001` to
`NREA-ARCHA-004`). The secure fixture is expected to produce zero high findings
and an informational `NREA-ARCHA-006` server-authority signal.
