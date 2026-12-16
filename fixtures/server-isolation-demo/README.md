# Server-isolation reference demo (NREA)

This fixture demonstrates the only real boundary against client-side reverse engineering of
sensitive business logic: **keep the authoritative pricing and entitlement decisions on a server you
control**. Client-side protection (minification, obfuscation, integrity manifests) reduces exposure
and provides tamper evidence, but it cannot make embedded logic secret or make a client decision
authoritative.

Everything here is synthetic demo data (Node 24 standard library only, no npm dependencies).

## Layout

| Path | Purpose |
|---|---|
| `server.mjs` | Authoritative HTTP server (loopback only): pricing rule, entitlement rank tables, tier limits, Ed25519 token authority, revocation, clock-skew checks, per-license quota, validation, rate limit. |
| `client/client.mjs` | Thin client: discovers endpoint paths from `GET /health`, forwards JSON requests, prints server responses. No pricing constants, rank tables, tier limits, or keys. |
| `client-insecure-example/app.mjs` | Synthetic anti-pattern: combined client with embedded pricing constants and rank tables, used to show what `NREA-ARCH-001` flags. Do not copy this design. |
| `test.mjs` | `node:test` suite (28 tests): functional API tests, token forgery/revocation/skew tests, feature/quota tests, 400/401/403/404/405/413/415/429 tests, hardening tests, thin-client static grep, offline-client behavior. |
| `.gitignore` | Ignores generated keys (`*.pem`, `*.key`), logs and `logs/`. |

## Architecture

```
thin client (client/client.mjs)
  |  GET  /health                         -> endpoint paths + Ed25519 public key (public info)
  |  POST /api/quote                      -> {seats, tier, annual, loyaltyMonths, licenseToken?}
  |  POST /api/entitlement                -> {licenseToken, feature}
  |  GET  /api/features                   -> Authorization: Bearer <licenseToken>
  v
server (server.mjs, binds loopback only: 127.0.0.1 default, ::1 allowed)
  - synthetic pricing rule + constants        (server-only)
  - plan/feature rank tables + tier limits    (server-only)
  - Ed25519 private key                       (in memory, or loaded from NREA_DEMO_KEY_FILE)
  - revocation list (jti / subjects)          (in memory, optional file/env)
  - 30 requests/min/IP, 16 KB body cap, 8-level JSON depth cap, per-license quota
```

The client receives only quote JSON, signed tokens/claims and server-computed feature/quota
responses. It never receives the pricing constants, rank tables, tier limits, revocation list or
private key.

### Synthetic pricing rule (server-only)

Same rule as `fixtures/dotnet-demo`:

- `subtotal = seats * 4900` cents (`seats` integer 1..10000)
- volume discount: 15% (1500 bps) at 25+ seats, 8% (800 bps) at 10+ seats, else 0
- loyalty bonus: +4% (400 bps) when `loyaltyMonths >= 12`
- annual bonus: +5% (500 bps) when `annual` is true
- total discount rate capped at 22% (2200 bps)
- discount rounded half away from zero in integer cents
- `tier` must be `starter`, `pro` or `enterprise`; `annual` defaults to `false`, `loyaltyMonths` to `0`

### Endpoints

| Endpoint | Behavior |
|---|---|
| `GET /health` | `200` with status, advertised endpoint paths, public token info (Ed25519 + public key PEM), `clockSkewSeconds`, `revocation.enabled`, and limits (`maxBodyBytes`, `maxJsonDepth`, `rateLimitPerMinute`, `licenseQuotaWindowMs`). Other methods: `405` with `Allow: GET`. |
| `POST /api/quote` | `200` quote JSON (`subtotalCents`, `discountRateBps`, `discountCents`, `totalCents`, `loyaltyApplied`, `currency`, `inputs`). `400` malformed/non-object JSON, depth > 8, or invalid fields, `413` body > 16 KB, `415` non-JSON content type, `405` other methods, `429` IP rate limit. With optional `licenseToken`: `401` invalid token, `403 token_revoked`, `403 tier_mismatch`, `403 seat_limit_exceeded`, `429 license_quota_exceeded`. |
| `POST /api/entitlement` | Valid signed token: `200 {entitled, tier, feature}` (unknown feature yields `entitled: false`). Malformed, tampered, foreign-key, expired or not-yet-valid token: `401 {entitled: false, error: "invalid_token", reason}`. Revoked token: `403 {entitled: false, error: "token_revoked", reason}`. Invalid request fields: `400`. |
| `GET /api/features` | Requires `Authorization: Bearer <licenseToken>`. `200 {tier, subject, features, quota}` where `features` maps each feature name to a boolean and `quota` is `{seats, maxSeats, requestsLimit, windowMs, requestsRemaining}`. Missing/malformed authorization: `401 invalid_token`; bad/expired token: `401` with `reason`; revoked: `403 token_revoked`; over seat limit: `403 seat_limit_exceeded`; quota exceeded: `429 license_quota_exceeded`; other methods: `405` with `Allow: GET`. |
| Any other path | `404 {error: "not_found"}`. |

All requests are counted by the per-IP sliding-window rate limiter (default 30 requests/minute,
`429` with `Retry-After`). Token-authenticated requests are additionally counted by the per-license
quota keyed by subject `sub`. All responses are JSON with `Cache-Control: no-store`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and an `x-request-id` header
(echoed if valid, otherwise generated).

### License token format

`nrea-demo-v1.<base64url(claims JSON)>.<base64url(Ed25519 signature)>`

- Claims: `{v: 1, sub, tier, seats, iat, exp, jti}`. `issueToken` always emits `jti` (128-bit random
  hex unless supplied) and validates custom values as printable 1..128 chars without control chars.
  `verifyToken` accepts legacy tokens without `jti`, but validates `jti` if present. Features are not
  in the token; the server maps `tier` + `feature` to an answer with its server-side rank tables.
- Signature covers `nrea-demo-v1.<payload>` and is verified with the server's public key.
- Keypair is generated in memory at startup, or loaded from a PKCS8 PEM file named by the
  `NREA_DEMO_KEY_FILE` environment variable (git-ignored). The private key is never logged or
  returned; `/health` exposes only the public key. File read/parse errors never echo paths or key
  material.

### Clock skew and expiry

- `clockSkewSeconds` defaults to 30 and is bounded to an integer 0..300.
- Expired if `exp <= now - skew` -> `401 invalid_token` with `reason: "token_expired"` (up to 30s
  grace after expiry is accepted).
- Not yet valid if `iat > now + skew` -> `401 invalid_token` with `reason: "token_not_yet_valid"`.
- Malformed signature/format/claims -> `401` with `reason` `malformed_token`, `invalid_signature` or
  `malformed_claims`.

### Revocation

- Revoked `jti` or `sub` -> `403 {error: "token_revoked", reason: "revoked_jti" | "revoked_subject"}`
  on `/api/entitlement`, `/api/features` and license-bound `/api/quote` (entitlement includes
  `entitled: false`).
- Sources are merged:
  - JSON file via CLI `--revoked-jti-file <json>`, env `NREA_DEMO_REVOCATION_FILE` or
    `NREA_REVOKED_JTI_FILE`, or server option `revocationFile`. Shape:
    `{"revokedJti": ["..."], "revokedSubjects": ["..."]}` (fields optional; arrays of printable
    strings up to 128 chars; UTF-8 BOM tolerated; unknown fields/invalid entries rejected).
  - env `NREA_REVOKED_JTI` / `NREA_REVOKED_SUBJECTS` (comma-separated).
  - server options `revokedJti` / `revokedSubjects`.
- Revocation is an in-memory startup snapshot; the server must check it on every request.

### Entitlements, seat limits and quota

Server-side tier table (`TIER_LIMITS`, never returned by `/health` or shipped to the client):

| Tier | `maxSeats` | Features | License requests per 60s window |
|---|---|---|---|
| `starter` | 5 | `pricing.engine` | 10 |
| `pro` | 25 | `pricing.engine`, `audit.export` | 30 |
| `enterprise` | 100000 | all four features (`sso.saml`, `custom.contracts` included) | 120 |

- Seat limit: token `seats` > tier `maxSeats` -> `403 seat_limit_exceeded` on authenticated
  endpoints; license-bound quote `seats` > token `seats` -> `403 seat_limit_exceeded`.
- Per-license quota: sliding window keyed by subject `sub` (re-issuing a token does not reset it),
  default window 60s, limits above. Exceeded -> `429 {error: "license_quota_exceeded",
  retryAfterSeconds, limitPerWindow, windowMs}` with `Retry-After` (entitlement includes
  `entitled: false`). Deterministic in-memory counter; resets when the window expires or the process
  restarts.
- Other request hardening: 16 KB body bound, JSON nesting depth cap 8 (`400 json_too_deep`), strict
  `Content-Type: application/json`, strict non-negative integer `Content-Length` (declared > 16 KB
  rejected early with `413 payload_too_large`), loopback-only binding, method/route 405/404.

## How to run

Requires Node 24. No `npm install` is needed.

```powershell
node --test fixtures/server-isolation-demo/test.mjs
powershell -ExecutionPolicy Bypass -File scripts/server-isolation-e2e.ps1
```

Manual demo:

```powershell
node fixtures/server-isolation-demo/server.mjs --port 8787
# copy the printed synthetic "demo-token" (pro tier, 12 seats, 1 hour TTL)
node fixtures/server-isolation-demo/client/client.mjs quote --base http://127.0.0.1:8787 --seats 12 --tier pro --annual --loyalty-months 12
node fixtures/server-isolation-demo/client/client.mjs quote --base http://127.0.0.1:8787 --seats 12 --tier pro --annual --loyalty-months 12 --token <demo-token>
node fixtures/server-isolation-demo/client/client.mjs check --base http://127.0.0.1:8787 --token <demo-token> --feature audit.export
node fixtures/server-isolation-demo/client/client.mjs features --base http://127.0.0.1:8787 --token <demo-token>
```

Revocation demo:

```powershell
Set-Content -Path "$env:TEMP\nrea-revoked.json" -Value '{"revokedJti":[],"revokedSubjects":["demo-user"]}' -Encoding utf8
node fixtures/server-isolation-demo/server.mjs --port 8788 --revoked-jti-file "$env:TEMP\nrea-revoked.json"
node fixtures/server-isolation-demo/client/client.mjs features --base http://127.0.0.1:8788 --token <demo-token>
# 403 token_revoked, reason revoked_subject, exit code 2
```

Configuration: server `--port <n>` or `NREA_DEMO_PORT`, `--revoked-jti-file <json>` or
`NREA_DEMO_REVOCATION_FILE`/`NREA_REVOKED_JTI_FILE`, `NREA_REVOKED_JTI`/`NREA_REVOKED_SUBJECTS`,
optional `NREA_DEMO_KEY_FILE`; client `--base <url>` or `NREA_DEMO_URL`. Default server bind is
`127.0.0.1` on an ephemeral port; non-loopback hosts are rejected.

## What is protected

- **Rules, keys and limits never ship to the client.** Pricing constants/rule, plan/feature rank
  tables, tier limits and the Ed25519 private key exist only in the server process. `test.mjs`
  statically greps `client/client.mjs` for pricing constants, rank tables, tier limits, error codes
  and architecture keywords.
- **Server is authoritative.** A modified client can send any JSON, but it cannot change the quote
  arithmetic, and it cannot make the server return `entitled: true` or feature flags without a valid
  token signed by the server's key. Tampered, foreign-key, expired, not-yet-valid and revoked tokens
  are rejected; seat/tier/quota checks run on the server.
- **Minimized client logic.** `nrea scan` on `client/` reports 0 `NREA-ARCH-001` findings, while the
  embedded-logic example `client-insecure-example/` reports 1 (`isEntitled` keyword).
- **Request hardening.** 16 KB body bound, JSON depth cap 8, strict content type/Content-Length,
  method/content-type/JSON/field validation, request IDs, 30 requests/minute per-IP rate limit,
  per-license quota and loopback-only binding.

## Honest limitations

- **Synthetic demo, not a production license server.** No database, real accounts, payments,
  persistence, HA, audit log or real licenses. All in-memory state resets on restart.
- **HTTP on loopback only.** Production needs TLS (HTTPS) terminated at a trusted endpoint, plus
  real authentication and authorization of API callers. The demo's token issuer is available to
  local callers/tests; a real system issues tokens only after login/payment and proper authorization.
  Unauthenticated `/api/quote` remains a public demo calculator; production should require auth.
- **Rate limiting and quotas are basic.** Per-IP and per-subject sliding windows are in-memory,
  single-process, reset on restart, and are not DDoS protection. Use a reverse proxy/gateway and
  shared state in production.
- **Token lifecycle is minimal.** Revocation is a static startup list (no hot reload/admin API or
  persistence); tokens without `jti` can only be revoked by subject. No key rotation procedure,
  replay cache, or audience/issuer binding. Production needs key management, rotation, persistent
  revocation, short-lived tokens, and audience/issuer validation.
- **Token revocation requires a server check.** A revoked token is only rejected when the server
  checks revocation on each request; client-side checks remain bypassable and must never be trusted.
- **The client can still be modified.** A user can patch the client, skip local checks, call the API
  directly, observe responses, or model pricing from repeated queries. Server-side abuse detection,
  quotas and rate limits are separate controls; server availability is required (an offline client
  cannot produce a quote — this is demonstrated as thin-client behavior, not an exploit).
- **`NREA-ARCH-001` is a keyword heuristic (Low advisory).** It is not semantic analysis; a client
  that mentions an endpoint path or variable containing a policy keyword can still trigger it.
  Review findings manually and scan the client-only directory.
- **Do not put secrets in the client.** No API keys, signing keys, or authoritative state in shipped
  client assets.

## Measured results (2026-12-16, Windows, Node v24.14.1)

Commands:

```powershell
node --test fixtures/server-isolation-demo/test.mjs
powershell -ExecutionPolicy Bypass -File scripts/server-isolation-e2e.ps1
```

- `node --test`: **28 tests, 28 pass, 0 fail** (MEASURED direct run).
- `nrea scan fixtures/server-isolation-demo/client`: 0 `NREA-ARCH-001` findings; 1 low
  `NREA-INT-001` (no manifest in fixture directory).
- `nrea scan fixtures/server-isolation-demo/client-insecure-example`: 1 low `NREA-ARCH-001`
  (keyword `isEntitled` in `app.mjs`) and 1 low `NREA-INT-001`.
- Quote checks: 12 seats/pro/annual/loyalty 12 → `58800 / 1700 bps / 9996 / 48804`; 10
  seats/starter/no bonuses → `49000 / 800 / 3920 / 45080`; 30 seats/enterprise/annual/loyalty 24 →
  `147000 / 2200 / 32340 / 114660`; 3 seats/pro/none → `14700 / 0 / 0 / 14700`.
- Entitlement: 10 tier/feature cases matched; forged, tampered, foreign-key, expired and malformed
  tokens returned `401 {entitled: false}`; revoked jti/subject returned `403 token_revoked`.
- Features/quota: pro demo token returned `pricing.engine true, audit.export true, sso.saml false,
  custom.contracts false`, `quota.seats 12, maxSeats 25, requestsLimit 30, windowMs 60000`.
- Limits: malformed JSON `400`, depth > 8 `400 json_too_deep`, wrong content type `415`, oversized
  body `413` (16 KB accepted, 17 KB rejected), wrong methods `405` with `Allow`, unknown route
  `404`, 31st request in a minute `429` with `Retry-After`, quota exceeded `429
  license_quota_exceeded`, license seat/tier violations `403`.
- Offline client: exit code 3, empty stdout, stderr `server_unreachable`, no quote values.

Raw evidence: `benchmarks/raw/server-isolation-demo/` (`test-output.txt`, `scan-client.json`,
`scan-client-dashboard.html`, `scan-client-insecure-example.json`) was captured by an earlier e2e
run (11 tests); rerun the e2e script to refresh it.
