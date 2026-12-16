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
| `server.mjs` | Authoritative HTTP server (localhost only): pricing rule, entitlement rank tables, Ed25519 token authority, validation, rate limit. |
| `client/client.mjs` | Thin client: discovers endpoint paths from `GET /health`, forwards JSON requests, prints server responses. No pricing constants, rank tables, or keys. |
| `client-insecure-example/app.mjs` | Synthetic anti-pattern: combined client with embedded pricing constants and rank tables, used to show what `NREA-ARCH-001` flags. Do not copy this design. |
| `test.mjs` | `node:test` suite: functional API tests, token forgery tests, 400/401/404/405/413/415/429 tests, thin-client static grep, offline-client behavior. |
| `.gitignore` | Ignores generated keys (`*.pem`, `*.key`), logs and `logs/`. |

## Architecture

```
thin client (client/client.mjs)
  |  GET  /health                         -> endpoint paths + Ed25519 public key (public info)
  |  POST /api/quote                      -> {seats, tier, annual, loyaltyMonths}
  |  POST /api/entitlement                -> {licenseToken, feature}
  v
server (server.mjs, binds 127.0.0.1 only)
  - synthetic pricing rule + constants        (server-only)
  - plan/feature rank tables                  (server-only)
  - Ed25519 private key                       (in memory, or loaded from NREA_DEMO_KEY_FILE)
  - 30 requests/min/IP, 16 KB body cap, method/content-type/JSON/field validation
```

The client receives only quote JSON and signed token/claims. It never receives the pricing
constants, the rank tables, or the private key.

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
| `GET /health` | `200` with service status, advertised endpoint paths, public token info (Ed25519 + public key PEM), and limits. Other methods: `405` with `Allow: GET`. |
| `POST /api/quote` | `200` quote JSON (`subtotalCents`, `discountRateBps`, `discountCents`, `totalCents`, `loyaltyApplied`, `currency`, `inputs`). `400` malformed/non-object JSON or invalid fields, `413` body > 16 KB, `415` non-JSON content type, `405` other methods, `429` rate limit. |
| `POST /api/entitlement` | Valid signed token: `200 {entitled, tier, feature}` (unknown feature yields `entitled: false`). Malformed, tampered, foreign-key or expired token: `401 {entitled: false, error: "invalid_token", reason}`. Invalid request fields: `400`. |
| Any other path | `404 {error: "not_found"}`. |

All requests are counted by the per-IP sliding-window rate limiter (default 30 requests/minute,
`429` with `Retry-After`). All responses are JSON with `Cache-Control: no-store`.

### License token format

`nrea-demo-v1.<base64url(claims JSON)>.<base64url(Ed25519 signature)>`

- Claims: `{v: 1, sub, tier, seats, iat, exp}`. Features are not in the token; the server maps
  `tier` + `feature` to an answer with its server-side rank tables.
- Signature covers `nrea-demo-v1.<payload>` and is verified with the server's public key.
- Keypair is generated in memory at startup, or loaded from a PKCS8 PEM file named by the
  `NREA_DEMO_KEY_FILE` environment variable (git-ignored). The private key is never logged or
  returned; `/health` exposes only the public key.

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
node fixtures/server-isolation-demo/client/client.mjs check --base http://127.0.0.1:8787 --token <demo-token> --feature audit.export
```

Configuration: server `--port <n>` or `NREA_DEMO_PORT`, optional `NREA_DEMO_KEY_FILE`; client
`--base <url>` or `NREA_DEMO_URL`. Default server bind is `127.0.0.1` on an ephemeral port.

## What is protected

- **Rules and keys never ship to the client.** Pricing constants/rule, plan/feature rank tables and
  the Ed25519 private key exist only in the server process. `test.mjs` statically greps
  `client/client.mjs` for pricing constants, rank tables and architecture keywords.
- **Server is authoritative.** A modified client can send any JSON, but it cannot change the quote
  arithmetic, and it cannot make the server return `entitled: true` without a valid token signed by
  the server's key. Tampered payloads, foreign-key tokens and expired tokens are rejected with 401.
- **Minimized client logic.** `nrea scan` on `client/` reports 0 `NREA-ARCH-001` findings, while the
  embedded-logic example `client-insecure-example/` reports 1 (`isEntitled` keyword).
- **Basic request hardening.** 16 KB body bound, method/content-type/JSON/field validation, and a
  30 requests/minute per-IP rate limit.

## Honest limitations

- **Synthetic demo, not production code.** No database, real accounts, payments, or real licenses.
- **HTTP on localhost only.** Production needs TLS (HTTPS) terminated at a trusted endpoint, plus
  real authentication and authorization of API callers. The demo's token issuer is available to
  local callers/tests; a real system issues tokens only after login/payment and proper authorization.
- **Rate limiting is basic.** The per-IP limiter is in-memory, single-process, resets on restart, and
  is not DDoS protection. Use a reverse proxy/gateway and a shared limiter in production.
- **Token lifecycle is minimal.** Short TTL exists, but there is no revocation list, key rotation
  procedure, replay cache, or audience/issuer binding. Production needs key management, rotation,
  revocation, short-lived tokens, and audience/issuer validation.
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

- `node --test`: **11 tests, 11 pass, 0 fail**.
- `nrea scan fixtures/server-isolation-demo/client`: 1 file, 0 `NREA-ARCH-001`; 1 low `NREA-INT-001`
  (no manifest in fixture directory).
- `nrea scan fixtures/server-isolation-demo/client-insecure-example`: 1 file, 1 low `NREA-ARCH-001`
  (keyword `isEntitled` in `app.mjs`) and 1 low `NREA-INT-001`.
- Quote checks: 12 seats/pro/annual/loyalty 12 → `58800 / 1700 bps / 9996 / 48804`; 10
  seats/starter/no bonuses → `49000 / 800 / 3920 / 45080`; 30 seats/enterprise/annual/loyalty 24 →
  `147000 / 2200 / 32340 / 114660`; 3 seats/pro/none → `14700 / 0 / 0 / 14700`.
- Entitlement: 10 tier/feature cases matched; forged, tampered, foreign-key, expired and malformed
  tokens returned `401 {entitled: false}`.
- Limits: malformed JSON `400`, wrong content type `415`, oversized body `413` (16 KB accepted,
  17 KB rejected), wrong methods `405` with `Allow`, unknown route `404`, 31st request in a minute
  `429` with `Retry-After`.
- Offline client: exit code 3, empty stdout, stderr `server_unreachable`, no quote values.

Raw evidence: `benchmarks/raw/server-isolation-demo/` (`test-output.txt`, `scan-client.json`,
`scan-client-dashboard.html`, `scan-client-insecure-example.json`).
