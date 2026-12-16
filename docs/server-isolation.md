# Server isolation: moving sensitive logic out of the client

This note explains why client-side protection is not a trust boundary, describes a reference
architecture for moving sensitive pricing and entitlement logic server-side, and maps it to NREA's
architecture advisory (`NREA-ARCH-001`) with a runnable first-party demo.

## Why client-side protection is not a trust boundary

Anything shipped to a user's device can be observed, copied and modified. Minification, obfuscation,
string encryption, integrity manifests and anti-tamper checks raise the cost of analysis and provide
tamper evidence, but they do not make embedded logic secret and do not make a client-side decision
authoritative. A determined analyst can inspect behavior, patch branches, or call the API directly.
If a pricing rule, entitlement check, signing key or "premium" flag is enforced only on the client,
the client is the trust boundary — and the client is controlled by the attacker.

The real boundary is a server you control: the client sends inputs and presents credentials/tokens,
and the server computes prices, decides entitlements and signs or authorizes results. NREA's own
scanner limitation states this explicitly: "Keep secrets and authoritative business decisions on a
server you control" and "NREA reports exposure and tamper evidence; it does not prove that a client
is trustworthy."

## Reference architecture

```
+---------------------------+        HTTPS (TLS)         +--------------------------------------+
| Thin client               |  ----------------------->  | Authenticated API (server)           |
| - UI / request inputs     |                            | - authoritative pricing rule         |
| - no pricing constants    |  <-----------------------  | - entitlement rank tables            |
| - no rank tables/keys     |   quote JSON + signed      | - Ed25519 private key / KMS          |
| - presents signed tokens  |   token / claims           | - authN/authZ, rate limit, validation|
+---------------------------+                            | - server-side state (accounts, subs) |
                                                         +--------------------------------------+
                                                                       |
                                                         +-------------v-------------+
                                                         | Trusted state / billing   |
                                                         | (database, payment provider)|
                                                         +---------------------------+
```

Components:

1. **Thin client.** Ships UI and request shapes only. No pricing constants, no plan/feature rank
   tables, no signing keys, no authoritative state. Client-side code can be modified, so every
   authoritative decision is re-checked on the server.
2. **Authenticated API over TLS.** Production requires HTTPS, caller authentication (session/OAuth/
   API keys issued after login or payment), authorization, input validation, bounded request bodies,
   and rate limiting at the gateway/server.
3. **Authoritative server logic.** Pricing calculation, entitlement/rank mapping, quota and
   currency/state decisions run only on the server. Secrets live in environment variables or a
   secret manager/KMS, never in client artifacts.
4. **Signed tokens and server state.** The server issues short-lived, signed tokens (for example
   Ed25519) whose claims the client may present back; the server verifies signature and expiry and
   still applies its own rank/state tables. Feature flags and ranks are not trusted from the client.
5. **Protect what remains on the client.** After sensitive logic is moved out, apply NREA
   `protect`/`harden`/`verify` to reduce IP exposure (source maps, dev configs, debug symbols,
   unminified code) and to produce a signed integrity manifest as tamper evidence. This is defense
   in depth, not the trust boundary.

## Mapping to NREA `NREA-ARCH-001`

`nrea scan` emits `NREA-ARCH-001` ("Possible client-side security or entitlement logic", severity
Low, category `architecture-advisory`) when a text-like file contains a policy architecture keyword:
`isPremium`, `isEntitled`, `checkLicense`, `licenseKey`, `clientSecret`, or `entitlement`. The
built-in recommendation is: "Move sensitive business decisions (licensing, entitlements, currency,
authoritative state) to a server you control. Client-side checks can be inspected and modified; treat
client integrity as tamper evidence, not proof of trust."

`NREA-ARCH-001` is a keyword heuristic, not semantic analysis. It can flag server code or a client
that merely mentions an endpoint path containing a keyword; treat it as a prompt to review where the
decision is enforced. Also note `NREA-INT-001` (Low, missing `nrea-manifest.json`) appears when
scanning a directory that was not staged with `nrea protect`; it is unrelated to logic placement.

## Recommended workflow

1. **Scan.** Run `nrea scan <release-dir> --json <report>` (and `nrea protect --dry-run` if staging).
   List `NREA-ARCH-001` findings and decide which flagged decisions are truly authoritative
   (pricing, entitlement, license checks, premium gates, currency/state).
2. **Move sensitive logic server-side.** Move the rule, constants, rank tables and keys to the
   server. Replace the client check with an API call that returns the authoritative result (quote)
   or a signed token/claim; re-verify on the server for every sensitive action. Delete the client
   copies rather than hiding them.
3. **Protect remaining client assets.** Run `nrea protect`/`nrea harden` (remove/archive source maps,
   dev configs, debug symbols, internal docs; minify/obfuscate where appropriate) and `nrea verify`
   the staged output. Remember this reduces exposure and gives tamper evidence; it does not replace
   step 2.
4. **Verify.** Re-run functional tests against the real server boundary, re-scan the client-only
   directory (expect 0 `NREA-ARCH-001` there), and test negative cases: forged/tampered/expired
   tokens, invalid inputs, oversized bodies, rate limits, and offline behavior. Keep raw evidence
   under `benchmarks/raw/`.

## First-party demo

Location: `fixtures/server-isolation-demo/` (Node 24 stdlib only, no npm dependencies) and
`scripts/server-isolation-e2e.ps1`.

### Files and endpoints

- `server.mjs` binds loopback only (`127.0.0.1` default, `::1` allowed; any other host is rejected)
  and exposes:
  - `GET /health` — status, advertised endpoint paths, Ed25519 public key, clock-skew setting,
    revocation-enabled flag and limits (`maxBodyBytes`, `maxJsonDepth`, `rateLimitPerMinute`,
    `licenseQuotaWindowMs`).
  - `POST /api/quote` — authoritative synthetic pricing rule (same as `fixtures/dotnet-demo`).
    Optional `licenseToken` binds the quote to a license: valid token required, `tier` must match
    the token tier (`403 tier_mismatch`), `seats` must be at most the token's `seats` claim (`403
    seat_limit_exceeded`), and the request consumes one per-license quota unit. Without a token the
    quote endpoint is the public demo calculator (per-IP rate limit only).
  - `POST /api/entitlement` — `{licenseToken, feature}`; verifies token, revocation, seat limit and
    per-license quota, then applies server-side plan/feature rank tables and returns
    `{entitled, tier, feature}` (unknown feature yields `entitled: false`).
  - `GET /api/features` — `Authorization: Bearer <licenseToken>`; returns server-computed feature
    flags for the tier and quota state:
    `{tier, subject, features: {pricing.engine, audit.export, sso.saml, custom.contracts}, quota:
    {seats, maxSeats, requestsLimit, windowMs, requestsRemaining}}`. Feature flags and limits are
    never computed or stored in the client.
- `client/client.mjs` is thin: it discovers all endpoint paths from `/health`, forwards JSON, prints
  server responses, exits `0` on 2xx, `2` on API errors (including `403 token_revoked`, `403
  seat_limit_exceeded`, `429 license_quota_exceeded`) and `3` when the server is unreachable. It
  contains no pricing constants, rank tables, tier limits, keys or architecture keywords.
- `client-insecure-example/app.mjs` is a synthetic anti-pattern with embedded pricing constants and
  entitlement rank tables (for comparison scanning).
- `test.mjs` contains 28 `node:test` tests covering quotes, validation, body/method/rate limits,
  signed tokens, `jti`/claim validation, clock skew and future tokens, revocation (jti, subject,
  file, env, legacy no-jti tokens), feature matrix, per-license quota, seat/tier limits, request
  IDs/headers, JSON depth, loopback/path hygiene, static client grep and offline client behavior.

### License token claims schema

`nrea-demo-v1.<base64url(claims JSON)>.<base64url(Ed25519 signature)>`

Claims:

- `v`: `1` (required)
- `sub`: printable string, 1..128 chars, no control chars (required)
- `tier`: `starter` | `pro` | `enterprise` (required)
- `seats`: integer 1..100000 (required)
- `iat`, `exp`: integer Unix seconds; `exp - iat` within `[-86400, 86400]` (required)
- `jti`: printable string, 1..128 chars, no control chars. `issueToken` always emits a `jti`
  (128-bit random hex unless supplied) and validates custom values. `verifyToken` accepts legacy
  tokens without `jti` for backward compatibility; if `jti` is present it must be valid, otherwise
  `401 malformed_claims`.
- Features are not in the token; the server maps `tier` + `feature` (and tier limits) server-side.

Clock skew / validity:

- Server-side `clockSkewSeconds` defaults to 30s and is bounded to an integer 0..300.
- Token is `401 {error: "invalid_token", reason: "token_expired"}` when `exp <= now - skew`
  (tokens expired up to 30s ago are accepted as clock-skew grace).
- Token is `401 {error: "invalid_token", reason: "token_not_yet_valid"}` when `iat > now + skew`.
- Signature/format/claims errors return `401` with `reason` `malformed_token`, `invalid_signature`
  or `malformed_claims`. Entitlement responses include `entitled: false`.

### Revocation

Revocation is server-side and checked on every token-authenticated request (`/api/entitlement`,
`/api/features`, license-bound `/api/quote`):

- Revoked `jti` or `sub` -> `403 {error: "token_revoked", reason: "revoked_jti" | "revoked_subject"}`
  (entitlement includes `entitled: false`). A token that fails signature/claims/expiry first still
  returns `401`.
- Sources (merged):
  - JSON file via CLI `--revoked-jti-file <json>`, env `NREA_DEMO_REVOCATION_FILE` or
    `NREA_REVOKED_JTI_FILE`, or server option `revocationFile`. File shape:
    `{"revokedJti": ["..."], "revokedSubjects": ["..."]}` (fields optional; arrays of printable
    strings up to 128 chars; UTF-8 BOM tolerated; unknown fields or invalid entries rejected).
  - env `NREA_REVOKED_JTI` and `NREA_REVOKED_SUBJECTS` (comma-separated).
  - server options `revokedJti` / `revokedSubjects`.
- Revocation is an in-memory snapshot loaded at startup and checked only by this server; it
  requires the server check on each request (a client-side check is bypassable).

### Entitlements, seat limits and quota

Server-side tier table (`TIER_LIMITS`, never returned by `/health` or shipped to the client):

| tier | maxSeats | feature flags | license requests per 60s window |
|---|---|---|---|
| starter | 5 | `pricing.engine` | 10 |
| pro | 25 | `pricing.engine`, `audit.export` | 30 |
| enterprise | 100000 | all four features | 120 |

- Seat limit: token `seats` greater than tier `maxSeats` -> `403 seat_limit_exceeded` on
  authenticated endpoints; license-bound quote `seats` greater than token `seats` -> `403
  seat_limit_exceeded`.
- Per-license quota: sliding window keyed by subject `sub` (so re-issuing a token does not reset
  it), default window 60s, limits above. Exceeded -> `429 {error: "license_quota_exceeded",
  retryAfterSeconds, limitPerWindow, windowMs}` with `Retry-After` (entitlement includes
  `entitled: false`). Deterministic in-memory counter; resets when the window expires or the
  process restarts.
- Request hardening: 16 KB body bound, max JSON nesting depth 8 (`400 json_too_deep`), strict
  `Content-Type: application/json`, strict non-negative integer `Content-Length` (declared > 16 KB
  -> early `413 payload_too_large`), `x-request-id` echoed if valid `[A-Za-z0-9._-]{1,64}` else
  generated, `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `405` with `Allow`, `404` for
  unknown routes, per-IP sliding-window rate limit (30/min default, 5000-key cap, ignores
  forwarding headers), loopback-only binding, and startup file errors never echo paths or key
  material.

### Run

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

Revocation demo (file accepts both `revokedJti` and `revokedSubjects`):

```powershell
Set-Content -Path "$env:TEMP\nrea-revoked.json" -Value '{"revokedJti":[],"revokedSubjects":["demo-user"]}' -Encoding utf8
node fixtures/server-isolation-demo/server.mjs --port 8788 --revoked-jti-file "$env:TEMP\nrea-revoked.json"
node fixtures/server-isolation-demo/client/client.mjs features --base http://127.0.0.1:8788 --token <demo-token>
# 403 token_revoked, reason revoked_subject, exit code 2
```

Configuration: server `--port <n>` or `NREA_DEMO_PORT`, `--revoked-jti-file <json>` or
`NREA_DEMO_REVOCATION_FILE`/`NREA_REVOKED_JTI_FILE`, `NREA_REVOKED_JTI`/`NREA_REVOKED_SUBJECTS`,
optional `NREA_DEMO_KEY_FILE`; client `--base <url>` or `NREA_DEMO_URL`.

## Measured demo results (2026-12-16, Windows, Node v24.14.1)

Measured directly in this session (MEASURED):

- `node --test fixtures/server-isolation-demo/test.mjs`: **28 tests, 28 pass, 0 fail**.
- `nrea scan fixtures/server-isolation-demo/client`: 0 `NREA-ARCH-001` findings (thin client; the
  missing-manifest `NREA-INT-001` advisory remains as before).
- Manual CLI server on `127.0.0.1:18787` with printed pro token (`demo-user`, 12 seats):
  - `quote --seats 12 --tier pro --annual --loyalty-months 12` -> exit 0, `subtotalCents 58800`,
    `discountRateBps 1700`, `discountCents 9996`, `totalCents 48804`.
  - `check --feature audit.export` -> exit 0, `{"entitled": true, "tier": "pro", "feature":
    "audit.export"}`.
  - `features` -> exit 0, pro flags `pricing.engine true, audit.export true, sso.saml false,
    custom.contracts false`; quota `seats 12, maxSeats 25, requestsLimit 30, windowMs 60000,
    requestsRemaining 28` (after the earlier `check` and this `features` call).
  - licensed `quote ... --token` -> exit 0, total 48804; `quote --seats 13 --token` -> exit 2,
    `403 seat_limit_exceeded`, `maxSeats 12`.
  - with `--revoked-jti-file` revoking subject `demo-user`: `features` and `check` -> exit 2,
    `403 token_revoked`, `reason: revoked_subject`.

| Check | Result | Source |
|---|---|---|
| Node test suite (`node --test`) | 28 tests, 28 pass, 0 fail | MEASURED direct run |
| Quote 12 seats, pro, annual, loyaltyMonths 12 | subtotal 58800, rate 1700 bps, discount 9996, total 48804 | test suite + manual CLI |
| Quote 10 seats, starter, no bonuses | 49000 / 800 / 3920 / 45080 | test suite |
| Quote 30 seats, enterprise, annual, loyaltyMonths 24 | 147000 / 2200 / 32340 / 114660 (22% cap) | test suite |
| Quote 3 seats, pro, no bonuses | 14700 / 0 / 0 / 14700 | test suite |
| Entitlement tier/feature cases | 10/10 matched expected `entitled` boolean | test suite |
| Forged, tampered, foreign-key, expired, malformed tokens | 401 `{entitled: false}` | test suite |
| Revoked jti / subject (entitlement, features, licensed quote) | 403 `token_revoked` | test suite + manual CLI |
| Clock skew grace (expired -10s accepted, -60s rejected; future +10s accepted, +60s `token_not_yet_valid`) | 200 / 401 codes | test suite |
| Feature flags + quota by tier | starter/pro/enterprise flags match; quota 10/30/120 per 60s | test suite + manual CLI |
| Per-license quota | per-subject counter; 429 `license_quota_exceeded` with `Retry-After`; resets after window | test suite |
| License-bound quote tier/seat checks | 403 `tier_mismatch` / `seat_limit_exceeded` | test suite + manual CLI |
| Malformed JSON / wrong content type / oversized body / depth > 8 | 400 / 415 / 413 / 400 `json_too_deep` | test suite |
| Wrong method / unknown route | 405 with `Allow` / 404 | test suite |
| Rate limit | 30 allowed, 31st returns 429 with `Retry-After` | test suite |
| Thin client static grep | no pricing constants, rank tables, tier limits, keys or architecture keywords | test suite |
| Offline client | exit 3, empty stdout, `server_unreachable`, no quote values | test suite |

Raw evidence under `benchmarks/raw/server-isolation-demo/` was refreshed by
`scripts/server-isolation-e2e.ps1` after this cycle: `test-output.txt` records 28/28 passing tests,
`scan-client.json` shows 0 `NREA-ARCH-001` findings in the thin client, and
`scan-client-insecure-example.json` shows 1 architecture finding. These raw files were generated by
the script, not edited by hand.

## Limitations

- **Demo scope.** Synthetic values and in-memory state in a single process; **not a production
  license server**. No accounts, billing, persistence, HA/replication, audit log, admin API or key
  management. Revocation lists, quota counters, rate limits and keys reset on restart.
- **TLS and authentication.** The demo is HTTP on `127.0.0.1`/`::1` only. Production needs TLS and
  real authentication/authorization; the demo's token issuer is reachable by local callers/tests.
  Unauthenticated `/api/quote` remains a public demo calculator; production should require caller
  authentication for pricing.
- **Rate limiting and quotas.** In-memory per-IP and per-subject sliding windows in one process;
  they reset on restart and do not stop distributed abuse or DDoS. Use a gateway/proxy and shared
  state in production. Seat/quota numbers here are synthetic demo values.
- **Revocation and token lifecycle.** Revocation is a static in-memory list loaded at startup (no
  hot reload, admin API, persistence, key rotation, replay cache or audience/issuer binding). It
  only protects requests that actually check the server; a token without `jti` can only be revoked
  by subject. Production needs persistent revocation, key rotation, short TTLs, audience/issuer
  checks, and server-side session/state validation.
- **Clock skew.** The 30s tolerance (bounded 0..300) is a small explicit grace window, not a
  substitute for time synchronization; tokens with future `iat` beyond skew are rejected with
  `token_not_yet_valid`.
- **Server availability.** Moving logic server-side makes the server a dependency; an offline
  client cannot produce authoritative quotes (the demo shows this as expected thin-client behavior,
  not an exploit). Plan graceful degradation if offline use matters.
- **Client can still be modified.** A patched client can skip local checks, call the API directly,
  scrape quotes, or approximate pricing from observed responses. Client-side checks remain
  bypassable, so the server must enforce every sensitive decision; server-side quotas, anomaly
  detection and abuse controls are separate measures.
- **Heuristic scanning.** `NREA-ARCH-001` is a keyword advisory (Low), not proof of vulnerability or
  of safety; absence of the keyword in the thin client is a hygiene signal, not a security proof.
