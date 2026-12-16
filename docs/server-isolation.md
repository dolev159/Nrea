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

- `server.mjs` binds `127.0.0.1` (ephemeral or configured port) and exposes:
  - `POST /api/quote` — authoritative synthetic pricing rule (same as `fixtures/dotnet-demo`),
  - `POST /api/entitlement` — verifies an Ed25519-signed license token (`nrea-demo-v1.<claims>.<sig>`)
    and applies server-side plan/feature rank tables,
  - `GET /health` — status, advertised endpoints, public key and limits.
  - 16 KB body bound, method/content-type/JSON/field validation (400/405/413/415), per-IP rate
    limiting (30 requests/minute, 429 with `Retry-After`), 404 for unknown routes.
- `client/client.mjs` is thin: it discovers endpoint paths from `/health`, forwards JSON and prints
  responses. It contains no pricing constants, rank tables, architecture keywords or keys.
- `client-insecure-example/app.mjs` is a synthetic anti-pattern with embedded pricing constants and
  entitlement rank tables (for comparison scanning).
- `test.mjs` covers quotes, validation, signed-token checks (valid, denied, forged, tampered,
  foreign key, expired), body/method/rate-limit handling, static grep of the client, and offline
  client behavior.

Run:

```powershell
node --test fixtures/server-isolation-demo/test.mjs
powershell -ExecutionPolicy Bypass -File scripts/server-isolation-e2e.ps1
```

## Measured demo results (2026-12-16, Windows, Node v24.14.1)

Measured by `scripts/server-isolation-e2e.ps1`; raw evidence in
`benchmarks/raw/server-isolation-demo/` (`test-output.txt`, `scan-client.json`,
`scan-client-dashboard.html`, `scan-client-insecure-example.json`). The e2e script verifies that no
`C:\Users` paths appear in raw evidence.

| Check | Result | Source |
|---|---|---|
| Node test suite (`node --test`) | 11 tests, 11 pass, 0 fail | `test-output.txt` |
| `nrea scan fixtures/server-isolation-demo/client` | 1 file, 0 `NREA-ARCH-001`; 1 low `NREA-INT-001` (missing manifest) | `scan-client.json` |
| `nrea scan fixtures/server-isolation-demo/client-insecure-example` | 1 file, 1 low `NREA-ARCH-001` (`isEntitled` in `app.mjs`), 1 low `NREA-INT-001` | `scan-client-insecure-example.json` |
| Quote 12 seats, pro, annual, loyaltyMonths 12 | subtotal 58800, rate 1700 bps, discount 9996, total 48804 | test suite |
| Quote 10 seats, starter, no bonuses | 49000 / 800 / 3920 / 45080 | test suite |
| Quote 30 seats, enterprise, annual, loyaltyMonths 24 | 147000 / 2200 / 32340 / 114660 (22% cap) | test suite |
| Quote 3 seats, pro, no bonuses | 14700 / 0 / 0 / 14700 | test suite |
| Entitlement tier/feature cases | 10/10 matched expected `entitled` boolean | test suite |
| Forged, tampered, foreign-key, expired, malformed tokens | 401 `{entitled: false}` | test suite |
| Malformed JSON / wrong content type / oversized body | 400 / 415 / 413 (16 KB accepted, 17 KB rejected) | test suite |
| Wrong method / unknown route | 405 with `Allow` / 404 | test suite |
| Rate limit | 30 allowed, 31st returns 429 with `Retry-After` | test suite |
| Thin client static grep | no pricing constants, rank tables, keys or architecture keywords | test suite |
| Offline client | exit 3, empty stdout, `server_unreachable`, no quote values | test suite |

## Limitations

- **Demo scope.** Synthetic values and in-memory state; not production code. No real accounts,
  billing, persistence, or key management.
- **TLS and authentication.** The demo is HTTP on `127.0.0.1` only. Production needs TLS and real
  authentication/authorization; the demo's token issuer is reachable by local callers/tests.
- **Rate limiting.** In-memory per-IP sliding window in one process; resets on restart and does not
  stop distributed abuse or DDoS. Use gateway/proxy and shared state in production.
- **Replay and token lifecycle.** Tokens carry an expiry and are signature-checked, but there is no
  revocation list, key rotation, replay cache, or audience/issuer binding. Production needs short
  TTLs, rotation, revocation, audience/issuer checks, and server-side session/state validation.
- **Server availability.** Moving logic server-side makes the server a dependency; an offline
  client cannot produce authoritative quotes (the demo shows this as expected thin-client behavior,
  not an exploit). Plan graceful degradation if offline use matters.
- **Client can still be modified.** A patched client can skip UI checks, call the API directly,
  scrape quotes, or approximate pricing from observed responses. Server-side quotas, anomaly
  detection and abuse controls are separate measures.
- **Heuristic scanning.** `NREA-ARCH-001` is a keyword advisory (Low), not proof of vulnerability or
  of safety; absence of the keyword in the thin client is a hygiene signal, not a security proof.
