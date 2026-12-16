// Tests for the NREA server-isolation reference demo.
// Run: node --test fixtures/server-isolation-demo/test.mjs

import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import crypto from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { promisify } from "node:util";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "./server.mjs";

const execFileAsync = promisify(execFile);
const here = path.dirname(fileURLToPath(import.meta.url));
const clientPath = path.join(here, "client", "client.mjs");

let demo;

before(async () => {
  // Functional tests use a high rate limit; a dedicated server below verifies
  // the default 30 requests/minute limit.
  demo = await createServer({ rateLimit: { maxRequests: 1000, windowMs: 60_000 } });
});

after(async () => {
  if (demo) {
    await demo.close();
  }
});

async function request(baseUrl, pathname, options = {}) {
  const response = await fetch(new URL(pathname, baseUrl), options);
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: response.status, headers: response.headers, json, text };
}

async function getJson(baseUrl, pathname) {
  return request(baseUrl, pathname, { method: "GET" });
}

async function postJson(baseUrl, pathname, body, options = {}) {
  const headers = { "content-type": "application/json", ...(options.headers ?? {}) };
  const payload = options.rawBody !== undefined ? options.rawBody : JSON.stringify(body);
  return request(baseUrl, pathname, { method: "POST", headers, body: payload });
}

async function runClient(args) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [clientPath, ...args], {
      encoding: "utf8",
      timeout: 15_000,
    });
    return { code: 0, stdout, stderr };
  } catch (error) {
    return {
      code: typeof error.code === "number" ? error.code : 1,
      stdout: typeof error.stdout === "string" ? error.stdout : "",
      stderr: typeof error.stderr === "string" ? error.stderr : String(error.message ?? ""),
    };
  }
}

test("GET /health reports status, advertised endpoints and public token info", async () => {
  const res = await getJson(demo.url, "/health");
  assert.equal(res.status, 200);
  assert.equal(res.json.status, "ok");
  assert.equal(res.json.service, "server-isolation-demo");
  assert.equal(res.json.endpoints.quote, "/api/quote");
  assert.equal(res.json.endpoints.access, "/api/entitlement");
  assert.equal(res.json.token.algorithm, "Ed25519");
  assert.equal(res.json.limits.maxBodyBytes, 16384);
  assert.equal(res.json.limits.rateLimitPerMinute, 1000);
  assert.match(res.json.token.publicKeyPem, /^-----BEGIN PUBLIC KEY-----/);
  const serialized = JSON.stringify(res.json);
  for (const internal of ["BaseSeatPriceCents", "4900", "PlanRanks", "FeatureRanks", "2200"]) {
    assert.equal(serialized.includes(internal), false, `health response must not expose ${internal}`);
  }
});

test("POST /api/quote returns authoritative quotes matching the .NET demo rule", async () => {
  const cases = [
    {
      name: "default pro annual + loyalty",
      input: { seats: 12, tier: "pro", annual: true, loyaltyMonths: 12 },
      expected: { subtotalCents: 58800, discountRateBps: 1700, discountCents: 9996, totalCents: 48804, loyaltyApplied: true },
    },
    {
      name: "volume tier 2, no bonuses",
      input: { seats: 10, tier: "starter", annual: false, loyaltyMonths: 0 },
      expected: { subtotalCents: 49000, discountRateBps: 800, discountCents: 3920, totalCents: 45080, loyaltyApplied: false },
    },
    {
      name: "volume tier 3 capped at 22%",
      input: { seats: 30, tier: "enterprise", annual: true, loyaltyMonths: 24 },
      expected: { subtotalCents: 147000, discountRateBps: 2200, discountCents: 32340, totalCents: 114660, loyaltyApplied: true },
    },
    {
      name: "small seat count, no bonuses",
      input: { seats: 3, tier: "pro", annual: false, loyaltyMonths: 0 },
      expected: { subtotalCents: 14700, discountRateBps: 0, discountCents: 0, totalCents: 14700, loyaltyApplied: false },
    },
    {
      name: "loyalty below 12 months is not applied (volume tier 2 only)",
      input: { seats: 12, tier: "pro", annual: false, loyaltyMonths: 11 },
      expected: { subtotalCents: 58800, discountRateBps: 800, discountCents: 4704, totalCents: 54096, loyaltyApplied: false },
    },
    {
      name: "annual defaults and omitted optional fields",
      input: { seats: 25, tier: "enterprise" },
      expected: { subtotalCents: 122500, discountRateBps: 1500, discountCents: 18375, totalCents: 104125, loyaltyApplied: false },
    },
  ];

  for (const testCase of cases) {
    const res = await postJson(demo.url, "/api/quote", testCase.input);
    assert.equal(res.status, 200, testCase.name);
    for (const [key, value] of Object.entries(testCase.expected)) {
      assert.equal(res.json[key], value, `${testCase.name}: ${key}`);
    }
    assert.equal(res.json.currency, "USD", testCase.name);
    assert.equal(res.json.inputs.seats, testCase.input.seats, testCase.name);
    assert.equal(res.json.inputs.tier, testCase.input.tier, testCase.name);
  }
});

test("POST /api/quote rejects malformed JSON, non-object JSON and invalid fields", async () => {
  const malformed = await postJson(demo.url, "/api/quote", null, { rawBody: '{"seats":12,' });
  assert.equal(malformed.status, 400);
  assert.equal(malformed.json.error, "invalid_json");

  const arrayBody = await postJson(demo.url, "/api/quote", null, { rawBody: "[1,2,3]" });
  assert.equal(arrayBody.status, 400);
  assert.equal(arrayBody.json.error, "invalid_json_object");

  const empty = await postJson(demo.url, "/api/quote", null, { rawBody: "" });
  assert.equal(empty.status, 400);
  assert.equal(empty.json.error, "empty_body");

  const invalidInputs = [
    { seats: 0, tier: "pro" },
    { seats: 12.5, tier: "pro" },
    { seats: "12", tier: "pro" },
    { seats: 12, tier: "platinum" },
    { seats: 12, tier: "pro", annual: "yes" },
    { seats: 12, tier: "pro", loyaltyMonths: -1 },
    { seats: 12, tier: "pro", loyaltyMonths: 12.5 },
    { seats: 10001, tier: "pro" },
    {},
  ];
  for (const input of invalidInputs) {
    const res = await postJson(demo.url, "/api/quote", input);
    assert.equal(res.status, 400, JSON.stringify(input));
    assert.equal(res.json.error, "invalid_request");
    assert.ok(Array.isArray(res.json.details) && res.json.details.length > 0);
  }

  const wrongType = await postJson(demo.url, "/api/quote", { seats: 12, tier: "pro" }, { headers: { "content-type": "text/plain" } });
  assert.equal(wrongType.status, 415);
  assert.equal(wrongType.json.error, "unsupported_media_type");
});

test("POST /api/entitlement validates signed tokens and applies server-side rank tables", async () => {
  const tokens = {
    starter: demo.issueToken({ sub: "user-starter", tier: "starter", seats: 3 }),
    pro: demo.issueToken({ sub: "user-pro", tier: "pro", seats: 12 }),
    enterprise: demo.issueToken({ sub: "user-enterprise", tier: "enterprise", seats: 30 }),
  };

  const expectations = [
    ["starter", "pricing.engine", true],
    ["starter", "audit.export", false],
    ["starter", "sso.saml", false],
    ["pro", "pricing.engine", true],
    ["pro", "audit.export", true],
    ["pro", "sso.saml", false],
    ["enterprise", "audit.export", true],
    ["enterprise", "sso.saml", true],
    ["enterprise", "custom.contracts", true],
    ["enterprise", "does.not.exist", false],
  ];
  for (const [tier, feature, entitled] of expectations) {
    const res = await postJson(demo.url, "/api/entitlement", { licenseToken: tokens[tier], feature });
    assert.equal(res.status, 200, `${tier}/${feature}`);
    assert.equal(res.json.entitled, entitled, `${tier}/${feature}`);
    assert.equal(res.json.tier, tier);
    assert.equal(res.json.feature, feature);
  }

  // The client only receives signed claims (tier/seats/subject/expiry), not rank tables.
  const parts = tokens.pro.split(".");
  assert.equal(parts.length, 3);
  assert.equal(parts[0], "nrea-demo-v1");
  const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  assert.deepEqual(Object.keys(claims).sort(), ["exp", "iat", "seats", "sub", "tier", "v"]);
  assert.equal(claims.tier, "pro");
  assert.equal(claims.sub, "user-pro");
  assert.equal(claims.seats, 12);
  assert.equal("features" in claims, false);
});

test("POST /api/entitlement rejects forged, tampered, foreign-key, expired and malformed tokens", async () => {
  const starterToken = demo.issueToken({ tier: "starter", seats: 1 });

  const garbage = await postJson(demo.url, "/api/entitlement", { licenseToken: "not-a-token", feature: "sso.saml" });
  assert.equal(garbage.status, 401);
  assert.equal(garbage.json.entitled, false);
  assert.equal(garbage.json.error, "invalid_token");

  // Tamper with the payload (starter -> enterprise) and keep the original signature.
  const parts = starterToken.split(".");
  const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  claims.tier = "enterprise";
  const tampered = `${parts[0]}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.${parts[2]}`;
  const tamperedRes = await postJson(demo.url, "/api/entitlement", { licenseToken: tampered, feature: "sso.saml" });
  assert.equal(tamperedRes.status, 401);
  assert.equal(tamperedRes.json.entitled, false);
  assert.equal(tamperedRes.json.reason, "invalid_signature");

  // A token signed by a different server key (different keypair) must be rejected.
  const other = await createServer({ rateLimit: { maxRequests: 1000, windowMs: 60_000 } });
  try {
    const foreignToken = other.issueToken({ tier: "enterprise", seats: 30 });
    const foreignRes = await postJson(demo.url, "/api/entitlement", { licenseToken: foreignToken, feature: "sso.saml" });
    assert.equal(foreignRes.status, 401);
    assert.equal(foreignRes.json.entitled, false);
    assert.equal(foreignRes.json.reason, "invalid_signature");
  } finally {
    await other.close();
  }

  // Expired token.
  const expiredToken = demo.issueToken({ tier: "enterprise", seats: 30, ttlSeconds: -60 });
  const expiredRes = await postJson(demo.url, "/api/entitlement", { licenseToken: expiredToken, feature: "sso.saml" });
  assert.equal(expiredRes.status, 401);
  assert.equal(expiredRes.json.entitled, false);
  assert.equal(expiredRes.json.reason, "token_expired");

  // Missing/invalid request fields.
  for (const body of [
    { feature: "sso.saml" },
    { licenseToken: "", feature: "sso.saml" },
    { licenseToken: starterToken },
    { licenseToken: starterToken, feature: "" },
    { licenseToken: 42, feature: "sso.saml" },
  ]) {
    const res = await postJson(demo.url, "/api/entitlement", body);
    assert.equal(res.status, 400, JSON.stringify(body));
    assert.equal(res.json.error, "invalid_request");
  }
});

test("request bodies are bounded to 16 KB", async () => {
  const base = { seats: 12, tier: "pro", annual: true, loyaltyMonths: 12, padding: "" };
  const overhead = Buffer.byteLength(JSON.stringify(base));
  const nearLimitBody = JSON.stringify({ ...base, padding: "x".repeat(16384 - overhead) });
  assert.equal(Buffer.byteLength(nearLimitBody), 16384);
  const okRes = await postJson(demo.url, "/api/quote", null, { rawBody: nearLimitBody });
  assert.equal(okRes.status, 200);
  assert.equal(okRes.json.totalCents, 48804);

  const bigBody = JSON.stringify({ ...base, padding: "x".repeat(17 * 1024) });
  assert.ok(Buffer.byteLength(bigBody) > 16384);
  const bigRes = await postJson(demo.url, "/api/quote", null, { rawBody: bigBody });
  assert.equal(bigRes.status, 413);
  assert.equal(bigRes.json.error, "payload_too_large");
});

test("wrong methods and unknown routes return 405/404 with Allow headers", async () => {
  const getQuote = await getJson(demo.url, "/api/quote");
  assert.equal(getQuote.status, 405);
  assert.equal(getQuote.headers.get("allow"), "POST");
  assert.equal(getQuote.json.error, "method_not_allowed");

  const getAccess = await getJson(demo.url, "/api/entitlement");
  assert.equal(getAccess.status, 405);
  assert.equal(getAccess.headers.get("allow"), "POST");

  const putQuote = await request(demo.url, "/api/quote", {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ seats: 12, tier: "pro" }),
  });
  assert.equal(putQuote.status, 405);
  assert.equal(putQuote.headers.get("allow"), "POST");

  const postHealth = await postJson(demo.url, "/health", { hello: "world" });
  assert.equal(postHealth.status, 405);
  assert.equal(postHealth.headers.get("allow"), "GET");

  const notFound = await getJson(demo.url, "/api/does-not-exist");
  assert.equal(notFound.status, 404);
  assert.equal(notFound.json.error, "not_found");
});

test("default rate limit allows 30 requests per minute per IP, then returns 429", async () => {
  const limited = await createServer();
  try {
    // 29 health checks + 1 quote = 30 allowed requests.
    for (let i = 0; i < 29; i += 1) {
      const res = await getJson(limited.url, "/health");
      assert.equal(res.status, 200, `request ${i + 1} should be allowed`);
    }
    const quoteRes = await postJson(limited.url, "/api/quote", { seats: 12, tier: "pro", annual: true, loyaltyMonths: 12 });
    assert.equal(quoteRes.status, 200);
    assert.equal(quoteRes.json.totalCents, 48804);

    const blocked = await getJson(limited.url, "/health");
    assert.equal(blocked.status, 429);
    assert.equal(blocked.json.error, "rate_limited");
    const retryAfter = Number(blocked.headers.get("retry-after"));
    assert.ok(Number.isInteger(retryAfter) && retryAfter >= 1);
    assert.ok(blocked.json.retryAfterSeconds >= 1);
  } finally {
    await limited.close();
  }
});

test("thin client source contains no pricing constants, rank tables or sensitive keywords", async () => {
  const source = await readFile(clientPath, "utf8");
  const forbidden = [
    "BaseSeatPriceCents",
    "4900",
    "VolumeTier",
    "DiscountRateBps",
    "LoyaltyBonusBps",
    "AnnualBonusBps",
    "MaxDiscountBps",
    "PlanRanks",
    "FeatureRanks",
    "planRank",
    "featureRank",
    "isPremium",
    "isEntitled",
    "checkLicense",
    "licenseKey",
    "clientSecret",
    "entitlement",
    "discountCents",
    "subtotalCents",
    "2200",
    "1500",
    "800",
  ];
  const lowerSource = source.toLowerCase();
  for (const needle of forbidden) {
    assert.equal(lowerSource.includes(needle.toLowerCase()), false, `client source must not contain '${needle}'`);
  }
  assert.ok(source.includes("/health"), "client should discover endpoints from /health");
  assert.ok(source.includes("fetch("), "client should call the server over HTTP");
});

test("thin client prints authoritative quote and access results from the server", async () => {
  const quoteRun = await runClient([
    "quote",
    "--base",
    demo.url,
    "--seats",
    "12",
    "--tier",
    "pro",
    "--annual",
    "--loyalty-months",
    "12",
  ]);
  assert.equal(quoteRun.code, 0, quoteRun.stderr);
  const quote = JSON.parse(quoteRun.stdout);
  assert.equal(quote.subtotalCents, 58800);
  assert.equal(quote.discountRateBps, 1700);
  assert.equal(quote.discountCents, 9996);
  assert.equal(quote.totalCents, 48804);

  const token = demo.issueToken({ sub: "client-demo", tier: "pro", seats: 12 });
  const allowRun = await runClient(["check", "--base", demo.url, "--token", token, "--feature", "audit.export"]);
  assert.equal(allowRun.code, 0, allowRun.stderr);
  assert.equal(JSON.parse(allowRun.stdout).entitled, true);

  const denyRun = await runClient(["check", "--base", demo.url, "--token", token, "--feature", "sso.saml"]);
  assert.equal(denyRun.code, 0, denyRun.stderr);
  assert.equal(JSON.parse(denyRun.stdout).entitled, false);

  const badInputRun = await runClient(["quote", "--base", demo.url, "--seats", "0", "--tier", "pro"]);
  assert.equal(badInputRun.code, 2);
  assert.equal(JSON.parse(badInputRun.stdout).error, "invalid_request");
});

test("stolen/offline client cannot produce an authoritative quote without the server", async () => {
  const throwaway = await createServer();
  const deadUrl = throwaway.url;
  await throwaway.close();

  const result = await runClient([
    "quote",
    "--base",
    deadUrl,
    "--seats",
    "12",
    "--tier",
    "pro",
    "--annual",
    "--loyalty-months",
    "12",
  ]);
  assert.notEqual(result.code, 0);
  assert.equal(result.stdout.trim(), "");
  assert.match(result.stderr, /server_unreachable/);
  assert.equal(/totalCents|subtotalCents|discountCents/.test(result.stdout + result.stderr), false);

  // Honest scope note: this demonstrates that the thin client has no local pricing
  // rule to fall back on. It is not an exploit; an attacker can still query the live
  // server or model its responses by observation (documented in README.md).
});

function signClaims(privateKey, claims) {
  const prefix = "nrea-demo-v1";
  const payloadPart = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const signingInput = `${prefix}.${payloadPart}`;
  const signature = crypto
    .sign(null, Buffer.from(signingInput, "utf8"), privateKey)
    .toString("base64url");
  return `${signingInput}.${signature}`;
}

test("Content-Type media type is parsed strictly: params allowed, jsonp rejected", async () => {
  const body = JSON.stringify({ seats: 12, tier: "pro", annual: true, loyaltyMonths: 12 });
  const accepted = [
    "application/json; charset=utf-8",
    "application/json;charset=utf-8",
    "application/json ; charset=utf-8",
    "APPLICATION/JSON; charset=utf-8",
  ];
  for (const contentType of accepted) {
    const res = await request(demo.url, "/api/quote", {
      method: "POST",
      headers: { "content-type": contentType },
      body,
    });
    assert.equal(res.status, 200, contentType);
    assert.equal(res.json.totalCents, 48804, contentType);
  }

  const rejected = [
    "application/jsonp; charset=utf-8",
    "application/jsonp",
    "application/json-patch+json",
    "application/json+xml",
    "application/jsonx",
    "text/json",
    "",
  ];
  for (const contentType of rejected) {
    const headers = contentType === "" ? {} : { "content-type": contentType };
    const res = await request(demo.url, "/api/quote", { method: "POST", headers, body });
    assert.equal(res.status, 415, contentType || "<missing>");
    assert.equal(res.json.error, "unsupported_media_type", contentType || "<missing>");
  }
});

test("token claim validation rejects malformed signed claims and out-of-range TTLs", async () => {
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  const pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const keyDir = mkdtempSync(path.join(tmpdir(), "nrea-server-key-"));
  const keyFile = path.join(keyDir, "key.pem");
  writeFileSync(keyFile, pem, "utf8");
  const server = await createServer({
    keyFile,
    rateLimit: { maxRequests: 1000, windowMs: 60_000 },
  });
  try {
    const now = Math.floor(Date.now() / 1000);
    const validClaims = {
      v: 1,
      sub: "signed-user",
      tier: "pro",
      seats: 12,
      iat: now,
      exp: now + 600,
    };

    // Sanity check: a correctly signed, well-formed token is accepted.
    const validRes = await postJson(server.url, "/api/entitlement", {
      licenseToken: signClaims(privateKey, validClaims),
      feature: "audit.export",
    });
    assert.equal(validRes.status, 200);
    assert.equal(validRes.json.entitled, true);

    const withoutV = { ...validClaims };
    delete withoutV.v;
    const malformed = [
      { ...validClaims, v: 2 },
      { ...validClaims, v: "1" },
      withoutV,
      { ...validClaims, sub: 123 },
      { ...validClaims, sub: "" },
      { ...validClaims, sub: null },
      { ...validClaims, tier: "platinum" },
      { ...validClaims, tier: 1 },
      { ...validClaims, seats: 0 },
      { ...validClaims, seats: -1 },
      { ...validClaims, seats: "12" },
      { ...validClaims, seats: 1.5 },
      { ...validClaims, iat: String(now) },
      { ...validClaims, iat: now + 0.5 },
      { ...validClaims, exp: String(now + 600) },
      { ...validClaims, exp: now + 600.5 },
      { ...validClaims, iat: now, exp: now + 86401 },
      { ...validClaims, iat: now, exp: now - 86401 },
    ];
    for (const claims of malformed) {
      const res = await postJson(server.url, "/api/entitlement", {
        licenseToken: signClaims(privateKey, claims),
        feature: "audit.export",
      });
      assert.equal(res.status, 401, JSON.stringify(claims));
      assert.equal(res.json.entitled, false, JSON.stringify(claims));
      assert.equal(res.json.reason, "malformed_claims", JSON.stringify(claims));
    }

    const expired = signClaims(privateKey, {
      ...validClaims,
      iat: now - 120,
      exp: now - 60,
    });
    const expiredRes = await postJson(server.url, "/api/entitlement", {
      licenseToken: expired,
      feature: "audit.export",
    });
    assert.equal(expiredRes.status, 401);
    assert.equal(expiredRes.json.reason, "token_expired");

    // issueToken bounds: invalid claim inputs and out-of-range/too-long TTLs throw.
    const invalidIssueInputs = [
      { tier: "platinum", seats: 1 },
      { tier: 1, seats: 1 },
      { seats: 1 },
      { tier: "pro", seats: 0 },
      { tier: "pro", seats: -1 },
      { tier: "pro", seats: 1.5 },
      { tier: "pro", seats: "12" },
      { tier: "pro", seats: 100001 },
      { tier: "pro", seats: 1, sub: "" },
      { tier: "pro", seats: 1, sub: 123 },
      { tier: "pro", seats: 1, sub: "x".repeat(129) },
      { tier: "pro", seats: 1, sub: "bad\x01sub" },
      { tier: "pro", seats: 1, ttlSeconds: 86401 },
      { tier: "pro", seats: 1, ttlSeconds: -86401 },
      { tier: "pro", seats: 1, ttlSeconds: Number.NaN },
      { tier: "pro", seats: 1, ttlSeconds: Number.POSITIVE_INFINITY },
      { tier: "pro", seats: 1, ttlSeconds: "3600" },
    ];
    for (const input of invalidIssueInputs) {
      assert.throws(() => server.issueToken(input), /invalid|must|between/, JSON.stringify(input));
    }

    // Negative and zero TTLs inside the documented [-86400, 86400] range mint
    // already-expired tokens (used for expiry tests); they must never verify valid.
    for (const ttlSeconds of [0, -60]) {
      const token = server.issueToken({ tier: "pro", seats: 1, ttlSeconds });
      const res = await postJson(server.url, "/api/entitlement", {
        licenseToken: token,
        feature: "pricing.engine",
      });
      assert.equal(res.status, 401, `ttl=${ttlSeconds}`);
      assert.equal(res.json.entitled, false, `ttl=${ttlSeconds}`);
      assert.equal(res.json.reason, "token_expired", `ttl=${ttlSeconds}`);
    }
  } finally {
    await server.close();
    rmSync(keyDir, { recursive: true, force: true });
  }
});

test("rate limiter enforces a small cap, ignores forwarding headers and resets after window", async () => {
  const limited = await createServer({ rateLimit: { maxRequests: 2, windowMs: 250 } });
  try {
    const first = await request(limited.url, "/health", {
      method: "GET",
      headers: { "x-forwarded-for": "203.0.113.1" },
    });
    assert.equal(first.status, 200);
    const second = await request(limited.url, "/health", {
      method: "GET",
      headers: { "x-forwarded-for": "203.0.113.2" },
    });
    assert.equal(second.status, 200);
    const third = await request(limited.url, "/health", {
      method: "GET",
      headers: { "x-forwarded-for": "203.0.113.3", forwarded: "for=203.0.113.4" },
    });
    assert.equal(third.status, 429);
    assert.equal(third.json.error, "rate_limited");
    assert.equal(third.json.limitPerMinute, 2);
    const retryAfter = Number(third.headers.get("retry-after"));
    assert.ok(Number.isInteger(retryAfter) && retryAfter >= 1);
    assert.ok(third.json.retryAfterSeconds >= 1);

    await new Promise((resolve) => setTimeout(resolve, 350));
    const afterWindow = await getJson(limited.url, "/health");
    assert.equal(afterWindow.status, 200);
  } finally {
    await limited.close();
  }
});
