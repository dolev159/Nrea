// Tests for the NREA server-isolation reference demo.
// Run: node --test fixtures/server-isolation-demo/test.mjs

import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import crypto from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { promisify } from "node:util";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createServer, parseCliArgs, TIER_LIMITS } from "./server.mjs";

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

async function getWithBearer(baseUrl, pathname, token) {
  const headers = token === undefined ? {} : { authorization: `Bearer ${token}` };
  return request(baseUrl, pathname, { method: "GET", headers });
}

function rawHttp(port, raw) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1", () => socket.end(raw));
    let data = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      data += chunk;
    });
    socket.on("end", () => resolve(data));
    socket.on("error", reject);
    socket.setTimeout(5000, () => {
      socket.destroy();
      reject(new Error("raw HTTP request timed out"));
    });
  });
}

test("GET /health reports status, advertised endpoints and public token info", async () => {
  const res = await getJson(demo.url, "/health");
  assert.equal(res.status, 200);
  assert.equal(res.json.status, "ok");
  assert.equal(res.json.service, "server-isolation-demo");
  assert.equal(res.json.endpoints.quote, "/api/quote");
  assert.equal(res.json.endpoints.access, "/api/entitlement");
  assert.equal(res.json.endpoints.features, "/api/features");
  assert.equal(res.json.token.algorithm, "Ed25519");
  assert.equal(res.json.token.clockSkewSeconds, 30);
  assert.equal(res.json.revocation.enabled, false);
  assert.equal(res.json.limits.maxBodyBytes, 16384);
  assert.equal(res.json.limits.maxJsonDepth, 8);
  assert.equal(res.json.limits.rateLimitPerMinute, 1000);
  assert.equal(res.json.limits.licenseQuotaWindowMs, 60000);
  assert.match(res.json.token.publicKeyPem, /^-----BEGIN PUBLIC KEY-----/);
  const serialized = JSON.stringify(res.json);
  for (const internal of [
    "BaseSeatPriceCents",
    "4900",
    "PlanRanks",
    "FeatureRanks",
    "2200",
    "TIER_LIMITS",
    "maxSeats",
    "requestsPerMinute",
  ]) {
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
  assert.deepEqual(Object.keys(claims).sort(), ["exp", "iat", "jti", "seats", "sub", "tier", "v"]);
  assert.equal(claims.tier, "pro");
  assert.equal(claims.sub, "user-pro");
  assert.equal(claims.seats, 12);
  assert.match(claims.jti, /^[0-9a-f]{32}$/);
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

  const postFeatures = await postJson(demo.url, "/api/features", {});
  assert.equal(postFeatures.status, 405);
  assert.equal(postFeatures.headers.get("allow"), "GET");
  assert.equal(postFeatures.json.error, "method_not_allowed");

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
    "TIER_LIMITS",
    "maxSeats",
    "requestsLimit",
    "license_quota_exceeded",
    "token_revoked",
    "seat_limit_exceeded",
    "hasFeature",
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

    // A zero TTL is still inside the default 30s clock-skew grace window, while
    // a token expired 60s ago is outside it and must be rejected.
    const zeroTtl = server.issueToken({ tier: "pro", seats: 1, ttlSeconds: 0 });
    const zeroRes = await postJson(server.url, "/api/entitlement", {
      licenseToken: zeroTtl,
      feature: "pricing.engine",
    });
    assert.equal(zeroRes.status, 200);
    assert.equal(zeroRes.json.entitled, true);

    const expiredOutsideGrace = server.issueToken({ tier: "pro", seats: 1, ttlSeconds: -60 });
    const expiredOutsideRes = await postJson(server.url, "/api/entitlement", {
      licenseToken: expiredOutsideGrace,
      feature: "pricing.engine",
    });
    assert.equal(expiredOutsideRes.status, 401);
    assert.equal(expiredOutsideRes.json.entitled, false);
    assert.equal(expiredOutsideRes.json.reason, "token_expired");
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

test("GET /api/features returns server-computed feature flags and per-tier quota", async () => {
  const tokens = {
    starter: demo.issueToken({ sub: "feat-starter", tier: "starter", seats: 3 }),
    pro: demo.issueToken({ sub: "feat-pro", tier: "pro", seats: 12 }),
    enterprise: demo.issueToken({ sub: "feat-enterprise", tier: "enterprise", seats: 30 }),
  };
  const seats = { starter: 3, pro: 12, enterprise: 30 };
  const expectedFeatures = {
    starter: { "pricing.engine": true, "audit.export": false, "sso.saml": false, "custom.contracts": false },
    pro: { "pricing.engine": true, "audit.export": true, "sso.saml": false, "custom.contracts": false },
    enterprise: { "pricing.engine": true, "audit.export": true, "sso.saml": true, "custom.contracts": true },
  };
  for (const tier of ["starter", "pro", "enterprise"]) {
    const res = await getWithBearer(demo.url, "/api/features", tokens[tier]);
    assert.equal(res.status, 200, tier);
    assert.equal(res.json.tier, tier);
    assert.equal(res.json.subject, `feat-${tier}`);
    assert.deepEqual(res.json.features, expectedFeatures[tier]);
    assert.deepEqual(Object.keys(res.json.features).sort(), [
      "audit.export",
      "custom.contracts",
      "pricing.engine",
      "sso.saml",
    ]);
    assert.equal(res.json.quota.seats, seats[tier]);
    assert.equal(res.json.quota.maxSeats, TIER_LIMITS[tier].maxSeats);
    assert.equal(res.json.quota.requestsLimit, TIER_LIMITS[tier].requestsPerMinute);
    assert.equal(res.json.quota.windowMs, 60000);
    assert.equal(res.json.quota.requestsRemaining, TIER_LIMITS[tier].requestsPerMinute - 1);
    const serialized = JSON.stringify(res.json);
    for (const internal of ["PlanRanks", "FeatureRanks", "planRank", "featureRank"]) {
      assert.equal(serialized.includes(internal), false, `${tier} response must not expose ${internal}`);
    }
  }
});

test("GET /api/features requires bearer auth and rejects bad or revoked tokens", async () => {
  const server = await createServer({
    rateLimit: { maxRequests: 1000, windowMs: 60_000 },
    revokedSubjects: ["revoked-features-user"],
  });
  try {
    const missing = await getJson(server.url, "/api/features");
    assert.equal(missing.status, 401);
    assert.equal(missing.json.error, "invalid_token");
    assert.equal(missing.json.reason, "missing_token");

    const malformedAuth = await request(server.url, "/api/features", {
      method: "GET",
      headers: { authorization: "Basic abc" },
    });
    assert.equal(malformedAuth.status, 401);
    assert.equal(malformedAuth.json.reason, "malformed_authorization");

    const garbage = await getWithBearer(server.url, "/api/features", "not-a-token");
    assert.equal(garbage.status, 401);
    assert.equal(garbage.json.error, "invalid_token");
    assert.equal(garbage.json.reason, "malformed_token");

    const expired = server.issueToken({ sub: "feat-expired", tier: "pro", seats: 12, ttlSeconds: -60 });
    const expiredRes = await getWithBearer(server.url, "/api/features", expired);
    assert.equal(expiredRes.status, 401);
    assert.equal(expiredRes.json.reason, "token_expired");

    const revoked = server.issueToken({ sub: "revoked-features-user", tier: "pro", seats: 12 });
    const revokedRes = await getWithBearer(server.url, "/api/features", revoked);
    assert.equal(revokedRes.status, 403);
    assert.equal(revokedRes.json.error, "token_revoked");
    assert.equal(revokedRes.json.reason, "revoked_subject");

    const ok = server.issueToken({ sub: "features-ok", tier: "pro", seats: 12 });
    const okRes = await getWithBearer(server.url, "/api/features", ok);
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json.tier, "pro");
  } finally {
    await server.close();
  }
});

test("revocation list blocks revoked jti and revoked subjects with 403 token_revoked", async () => {
  const server = await createServer({
    rateLimit: { maxRequests: 1000, windowMs: 60_000 },
    revokedJti: ["revoked-jti-1"],
    revokedSubjects: ["blocked-subject"],
  });
  try {
    const revokedJtiToken = server.issueToken({
      sub: "active-subject",
      tier: "pro",
      seats: 12,
      jti: "revoked-jti-1",
    });
    const jtiEnt = await postJson(server.url, "/api/entitlement", {
      licenseToken: revokedJtiToken,
      feature: "audit.export",
    });
    assert.equal(jtiEnt.status, 403);
    assert.equal(jtiEnt.json.entitled, false);
    assert.equal(jtiEnt.json.error, "token_revoked");
    assert.equal(jtiEnt.json.reason, "revoked_jti");

    const jtiFeatures = await getWithBearer(server.url, "/api/features", revokedJtiToken);
    assert.equal(jtiFeatures.status, 403);
    assert.equal(jtiFeatures.json.error, "token_revoked");
    assert.equal(jtiFeatures.json.reason, "revoked_jti");

    const jtiQuote = await postJson(server.url, "/api/quote", {
      seats: 12,
      tier: "pro",
      licenseToken: revokedJtiToken,
    });
    assert.equal(jtiQuote.status, 403);
    assert.equal(jtiQuote.json.error, "token_revoked");

    const revokedSubjectToken = server.issueToken({
      sub: "blocked-subject",
      tier: "enterprise",
      seats: 30,
      jti: "active-jti",
    });
    const subEnt = await postJson(server.url, "/api/entitlement", {
      licenseToken: revokedSubjectToken,
      feature: "sso.saml",
    });
    assert.equal(subEnt.status, 403);
    assert.equal(subEnt.json.entitled, false);
    assert.equal(subEnt.json.error, "token_revoked");
    assert.equal(subEnt.json.reason, "revoked_subject");

    const activeToken = server.issueToken({
      sub: "active-subject",
      tier: "pro",
      seats: 12,
      jti: "active-jti-2",
    });
    const activeRes = await postJson(server.url, "/api/entitlement", {
      licenseToken: activeToken,
      feature: "audit.export",
    });
    assert.equal(activeRes.status, 200);
    assert.equal(activeRes.json.entitled, true);
  } finally {
    await server.close();
  }
});

test("revocation file, env list and legacy no-jti tokens work; bad revocation config is rejected safely", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "nrea-revocation-"));
  try {
    const { privateKey } = crypto.generateKeyPairSync("ed25519");
    const keyFile = path.join(dir, "key.pem");
    writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }).toString(), "utf8");
    const revocationFile = path.join(dir, "revoked.json");
    writeFileSync(
      revocationFile,
      JSON.stringify({ revokedJti: ["file-jti"], revokedSubjects: ["file-sub"] }),
      "utf8",
    );
    const server = await createServer({
      keyFile,
      revocationFile,
      rateLimit: { maxRequests: 1000, windowMs: 60_000 },
    });
    try {
      const fileJtiToken = server.issueToken({
        sub: "file-active",
        tier: "pro",
        seats: 12,
        jti: "file-jti",
      });
      const fileJtiRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: fileJtiToken,
        feature: "pricing.engine",
      });
      assert.equal(fileJtiRes.status, 403);
      assert.equal(fileJtiRes.json.reason, "revoked_jti");

      const fileSubToken = server.issueToken({
        sub: "file-sub",
        tier: "pro",
        seats: 12,
        jti: "file-active-jti",
      });
      const fileSubRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: fileSubToken,
        feature: "pricing.engine",
      });
      assert.equal(fileSubRes.status, 403);
      assert.equal(fileSubRes.json.reason, "revoked_subject");

      const now = Math.floor(Date.now() / 1000);
      const legacyClaims = { v: 1, sub: "legacy-active", tier: "pro", seats: 12, iat: now, exp: now + 600 };
      const legacyRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: signClaims(privateKey, legacyClaims),
        feature: "audit.export",
      });
      assert.equal(legacyRes.status, 200);
      assert.equal(legacyRes.json.entitled, true);

      const legacyRevokedRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: signClaims(privateKey, { ...legacyClaims, sub: "file-sub" }),
        feature: "audit.export",
      });
      assert.equal(legacyRevokedRes.status, 403);
      assert.equal(legacyRevokedRes.json.reason, "revoked_subject");

      // Environment list: NREA_REVOKED_JTI adds comma-separated token ids.
      const previous = process.env.NREA_REVOKED_JTI;
      process.env.NREA_REVOKED_JTI = "env-jti, other-jti";
      let envServer;
      try {
        envServer = await createServer({ rateLimit: { maxRequests: 1000, windowMs: 60_000 } });
        const envToken = envServer.issueToken({
          sub: "env-active",
          tier: "pro",
          seats: 12,
          jti: "env-jti",
        });
        const envRes = await postJson(envServer.url, "/api/entitlement", {
          licenseToken: envToken,
          feature: "pricing.engine",
        });
        assert.equal(envRes.status, 403);
        assert.equal(envRes.json.reason, "revoked_jti");
      } finally {
        if (envServer) {
          await envServer.close();
        }
        if (previous === undefined) {
          delete process.env.NREA_REVOKED_JTI;
        } else {
          process.env.NREA_REVOKED_JTI = previous;
        }
      }
    } finally {
      await server.close();
    }

    // UTF-8 BOM from Windows editors is tolerated.
    const bomFile = path.join(dir, "bom-revoked.json");
    writeFileSync(bomFile, `\uFEFF${JSON.stringify({ revokedJti: ["bom-jti"] })}`, "utf8");
    const bomServer = await createServer({
      revocationFile: bomFile,
      rateLimit: { maxRequests: 1000, windowMs: 60_000 },
    });
    try {
      const bomToken = bomServer.issueToken({ sub: "bom-user", tier: "pro", seats: 12, jti: "bom-jti" });
      const bomRes = await postJson(bomServer.url, "/api/entitlement", {
        licenseToken: bomToken,
        feature: "pricing.engine",
      });
      assert.equal(bomRes.status, 403);
      assert.equal(bomRes.json.reason, "revoked_jti");
    } finally {
      await bomServer.close();
    }

    const missingPath = path.join(dir, "missing-revocation-marker.json");
    await assert.rejects(createServer({ revocationFile: missingPath }), (error) => {
      assert.match(error.message, /revocation file could not be read/);
      assert.equal(error.message.includes("missing-revocation-marker"), false);
      return true;
    });
    const badCases = [
      ["not json", /valid JSON/],
      [JSON.stringify([1, 2]), /JSON object/],
      [JSON.stringify({ revokedJti: "abc" }), /must be an array/],
      [JSON.stringify({ revokedSubjects: [""] }), /printable/],
      [JSON.stringify({ revokedJti: ["ok"], extra: true }), /unknown field/],
    ];
    for (let caseIndex = 0; caseIndex < badCases.length; caseIndex += 1) {
      const badFile = path.join(dir, `bad-${caseIndex}.json`);
      writeFileSync(badFile, badCases[caseIndex][0], "utf8");
      await assert.rejects(createServer({ revocationFile: badFile }), (error) => {
        assert.match(error.message, badCases[caseIndex][1]);
        assert.equal(error.message.includes(dir), false);
        return true;
      });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("clock skew grace accepts tokens expired or issued within 30s and rejects beyond-skew tokens", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "nrea-skew-"));
  try {
    const { privateKey } = crypto.generateKeyPairSync("ed25519");
    const keyFile = path.join(dir, "key.pem");
    writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }).toString(), "utf8");
    const server = await createServer({ keyFile, rateLimit: { maxRequests: 1000, windowMs: 60_000 } });
    try {
      const graceExpired = server.issueToken({
        sub: "skew-expired-grace",
        tier: "pro",
        seats: 12,
        ttlSeconds: -10,
      });
      const graceRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: graceExpired,
        feature: "audit.export",
      });
      assert.equal(graceRes.status, 200);
      assert.equal(graceRes.json.entitled, true);

      const expired = server.issueToken({
        sub: "skew-expired-hard",
        tier: "pro",
        seats: 12,
        ttlSeconds: -60,
      });
      const expiredRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: expired,
        feature: "audit.export",
      });
      assert.equal(expiredRes.status, 401);
      assert.equal(expiredRes.json.reason, "token_expired");

      const now = Math.floor(Date.now() / 1000);
      const futureWithinSkew = signClaims(privateKey, {
        v: 1,
        sub: "skew-future-ok",
        tier: "pro",
        seats: 12,
        iat: now + 10,
        exp: now + 600,
        jti: "future-ok",
      });
      const futureOkRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: futureWithinSkew,
        feature: "audit.export",
      });
      assert.equal(futureOkRes.status, 200);
      assert.equal(futureOkRes.json.entitled, true);

      const futureBeyondSkew = signClaims(privateKey, {
        v: 1,
        sub: "skew-future-bad",
        tier: "pro",
        seats: 12,
        iat: now + 60,
        exp: now + 600,
        jti: "future-bad",
      });
      const futureBadRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: futureBeyondSkew,
        feature: "audit.export",
      });
      assert.equal(futureBadRes.status, 401);
      assert.equal(futureBadRes.json.reason, "token_not_yet_valid");
    } finally {
      await server.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("clock skew configuration is bounded and skew 0 disables the grace window", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "nrea-skew0-"));
  try {
    const { privateKey } = crypto.generateKeyPairSync("ed25519");
    const keyFile = path.join(dir, "key.pem");
    writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }).toString(), "utf8");
    for (const bad of [-1, 301, 1.5, "30"]) {
      await assert.rejects(createServer({ clockSkewSeconds: bad }), /clockSkewSeconds must be an integer/);
    }
    const server = await createServer({
      keyFile,
      clockSkewSeconds: 0,
      rateLimit: { maxRequests: 1000, windowMs: 60_000 },
    });
    try {
      const recentlyExpired = server.issueToken({
        sub: "skew0-expired",
        tier: "pro",
        seats: 12,
        ttlSeconds: -10,
      });
      const expiredRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: recentlyExpired,
        feature: "audit.export",
      });
      assert.equal(expiredRes.status, 401);
      assert.equal(expiredRes.json.reason, "token_expired");

      const now = Math.floor(Date.now() / 1000);
      const future = signClaims(privateKey, {
        v: 1,
        sub: "skew0-future",
        tier: "pro",
        seats: 12,
        iat: now + 10,
        exp: now + 600,
        jti: "skew0-future",
      });
      const futureRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: future,
        feature: "audit.export",
      });
      assert.equal(futureRes.status, 401);
      assert.equal(futureRes.json.reason, "token_not_yet_valid");
    } finally {
      await server.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("jti claim is validated on issue and verify, while legacy tokens without jti stay valid", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "nrea-jti-"));
  try {
    const { privateKey } = crypto.generateKeyPairSync("ed25519");
    const keyFile = path.join(dir, "key.pem");
    writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }).toString(), "utf8");
    const server = await createServer({ keyFile, rateLimit: { maxRequests: 1000, windowMs: 60_000 } });
    try {
      const custom = server.issueToken({ sub: "jti-user", tier: "pro", seats: 12, jti: "custom-jti-1" });
      const customClaims = JSON.parse(Buffer.from(custom.split(".")[1], "base64url").toString("utf8"));
      assert.equal(customClaims.jti, "custom-jti-1");
      const verified = server.verifyToken(custom);
      assert.equal(verified.valid, true);
      assert.equal(verified.claims.jti, "custom-jti-1");

      const generated = server.issueToken({ sub: "jti-gen", tier: "pro", seats: 12 });
      const generatedClaims = JSON.parse(Buffer.from(generated.split(".")[1], "base64url").toString("utf8"));
      assert.match(generatedClaims.jti, /^[0-9a-f]{32}$/);

      for (const jti of ["", "x".repeat(129), "bad\x01jti", 123, null, {}]) {
        assert.throws(
          () => server.issueToken({ tier: "pro", seats: 1, jti }),
          /jti must be a non-empty printable string/,
          JSON.stringify(jti),
        );
      }

      const now = Math.floor(Date.now() / 1000);
      const base = { v: 1, sub: "jti-signed", tier: "pro", seats: 12, iat: now, exp: now + 600 };
      for (const jti of ["", "x".repeat(129), "bad\njti", 123, null, {}]) {
        const res = await postJson(server.url, "/api/entitlement", {
          licenseToken: signClaims(privateKey, { ...base, jti }),
          feature: "audit.export",
        });
        assert.equal(res.status, 401, JSON.stringify(jti));
        assert.equal(res.json.reason, "malformed_claims", JSON.stringify(jti));
      }

      const legacy = signClaims(privateKey, base);
      const legacyRes = await postJson(server.url, "/api/entitlement", {
        licenseToken: legacy,
        feature: "audit.export",
      });
      assert.equal(legacyRes.status, 200);
      assert.equal(legacyRes.json.entitled, true);
    } finally {
      await server.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("per-license quota is enforced per subject, returns 429 with Retry-After and resets", async () => {
  const server = await createServer({
    rateLimit: { maxRequests: 1000, windowMs: 60_000 },
    licenseQuota: { windowMs: 1000, maxRequestsByTier: { starter: 2, pro: 2, enterprise: 2 } },
  });
  try {
    const tokenA = server.issueToken({ sub: "quota-user", tier: "starter", seats: 3, jti: "quota-a1" });
    const tokenA2 = server.issueToken({ sub: "quota-user", tier: "starter", seats: 3, jti: "quota-a2" });
    const tokenB = server.issueToken({ sub: "quota-other", tier: "starter", seats: 3 });

    const first = await getWithBearer(server.url, "/api/features", tokenA);
    assert.equal(first.status, 200);
    assert.equal(first.json.quota.requestsLimit, 2);
    assert.equal(first.json.quota.windowMs, 1000);
    assert.equal(first.json.quota.requestsRemaining, 1);

    const second = await getWithBearer(server.url, "/api/features", tokenA2);
    assert.equal(second.status, 200);
    assert.equal(second.json.quota.requestsRemaining, 0);

    const blocked = await getWithBearer(server.url, "/api/features", tokenA);
    assert.equal(blocked.status, 429);
    assert.equal(blocked.json.error, "license_quota_exceeded");
    assert.equal(blocked.json.limitPerWindow, 2);
    assert.equal(blocked.json.windowMs, 1000);
    const retryAfter = Number(blocked.headers.get("retry-after"));
    assert.ok(Number.isInteger(retryAfter) && retryAfter >= 1);
    assert.ok(blocked.json.retryAfterSeconds >= 1);

    const blockedEnt = await postJson(server.url, "/api/entitlement", {
      licenseToken: tokenA,
      feature: "pricing.engine",
    });
    assert.equal(blockedEnt.status, 429);
    assert.equal(blockedEnt.json.entitled, false);
    assert.equal(blockedEnt.json.error, "license_quota_exceeded");

    const other = await getWithBearer(server.url, "/api/features", tokenB);
    assert.equal(other.status, 200);

    const quoteToken = server.issueToken({ sub: "quota-quote", tier: "starter", seats: 3 });
    for (let i = 0; i < 2; i += 1) {
      const q = await postJson(server.url, "/api/quote", {
        seats: 3,
        tier: "starter",
        licenseToken: quoteToken,
      });
      assert.equal(q.status, 200, `quote ${i}`);
      assert.equal(q.json.totalCents, 14700);
    }
    const qBlocked = await postJson(server.url, "/api/quote", {
      seats: 3,
      tier: "starter",
      licenseToken: quoteToken,
    });
    assert.equal(qBlocked.status, 429);
    assert.equal(qBlocked.json.error, "license_quota_exceeded");

    await new Promise((resolve) => setTimeout(resolve, 1100));
    const afterWindow = await getWithBearer(server.url, "/api/features", tokenA);
    assert.equal(afterWindow.status, 200);
  } finally {
    await server.close();
  }
});

test("license-bound quotes enforce tier and seat limits; over-limit seat tokens are rejected", async () => {
  const server = await createServer({
    rateLimit: { maxRequests: 1000, windowMs: 60_000 },
    revokedJti: ["quote-revoked"],
  });
  try {
    const proToken = server.issueToken({ sub: "quote-pro", tier: "pro", seats: 12 });
    const okQuote = await postJson(server.url, "/api/quote", {
      seats: 12,
      tier: "pro",
      annual: true,
      loyaltyMonths: 12,
      licenseToken: proToken,
    });
    assert.equal(okQuote.status, 200);
    assert.equal(okQuote.json.totalCents, 48804);
    assert.deepEqual(okQuote.json.inputs, { seats: 12, tier: "pro", annual: true, loyaltyMonths: 12 });

    const tooManySeats = await postJson(server.url, "/api/quote", {
      seats: 13,
      tier: "pro",
      licenseToken: proToken,
    });
    assert.equal(tooManySeats.status, 403);
    assert.equal(tooManySeats.json.error, "seat_limit_exceeded");
    assert.equal(tooManySeats.json.maxSeats, 12);

    const tierMismatch = await postJson(server.url, "/api/quote", {
      seats: 12,
      tier: "enterprise",
      licenseToken: proToken,
    });
    assert.equal(tierMismatch.status, 403);
    assert.equal(tierMismatch.json.error, "tier_mismatch");

    const badToken = await postJson(server.url, "/api/quote", {
      seats: 12,
      tier: "pro",
      licenseToken: "not-a-token",
    });
    assert.equal(badToken.status, 401);
    assert.equal(badToken.json.error, "invalid_token");
    assert.equal(badToken.json.reason, "malformed_token");

    const emptyToken = await postJson(server.url, "/api/quote", {
      seats: 12,
      tier: "pro",
      licenseToken: "",
    });
    assert.equal(emptyToken.status, 400);
    assert.equal(emptyToken.json.error, "invalid_request");

    const revokedToken = server.issueToken({
      sub: "quote-revoked-sub",
      tier: "pro",
      seats: 12,
      jti: "quote-revoked",
    });
    const revokedQuote = await postJson(server.url, "/api/quote", {
      seats: 12,
      tier: "pro",
      licenseToken: revokedToken,
    });
    assert.equal(revokedQuote.status, 403);
    assert.equal(revokedQuote.json.error, "token_revoked");
    assert.equal(revokedQuote.json.reason, "revoked_jti");

    const starterToken = server.issueToken({ sub: "quote-starter", tier: "starter", seats: 3 });
    const starterOk = await postJson(server.url, "/api/quote", {
      seats: 3,
      tier: "starter",
      licenseToken: starterToken,
    });
    assert.equal(starterOk.status, 200);
    assert.equal(starterOk.json.totalCents, 14700);
    const starterTooMany = await postJson(server.url, "/api/quote", {
      seats: 4,
      tier: "starter",
      licenseToken: starterToken,
    });
    assert.equal(starterTooMany.status, 403);
    assert.equal(starterTooMany.json.error, "seat_limit_exceeded");
    assert.equal(starterTooMany.json.maxSeats, 3);

    const overLimitToken = server.issueToken({ sub: "quote-over-limit", tier: "pro", seats: 30 });
    const overFeatures = await getWithBearer(server.url, "/api/features", overLimitToken);
    assert.equal(overFeatures.status, 403);
    assert.equal(overFeatures.json.error, "seat_limit_exceeded");
    assert.equal(overFeatures.json.maxSeats, 25);
    const overQuote = await postJson(server.url, "/api/quote", {
      seats: 30,
      tier: "pro",
      licenseToken: overLimitToken,
    });
    assert.equal(overQuote.status, 403);
    assert.equal(overQuote.json.error, "seat_limit_exceeded");
  } finally {
    await server.close();
  }
});

test("responses carry request IDs and security headers; oversized Content-Length is rejected early", async () => {
  const first = await getJson(demo.url, "/health");
  const generated = first.headers.get("x-request-id");
  assert.match(generated, /^[0-9a-f-]{36}$/);
  assert.equal(first.headers.get("cache-control"), "no-store");
  assert.equal(first.headers.get("x-content-type-options"), "nosniff");
  assert.equal(first.headers.get("referrer-policy"), "no-referrer");
  assert.equal(first.headers.get("content-type"), "application/json; charset=utf-8");

  const second = await getJson(demo.url, "/health");
  assert.notEqual(second.headers.get("x-request-id"), generated);

  const echoed = await request(demo.url, "/health", {
    method: "GET",
    headers: { "x-request-id": "req-123.abc_XYZ" },
  });
  assert.equal(echoed.headers.get("x-request-id"), "req-123.abc_XYZ");

  const replaced = await request(demo.url, "/health", {
    method: "GET",
    headers: { "x-request-id": "bad id with spaces!!" },
  });
  const replacement = replaced.headers.get("x-request-id");
  assert.notEqual(replacement, "bad id with spaces!!");
  assert.match(replacement, /^[A-Za-z0-9._-]{1,64}$/);

  const raw = await rawHttp(
    demo.port,
    "POST /api/quote HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n{}",
  );
  assert.match(raw, /^HTTP\/1\.1 413 /);
  assert.match(raw, /"error":"payload_too_large"/);
  assert.match(raw, /x-request-id:/i);
});

test("JSON body nesting is bounded to 8 levels", async () => {
  function nestedBody(nestedObjects) {
    const body = { seats: 12, tier: "pro", annual: true, loyaltyMonths: 12 };
    let node = body;
    for (let i = 0; i < nestedObjects; i += 1) {
      node.extra = {};
      node = node.extra;
    }
    return body;
  }
  const ok = await postJson(demo.url, "/api/quote", nestedBody(7));
  assert.equal(ok.status, 200);
  assert.equal(ok.json.totalCents, 48804);

  const tooDeep = await postJson(demo.url, "/api/quote", nestedBody(8));
  assert.equal(tooDeep.status, 400);
  assert.equal(tooDeep.json.error, "json_too_deep");
});

test("server rejects non-loopback hosts and startup errors do not leak file paths", async () => {
  for (const host of ["0.0.0.0", "::", "192.168.1.10", "localhost"]) {
    await assert.rejects(createServer({ host }), /loopback/);
  }
  const dir = mkdtempSync(path.join(tmpdir(), "nrea-path-"));
  try {
    const missingKey = path.join(dir, "secret-key-marker.pem");
    await assert.rejects(createServer({ keyFile: missingKey }), (error) => {
      assert.match(error.message, /key file could not be read/);
      assert.equal(error.message.includes("secret-key-marker"), false);
      assert.equal(error.message.includes(dir), false);
      return true;
    });
    const badKey = path.join(dir, "bad-key-marker.pem");
    writeFileSync(badKey, "not a key", "utf8");
    await assert.rejects(createServer({ keyFile: badKey }), (error) => {
      assert.match(error.message, /not a valid PKCS8 PEM key/);
      assert.equal(error.message.includes("bad-key-marker"), false);
      assert.equal(error.message.includes(dir), false);
      return true;
    });
    const missingRevocation = path.join(dir, "missing-revocation-marker.json");
    await assert.rejects(createServer({ revocationFile: missingRevocation }), (error) => {
      assert.match(error.message, /revocation file could not be read/);
      assert.equal(error.message.includes("missing-revocation-marker"), false);
      return true;
    });
    const health = await getJson(demo.url, "/health");
    assert.equal(health.text.includes("BEGIN PRIVATE KEY"), false);
    assert.equal(health.text.includes(dir), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("thin client features command uses server responses and surfaces revoked/seat errors", async () => {
  const server = await createServer({
    rateLimit: { maxRequests: 1000, windowMs: 60_000 },
    revokedSubjects: ["client-revoked"],
  });
  try {
    const token = server.issueToken({ sub: "client-features", tier: "pro", seats: 12 });
    const featuresRun = await runClient(["features", "--base", server.url, "--token", token]);
    assert.equal(featuresRun.code, 0, featuresRun.stderr);
    const features = JSON.parse(featuresRun.stdout);
    assert.equal(features.tier, "pro");
    assert.equal(features.features["pricing.engine"], true);
    assert.equal(features.features["audit.export"], true);
    assert.equal(features.features["sso.saml"], false);
    assert.equal(features.quota.seats, 12);
    assert.equal(features.quota.maxSeats, 25);
    assert.equal(features.quota.requestsLimit, 30);
    assert.equal(features.quota.requestsRemaining, 29);

    const revokedToken = server.issueToken({ sub: "client-revoked", tier: "pro", seats: 12 });
    const revokedFeatures = await runClient(["features", "--base", server.url, "--token", revokedToken]);
    assert.equal(revokedFeatures.code, 2);
    const revokedFeaturesBody = JSON.parse(revokedFeatures.stdout);
    assert.equal(revokedFeaturesBody.error, "token_revoked");
    assert.equal(revokedFeaturesBody.reason, "revoked_subject");

    const revokedCheck = await runClient([
      "check",
      "--base",
      server.url,
      "--token",
      revokedToken,
      "--feature",
      "audit.export",
    ]);
    assert.equal(revokedCheck.code, 2);
    const revokedCheckBody = JSON.parse(revokedCheck.stdout);
    assert.equal(revokedCheckBody.entitled, false);
    assert.equal(revokedCheckBody.error, "token_revoked");

    const seatQuote = await runClient([
      "quote",
      "--base",
      server.url,
      "--seats",
      "13",
      "--tier",
      "pro",
      "--token",
      token,
    ]);
    assert.equal(seatQuote.code, 2);
    assert.equal(JSON.parse(seatQuote.stdout).error, "seat_limit_exceeded");

    const licensedQuote = await runClient([
      "quote",
      "--base",
      server.url,
      "--seats",
      "12",
      "--tier",
      "pro",
      "--annual",
      "--loyalty-months",
      "12",
      "--token",
      token,
    ]);
    assert.equal(licensedQuote.code, 0, licensedQuote.stderr);
    assert.equal(JSON.parse(licensedQuote.stdout).totalCents, 48804);
  } finally {
    await server.close();
  }
});

test("CLI argument parsing handles port, help and revocation file options", () => {
  assert.deepEqual(parseCliArgs(["--port", "8787", "--revoked-jti-file", "revoked.json"], {}), {
    help: false,
    port: 8787,
    revocationFile: "revoked.json",
  });
  assert.deepEqual(
    parseCliArgs([], { NREA_DEMO_PORT: "9001", NREA_DEMO_REVOCATION_FILE: "env-revoked.json" }),
    { help: false, port: 9001, revocationFile: "env-revoked.json" },
  );
  assert.equal(parseCliArgs(["--help"], {}).help, true);
  assert.throws(() => parseCliArgs(["--revoked-jti-file"], {}), /requires a value/);
  assert.throws(() => parseCliArgs(["--port", "70000"], {}), /Port must be an integer/);
  assert.throws(() => parseCliArgs(["--unknown"], {}), /Unknown argument/);
});
