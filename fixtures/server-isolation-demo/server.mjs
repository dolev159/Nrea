// Server-isolation reference demo for NREA (Node 24 stdlib only, no npm deps).
// All data and rules here are synthetic demo values, not a real product.
//
// Trust boundary: the authoritative pricing rule, the plan/feature rank tables,
// tier limits and the Ed25519 signing key live in this server process only. The
// thin client in ./client/ receives quotes and signed tokens over HTTP; it never
// receives these rules or keys.

import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

export const SERVICE_NAME = "server-isolation-demo";
export const DEFAULT_HOST = "127.0.0.1";
export const MAX_BODY_BYTES = 16 * 1024;
export const MAX_JSON_DEPTH = 8;
export const DEFAULT_RATE_LIMIT = Object.freeze({ maxRequests: 30, windowMs: 60_000 });
export const DEFAULT_CLOCK_SKEW_SECONDS = 30;
export const MAX_CLOCK_SKEW_SECONDS = 300;
export const MAX_REVOCATION_ENTRIES = 10_000;
export const TIERS = Object.freeze(["starter", "pro", "enterprise"]);

// Server-side synthetic per-tier limits (never shipped to the client).
export const TIER_LIMITS = Object.freeze({
  starter: Object.freeze({ maxSeats: 5, requestsPerMinute: 10 }),
  pro: Object.freeze({ maxSeats: 25, requestsPerMinute: 30 }),
  enterprise: Object.freeze({ maxSeats: 100_000, requestsPerMinute: 120 }),
});

const TOKEN_PREFIX = "nrea-demo-v1";
const CONTROL_CHARS = /[\x00-\x1f\x7f]/;
const REQUEST_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1"]);

function isPrintableBoundedString(value, maxLength = 128) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= maxLength &&
    !CONTROL_CHARS.test(value)
  );
}

// ---------------------------------------------------------------------------
// Server-side synthetic pricing rule (same rule as fixtures/dotnet-demo):
//   subtotal = seats * 4900 cents
//   volume discount: 15% at 25+ seats, 8% at 10+ seats, else 0
//   loyalty bonus: 4% when loyaltyMonths >= 12, annual bonus: 5% when annual
//   total discount capped at 22%, rounded half away from zero (integer cents)
// ---------------------------------------------------------------------------
const BaseSeatPriceCents = 4900;
const VolumeTierTwoThreshold = 10;
const VolumeTierThreeThreshold = 25;
const VolumeTierTwoBps = 800;
const VolumeTierThreeBps = 1500;
const LoyaltyBonusBps = 400;
const LoyaltyMinMonths = 12;
const AnnualBonusBps = 500;
const MaxDiscountBps = 2200;

export function computeQuote({ seats, tier, annual, loyaltyMonths }) {
  const subtotalCents = seats * BaseSeatPriceCents;
  let rateBps = 0;
  if (seats >= VolumeTierThreeThreshold) {
    rateBps = VolumeTierThreeBps;
  } else if (seats >= VolumeTierTwoThreshold) {
    rateBps = VolumeTierTwoBps;
  }
  const loyaltyApplied = loyaltyMonths >= LoyaltyMinMonths;
  if (loyaltyApplied) {
    rateBps += LoyaltyBonusBps;
  }
  if (annual) {
    rateBps += AnnualBonusBps;
  }
  rateBps = Math.min(rateBps, MaxDiscountBps);
  // Integer cents, rounded half away from zero (positive values only).
  const discountCents = Math.floor((subtotalCents * rateBps + 5000) / 10000);
  const totalCents = subtotalCents - discountCents;
  return {
    subtotalCents,
    discountRateBps: rateBps,
    discountCents,
    totalCents,
    loyaltyApplied,
    currency: "USD",
    inputs: { seats, tier, annual, loyaltyMonths },
  };
}

// ---------------------------------------------------------------------------
// Server-side entitlement rank tables (never shipped to the client).
// Same synthetic mapping as fixtures/dotnet-demo.
// ---------------------------------------------------------------------------
const PlanRanks = new Map([
  ["starter", 0],
  ["pro", 1],
  ["enterprise", 2],
]);

const FeatureRanks = new Map([
  ["pricing.engine", 0],
  ["audit.export", 1],
  ["sso.saml", 2],
  ["custom.contracts", 2],
]);

function hasFeature(tier, feature) {
  const planRank = PlanRanks.get(tier);
  const featureRank = FeatureRanks.get(feature);
  return Number.isInteger(planRank) && Number.isInteger(featureRank) && planRank >= featureRank;
}

// ---------------------------------------------------------------------------
// Ed25519 license token authority. Keypair is generated in memory at startup,
// or loaded from a PKCS8 PEM file when options.keyFile / NREA_DEMO_KEY_FILE is
// set. The private key never leaves the server process and file errors never
// echo paths or key material.
// ---------------------------------------------------------------------------
function loadPrivateKey(keyFile) {
  let pem;
  try {
    pem = fs.readFileSync(keyFile, "utf8").replace(/^\uFEFF/, "");
  } catch {
    throw new Error("key file could not be read");
  }
  let privateKey;
  try {
    privateKey = crypto.createPrivateKey(pem);
  } catch {
    throw new Error("key file is not a valid PKCS8 PEM key");
  }
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error("key file must contain an Ed25519 key");
  }
  return { privateKey, publicKey: crypto.createPublicKey(privateKey) };
}

function createLicenseAuthority({
  keyFile,
  clockSkewSeconds = DEFAULT_CLOCK_SKEW_SECONDS,
  nowSeconds = () => Math.floor(Date.now() / 1000),
} = {}) {
  if (
    !Number.isInteger(clockSkewSeconds) ||
    clockSkewSeconds < 0 ||
    clockSkewSeconds > MAX_CLOCK_SKEW_SECONDS
  ) {
    throw new Error(`clockSkewSeconds must be an integer between 0 and ${MAX_CLOCK_SKEW_SECONDS}`);
  }
  let privateKey;
  let publicKey;
  if (keyFile) {
    ({ privateKey, publicKey } = loadPrivateKey(keyFile));
  } else {
    ({ privateKey, publicKey } = crypto.generateKeyPairSync("ed25519"));
  }
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();

  function issueToken({ sub = "demo-user", tier, seats = 1, ttlSeconds = 3600, jti } = {}) {
    if (typeof tier !== "string" || !TIERS.includes(tier)) {
      throw new Error(`invalid tier: ${String(tier)}`);
    }
    if (!isPrintableBoundedString(sub, 128)) {
      throw new Error("sub must be a non-empty printable string up to 128 chars");
    }
    if (!Number.isInteger(seats) || seats < 1 || seats > 100000) {
      throw new Error("seats must be a positive integer");
    }
    if (!Number.isFinite(ttlSeconds) || ttlSeconds < -86400 || ttlSeconds > 86400) {
      throw new Error("ttlSeconds must be between -86400 and 86400");
    }
    let tokenId = jti;
    if (tokenId === undefined) {
      tokenId = crypto.randomBytes(16).toString("hex");
    } else if (!isPrintableBoundedString(tokenId, 128)) {
      throw new Error("jti must be a non-empty printable string up to 128 chars");
    }
    const iat = Math.floor(nowSeconds());
    const claims = { v: 1, sub, tier, seats, iat, exp: iat + Math.floor(ttlSeconds), jti: tokenId };
    const payloadPart = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
    const signingInput = `${TOKEN_PREFIX}.${payloadPart}`;
    const signature = crypto.sign(null, Buffer.from(signingInput, "utf8"), privateKey).toString("base64url");
    return `${signingInput}.${signature}`;
  }

  function verifyToken(token) {
    if (typeof token !== "string" || token.length === 0 || token.length > 4096) {
      return { valid: false, reason: "malformed_token" };
    }
    const parts = token.split(".");
    if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX || parts[1].length === 0 || parts[2].length === 0) {
      return { valid: false, reason: "malformed_token" };
    }
    const signingInput = `${parts[0]}.${parts[1]}`;
    let signatureOk = false;
    try {
      const signature = Buffer.from(parts[2], "base64url");
      signatureOk = signature.length > 0 && crypto.verify(null, Buffer.from(signingInput, "utf8"), publicKey, signature);
    } catch {
      signatureOk = false;
    }
    if (!signatureOk) {
      return { valid: false, reason: "invalid_signature" };
    }
    let claims;
    try {
      claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    } catch {
      return { valid: false, reason: "malformed_claims" };
    }
    if (
      !claims ||
      typeof claims !== "object" ||
      Array.isArray(claims) ||
      claims.v !== 1 ||
      !isPrintableBoundedString(claims.sub, 128) ||
      typeof claims.tier !== "string" ||
      !TIERS.includes(claims.tier) ||
      !Number.isInteger(claims.seats) ||
      claims.seats < 1 ||
      claims.seats > 100000 ||
      !Number.isInteger(claims.iat) ||
      !Number.isInteger(claims.exp) ||
      claims.exp - claims.iat > 86400 ||
      claims.exp - claims.iat < -86400 ||
      // jti is optional for backward compatibility with legacy tokens, but if
      // present it must be a bounded printable string.
      (claims.jti !== undefined && !isPrintableBoundedString(claims.jti, 128))
    ) {
      return { valid: false, reason: "malformed_claims" };
    }
    const current = Math.floor(nowSeconds());
    if (claims.iat > current + clockSkewSeconds) {
      return { valid: false, reason: "token_not_yet_valid" };
    }
    if (claims.exp <= current - clockSkewSeconds) {
      return { valid: false, reason: "token_expired" };
    }
    return { valid: true, claims };
  }

  return { publicKeyPem, issueToken, verifyToken, clockSkewSeconds };
}

// ---------------------------------------------------------------------------
// Revocation list: revoked token IDs (jti) and/or subjects. Loaded from an
// optional JSON file and/or environment/options; entries are validated and
// never echoed in error messages.
// ---------------------------------------------------------------------------
function toRevocationSet(values, label) {
  if (values === undefined || values === null) {
    return new Set();
  }
  const list = values instanceof Set ? [...values] : Array.isArray(values) ? values : null;
  if (!list) {
    throw new Error(`${label} must be an array of strings`);
  }
  if (list.length > MAX_REVOCATION_ENTRIES) {
    throw new Error(`${label} exceeds ${MAX_REVOCATION_ENTRIES} entries`);
  }
  const set = new Set();
  for (const value of list) {
    if (!isPrintableBoundedString(value, 128)) {
      throw new Error(`${label} entries must be non-empty printable strings up to 128 chars`);
    }
    set.add(value);
  }
  return set;
}

function parseListEnv(raw) {
  if (typeof raw !== "string" || raw.trim() === "") {
    return [];
  }
  return raw
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function readRevocationFile(file) {
  let raw;
  try {
    raw = fs.readFileSync(file, "utf8").replace(/^\uFEFF/, "");
  } catch {
    throw new Error("revocation file could not be read");
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("revocation file must contain valid JSON");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("revocation file must contain a JSON object");
  }
  const allowed = new Set(["revokedJti", "revokedSubjects"]);
  for (const key of Object.keys(parsed)) {
    if (!allowed.has(key)) {
      throw new Error("revocation file has an unknown field");
    }
  }
  const revokedJti = parsed.revokedJti ?? [];
  const revokedSubjects = parsed.revokedSubjects ?? [];
  if (!Array.isArray(revokedJti)) {
    throw new Error("revocation file revokedJti must be an array");
  }
  if (!Array.isArray(revokedSubjects)) {
    throw new Error("revocation file revokedSubjects must be an array");
  }
  return { revokedJti, revokedSubjects };
}

function createRevocationList({
  revocationFile = null,
  revokedJti = [],
  revokedSubjects = [],
  env = process.env,
} = {}) {
  const fromFile = revocationFile ? readRevocationFile(revocationFile) : { revokedJti: [], revokedSubjects: [] };
  const jtiSet = toRevocationSet(
    [
      ...fromFile.revokedJti,
      ...parseListEnv(env.NREA_REVOKED_JTI),
      ...(revokedJti instanceof Set ? [...revokedJti] : Array.isArray(revokedJti) ? revokedJti : [revokedJti]),
    ],
    "revokedJti",
  );
  const subjectSet = toRevocationSet(
    [
      ...fromFile.revokedSubjects,
      ...parseListEnv(env.NREA_REVOKED_SUBJECTS),
      ...(revokedSubjects instanceof Set
        ? [...revokedSubjects]
        : Array.isArray(revokedSubjects)
          ? revokedSubjects
          : [revokedSubjects]),
    ],
    "revokedSubjects",
  );
  return {
    enabled: jtiSet.size > 0 || subjectSet.size > 0,
    isRevoked(claims) {
      if (typeof claims.jti === "string" && jtiSet.has(claims.jti)) {
        return "revoked_jti";
      }
      if (subjectSet.has(claims.sub)) {
        return "revoked_subject";
      }
      return null;
    },
  };
}

// ---------------------------------------------------------------------------
// In-memory sliding-window limiter (single process demo only). Used both for
// per-IP rate limiting and per-license request quotas; bounded key count.
// ---------------------------------------------------------------------------
function createSlidingWindowLimiter({ windowMs, maxKeys = 5000 }) {
  const hits = new Map();
  return {
    check(key, maxRequests, now = Date.now()) {
      const cutoff = now - windowMs;
      let list = hits.get(key);
      if (!list) {
        list = [];
        hits.set(key, list);
      }
      while (list.length > 0 && list[0] <= cutoff) {
        list.shift();
      }
      if (list.length >= maxRequests) {
        const retryAfterSeconds = Math.max(1, Math.ceil((list[0] + windowMs - now) / 1000));
        return { allowed: false, retryAfterSeconds, remaining: 0 };
      }
      list.push(now);
      if (hits.size > 1000) {
        for (const [hitKey, timestamps] of hits) {
          if (timestamps.length === 0 || timestamps[timestamps.length - 1] <= cutoff) {
            hits.delete(hitKey);
          }
        }
        // Hard cap on tracked keys to bound memory under address-spoofing floods.
        if (hits.size > maxKeys) {
          const oldest = hits.keys().next().value;
          if (oldest !== undefined) hits.delete(oldest);
        }
      }
      return { allowed: true, remaining: Math.max(0, maxRequests - list.length) };
    },
  };
}

function resolveLicenseQuota(options = {}) {
  const windowMs = options.windowMs ?? 60_000;
  if (!Number.isInteger(windowMs) || windowMs < 50 || windowMs > 3_600_000) {
    throw new Error("licenseQuota.windowMs must be an integer between 50 and 3600000");
  }
  const overrides = options.maxRequestsByTier ?? {};
  if (overrides === null || typeof overrides !== "object" || Array.isArray(overrides)) {
    throw new Error("licenseQuota.maxRequestsByTier must be an object");
  }
  for (const key of Object.keys(overrides)) {
    if (!TIERS.includes(key)) {
      throw new Error("licenseQuota.maxRequestsByTier has an unknown tier");
    }
  }
  const maxRequestsByTier = {};
  for (const tier of TIERS) {
    const value = overrides[tier] ?? TIER_LIMITS[tier].requestsPerMinute;
    if (!Number.isInteger(value) || value < 1 || value > 100000) {
      throw new Error(`licenseQuota.maxRequestsByTier.${tier} must be an integer between 1 and 100000`);
    }
    maxRequestsByTier[tier] = value;
  }
  return { windowMs, maxRequestsByTier: Object.freeze(maxRequestsByTier) };
}

function normalizeIp(remoteAddress) {
  if (!remoteAddress) {
    return "unknown";
  }
  return remoteAddress.startsWith("::ffff:") ? remoteAddress.slice(7) : remoteAddress;
}

// ---------------------------------------------------------------------------
// HTTP helpers and validation
// ---------------------------------------------------------------------------
class HttpError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function resolveRequestId(req) {
  const incoming = req.headers["x-request-id"];
  if (typeof incoming === "string" && REQUEST_ID_PATTERN.test(incoming)) {
    return incoming;
  }
  return crypto.randomUUID();
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.writableEnded) {
    return;
  }
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    ...extraHeaders,
  });
  res.end(body);
}

function exceedsJsonDepth(root, maxDepth) {
  const stack = [[root, 1]];
  while (stack.length > 0) {
    const [node, depth] = stack.pop();
    if (node === null || typeof node !== "object") {
      continue;
    }
    if (depth > maxDepth) {
      return true;
    }
    const children = Array.isArray(node) ? node : Object.values(node);
    for (const child of children) {
      if (child !== null && typeof child === "object") {
        stack.push([child, depth + 1]);
      }
    }
  }
  return false;
}

function readJsonBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const mediaType = String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
    if (mediaType !== "application/json") {
      req.resume();
      reject(new HttpError(415, "unsupported_media_type", "Content-Type must be application/json"));
      return;
    }

    const header = req.headers["content-length"];
    if (header !== undefined) {
      const raw = typeof header === "string" ? header.trim() : "";
      if (!/^\d{1,16}$/.test(raw)) {
        req.resume();
        reject(new HttpError(400, "invalid_content_length", "Content-Length must be a non-negative integer"));
        return;
      }
      const declared = Number(raw);
      if (!Number.isSafeInteger(declared) || declared < 0) {
        req.resume();
        reject(new HttpError(400, "invalid_content_length", "Content-Length must be a non-negative integer"));
        return;
      }
      if (declared > maxBytes) {
        req.resume();
        reject(new HttpError(413, "payload_too_large", `Request body exceeds ${maxBytes} bytes`));
        return;
      }
    }

    const chunks = [];
    let size = 0;
    let settled = false;

    req.on("data", (chunk) => {
      if (settled) {
        return;
      }
      size += chunk.length;
      if (size > maxBytes) {
        settled = true;
        chunks.length = 0;
        req.resume();
        reject(new HttpError(413, "payload_too_large", `Request body exceeds ${maxBytes} bytes`));
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (settled) {
        return;
      }
      settled = true;
      if (size === 0) {
        reject(new HttpError(400, "empty_body", "Request body is required"));
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        reject(new HttpError(400, "invalid_json", "Request body must be valid JSON"));
        return;
      }
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        reject(new HttpError(400, "invalid_json_object", "Request body must be a JSON object"));
        return;
      }
      if (exceedsJsonDepth(parsed, MAX_JSON_DEPTH)) {
        reject(new HttpError(400, "json_too_deep", `JSON nesting exceeds ${MAX_JSON_DEPTH} levels`));
        return;
      }
      resolve(parsed);
    });

    req.on("error", () => {
      if (settled) {
        return;
      }
      settled = true;
      reject(new HttpError(400, "request_stream_error", "Request stream failed"));
    });
  });
}

function validateQuoteInput(body) {
  const errors = [];
  const { seats, tier, annual, loyaltyMonths, licenseToken } = body;
  if (!Number.isInteger(seats) || seats < 1 || seats > 10000) {
    errors.push("seats must be an integer between 1 and 10000");
  }
  if (typeof tier !== "string" || !TIERS.includes(tier)) {
    errors.push("tier must be one of starter, pro, enterprise");
  }
  if (annual !== undefined && typeof annual !== "boolean") {
    errors.push("annual must be a boolean when provided");
  }
  if (
    loyaltyMonths !== undefined &&
    (!Number.isInteger(loyaltyMonths) || loyaltyMonths < 0 || loyaltyMonths > 600)
  ) {
    errors.push("loyaltyMonths must be an integer between 0 and 600 when provided");
  }
  if (
    licenseToken !== undefined &&
    (typeof licenseToken !== "string" || licenseToken.length === 0 || licenseToken.length > 4096)
  ) {
    errors.push("licenseToken must be a non-empty string up to 4096 characters when provided");
  }
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return {
    ok: true,
    value: {
      seats,
      tier,
      annual: annual === true,
      loyaltyMonths: loyaltyMonths === undefined ? 0 : loyaltyMonths,
      licenseToken,
    },
  };
}

function validateAccessInput(body) {
  const errors = [];
  const { licenseToken, feature } = body;
  if (typeof licenseToken !== "string" || licenseToken.length === 0 || licenseToken.length > 4096) {
    errors.push("licenseToken must be a non-empty string up to 4096 characters");
  }
  if (typeof feature !== "string" || feature.length === 0 || feature.length > 128) {
    errors.push("feature must be a non-empty string up to 128 characters");
  }
  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, value: { licenseToken, feature } };
}

// ---------------------------------------------------------------------------
// Server factory
// ---------------------------------------------------------------------------
export async function createServer(options = {}) {
  const host = options.host ?? DEFAULT_HOST;
  if (typeof host !== "string" || !LOOPBACK_HOSTS.has(host)) {
    throw new Error("server must bind to a loopback address (127.0.0.1 or ::1)");
  }
  const port = options.port ?? 0;
  const maxBodyBytes = options.maxBodyBytes ?? MAX_BODY_BYTES;
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1 || maxBodyBytes > MAX_BODY_BYTES) {
    throw new Error(`maxBodyBytes must be an integer between 1 and ${MAX_BODY_BYTES}`);
  }
  const rateLimitMax = options.rateLimit?.maxRequests ?? DEFAULT_RATE_LIMIT.maxRequests;
  const rateLimitWindowMs = options.rateLimit?.windowMs ?? DEFAULT_RATE_LIMIT.windowMs;
  if (!Number.isInteger(rateLimitMax) || rateLimitMax < 1 || rateLimitMax > 100000) {
    throw new Error("rateLimit.maxRequests must be an integer between 1 and 100000");
  }
  if (!Number.isInteger(rateLimitWindowMs) || rateLimitWindowMs < 50 || rateLimitWindowMs > 3_600_000) {
    throw new Error("rateLimit.windowMs must be an integer between 50 and 3600000");
  }
  const clockSkewSeconds = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  const keyFile = options.keyFile ?? process.env.NREA_DEMO_KEY_FILE ?? null;
  const revocationFile =
    options.revocationFile ??
    process.env.NREA_DEMO_REVOCATION_FILE ??
    process.env.NREA_REVOKED_JTI_FILE ??
    null;
  const revocation = createRevocationList({
    revocationFile,
    revokedJti: options.revokedJti,
    revokedSubjects: options.revokedSubjects,
  });
  const authority = createLicenseAuthority({ keyFile, clockSkewSeconds });
  const quotaConfig = resolveLicenseQuota(options.licenseQuota);
  const ipLimiter = createSlidingWindowLimiter({ windowMs: rateLimitWindowMs });
  const licenseQuotaLimiter = createSlidingWindowLimiter({ windowMs: quotaConfig.windowMs });
  const endpoints = { quote: "/api/quote", access: "/api/entitlement", features: "/api/features" };

  function verifyAndAuthorize(token) {
    const verified = authority.verifyToken(token);
    if (!verified.valid) {
      return { ok: false, status: 401, body: { error: "invalid_token", reason: verified.reason } };
    }
    const claims = verified.claims;
    const revokedReason = revocation.isRevoked(claims);
    if (revokedReason) {
      return {
        ok: false,
        status: 403,
        body: { error: "token_revoked", reason: revokedReason, message: "License token has been revoked." },
      };
    }
    const tierLimit = TIER_LIMITS[claims.tier];
    if (claims.seats > tierLimit.maxSeats) {
      return {
        ok: false,
        status: 403,
        body: {
          error: "seat_limit_exceeded",
          message: `License seats exceed the ${claims.tier} tier limit.`,
          maxSeats: tierLimit.maxSeats,
        },
      };
    }
    return { ok: true, claims, tierLimit };
  }

  function consumeLicenseQuota(claims) {
    const maxRequests = quotaConfig.maxRequestsByTier[claims.tier];
    // Keyed by subject so re-issuing a token does not reset the license quota.
    const result = licenseQuotaLimiter.check(`sub:${claims.sub}`, maxRequests);
    if (!result.allowed) {
      return {
        ok: false,
        status: 429,
        body: {
          error: "license_quota_exceeded",
          message: "License request quota exceeded; retry later.",
          retryAfterSeconds: result.retryAfterSeconds,
          limitPerWindow: maxRequests,
          windowMs: quotaConfig.windowMs,
        },
        headers: { "retry-after": String(result.retryAfterSeconds) },
      };
    }
    return { ok: true, remaining: result.remaining, limit: maxRequests };
  }

  async function handle(req, res) {
    const requestId = resolveRequestId(req);
    const respond = (status, payload, headers = {}) =>
      sendJson(res, status, payload, { "x-request-id": requestId, ...headers });
    try {
      const limit = ipLimiter.check(normalizeIp(req.socket.remoteAddress), rateLimitMax);
      if (!limit.allowed) {
        req.resume();
        respond(
          429,
          {
            error: "rate_limited",
            message: "Too many requests; retry later.",
            retryAfterSeconds: limit.retryAfterSeconds,
            limitPerMinute: rateLimitMax,
          },
          { "retry-after": String(limit.retryAfterSeconds) },
        );
        return;
      }

      let url;
      try {
        url = new URL(req.url ?? "/", "http://127.0.0.1");
      } catch {
        throw new HttpError(400, "invalid_url", "Request URL is invalid");
      }
      const pathname = url.pathname;
      const method = req.method ?? "GET";

      if (pathname === "/health") {
        if (method !== "GET") {
          req.resume();
          respond(405, { error: "method_not_allowed", message: "Use GET /health" }, { allow: "GET" });
          return;
        }
        respond(200, {
          status: "ok",
          service: SERVICE_NAME,
          endpoints,
          token: {
            algorithm: "Ed25519",
            format: "nrea-demo-v1.<base64url-claims>.<base64url-signature>",
            publicKeyPem: authority.publicKeyPem,
            clockSkewSeconds,
          },
          revocation: { enabled: revocation.enabled },
          limits: {
            maxBodyBytes,
            maxJsonDepth: MAX_JSON_DEPTH,
            rateLimitPerMinute: rateLimitMax,
            licenseQuotaWindowMs: quotaConfig.windowMs,
          },
        });
        return;
      }

      if (pathname === endpoints.quote) {
        if (method !== "POST") {
          req.resume();
          respond(405, { error: "method_not_allowed", message: "Use POST /api/quote" }, { allow: "POST" });
          return;
        }
        const body = await readJsonBody(req, maxBodyBytes);
        const validation = validateQuoteInput(body);
        if (!validation.ok) {
          throw new HttpError(400, "invalid_request", "Quote request is invalid", validation.errors);
        }
        if (validation.value.licenseToken !== undefined) {
          const auth = verifyAndAuthorize(validation.value.licenseToken);
          if (!auth.ok) {
            respond(auth.status, auth.body);
            return;
          }
          if (validation.value.tier !== auth.claims.tier) {
            respond(403, {
              error: "tier_mismatch",
              message: "Quote tier must match the license tier.",
            });
            return;
          }
          if (validation.value.seats > auth.claims.seats) {
            respond(403, {
              error: "seat_limit_exceeded",
              message: "Requested seats exceed the licensed seat count.",
              maxSeats: auth.claims.seats,
            });
            return;
          }
          const quota = consumeLicenseQuota(auth.claims);
          if (!quota.ok) {
            respond(quota.status, quota.body, quota.headers);
            return;
          }
        }
        respond(200, computeQuote(validation.value));
        return;
      }

      if (pathname === endpoints.access) {
        if (method !== "POST") {
          req.resume();
          respond(
            405,
            { error: "method_not_allowed", message: "Use POST /api/entitlement" },
            { allow: "POST" },
          );
          return;
        }
        const body = await readJsonBody(req, maxBodyBytes);
        const validation = validateAccessInput(body);
        if (!validation.ok) {
          throw new HttpError(400, "invalid_request", "Access request is invalid", validation.errors);
        }
        const auth = verifyAndAuthorize(validation.value.licenseToken);
        if (!auth.ok) {
          respond(auth.status, { entitled: false, ...auth.body });
          return;
        }
        const quota = consumeLicenseQuota(auth.claims);
        if (!quota.ok) {
          respond(quota.status, { entitled: false, ...quota.body }, quota.headers);
          return;
        }
        const feature = validation.value.feature;
        respond(200, {
          entitled: hasFeature(auth.claims.tier, feature),
          tier: auth.claims.tier,
          feature,
        });
        return;
      }

      if (pathname === endpoints.features) {
        if (method !== "GET") {
          req.resume();
          respond(
            405,
            { error: "method_not_allowed", message: "Use GET /api/features" },
            { allow: "GET" },
          );
          return;
        }
        const header = req.headers.authorization;
        let token = null;
        if (typeof header === "string") {
          const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
          if (match) {
            token = match[1];
          }
        }
        if (!token) {
          const reason =
            typeof header === "string" && header.trim().length > 0
              ? "malformed_authorization"
              : "missing_token";
          respond(401, {
            error: "invalid_token",
            reason,
            message: "Authorization: Bearer <licenseToken> is required",
          });
          return;
        }
        const auth = verifyAndAuthorize(token);
        if (!auth.ok) {
          respond(auth.status, auth.body);
          return;
        }
        const quota = consumeLicenseQuota(auth.claims);
        if (!quota.ok) {
          respond(quota.status, quota.body, quota.headers);
          return;
        }
        const features = {};
        for (const feature of FeatureRanks.keys()) {
          features[feature] = hasFeature(auth.claims.tier, feature);
        }
        respond(200, {
          tier: auth.claims.tier,
          subject: auth.claims.sub,
          features,
          quota: {
            seats: auth.claims.seats,
            maxSeats: auth.tierLimit.maxSeats,
            requestsLimit: quota.limit,
            windowMs: quotaConfig.windowMs,
            requestsRemaining: quota.remaining,
          },
        });
        return;
      }

      req.resume();
      respond(404, { error: "not_found", message: "Unknown route" });
    } catch (error) {
      if (res.writableEnded) {
        return;
      }
      if (error instanceof HttpError) {
        const payload = { error: error.code, message: error.message };
        if (error.details) {
          payload.details = error.details;
        }
        respond(error.status, payload);
      } else {
        respond(500, { error: "internal_error", message: "Unexpected server error" });
      }
    }
  }

  const server = http.createServer((req, res) => {
    void handle(req, res);
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;

  await new Promise((resolve, reject) => {
    const onError = (error) => {
      server.off("listening", onListening);
      reject(error);
    };
    const onListening = () => {
      server.off("error", onError);
      resolve();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, host);
  });

  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("server did not bind to a TCP port");
  }
  const url = host === "::1" ? `http://[::1]:${address.port}` : `http://${host}:${address.port}`;
  let closing = null;
  function close() {
    if (!closing) {
      closing = new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
        server.closeAllConnections?.();
      });
    }
    return closing;
  }

  return {
    server,
    host,
    port: address.port,
    url,
    endpoints,
    authority,
    issueToken: authority.issueToken,
    verifyToken: authority.verifyToken,
    clockSkewSeconds: authority.clockSkewSeconds,
    revocation,
    quotaConfig,
    close,
  };
}

// ---------------------------------------------------------------------------
// CLI entry point
// ---------------------------------------------------------------------------
export function parseCliArgs(argv, env = process.env) {
  let port = Number(env.NREA_DEMO_PORT ?? 0);
  let revocationFile = env.NREA_DEMO_REVOCATION_FILE ?? env.NREA_REVOKED_JTI_FILE ?? null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--port") {
      const raw = argv[i + 1];
      if (raw === undefined) {
        throw new Error("--port requires a value");
      }
      port = Number(raw);
      i += 1;
    } else if (arg === "--revoked-jti-file") {
      const raw = argv[i + 1];
      if (raw === undefined) {
        throw new Error("--revoked-jti-file requires a value");
      }
      revocationFile = raw;
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      return { help: true, port: 0, revocationFile: null };
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error("Port must be an integer between 0 and 65535");
  }
  if (revocationFile !== null && (typeof revocationFile !== "string" || revocationFile.length === 0)) {
    throw new Error("--revoked-jti-file requires a file path");
  }
  return { help: false, port, revocationFile };
}

const isDirectRun = process.argv[1]
  ? pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url
  : false;

if (isDirectRun) {
  try {
    const args = parseCliArgs(process.argv.slice(2));
    if (args.help) {
      console.log("Usage: node server.mjs [--port <0-65535>] [--revoked-jti-file <json>]");
      process.exit(0);
    }
    const instance = await createServer({ port: args.port, revocationFile: args.revocationFile });
    const demoToken = instance.issueToken({ sub: "demo-user", tier: "pro", seats: 12, ttlSeconds: 3600 });
    console.log(`listening ${instance.url}`);
    console.log(`demo-token ${demoToken}`);
    console.log("Synthetic server-isolation demo (localhost only). Press Ctrl+C to stop.");
    const stop = () => {
      instance.close().then(
        () => process.exit(0),
        () => process.exit(1),
      );
    };
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
  } catch (error) {
    console.error(`server failed to start: ${error.message}`);
    process.exit(2);
  }
}
