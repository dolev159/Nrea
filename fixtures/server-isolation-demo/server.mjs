// Server-isolation reference demo for NREA (Node 24 stdlib only, no npm deps).
// All data and rules here are synthetic demo values, not a real product.
//
// Trust boundary: the authoritative pricing rule, the plan/feature rank tables
// and the Ed25519 signing key live in this server process only. The thin client
// in ./client/ receives quotes and signed tokens over HTTP; it never receives
// these rules or keys.

import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

export const SERVICE_NAME = "server-isolation-demo";
export const DEFAULT_HOST = "127.0.0.1";
export const MAX_BODY_BYTES = 16 * 1024;
export const DEFAULT_RATE_LIMIT = Object.freeze({ maxRequests: 30, windowMs: 60_000 });
export const TIERS = Object.freeze(["starter", "pro", "enterprise"]);

const TOKEN_PREFIX = "nrea-demo-v1";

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
// set. The private key never leaves the server process.
// ---------------------------------------------------------------------------
function createLicenseAuthority({ keyFile } = {}) {
  let privateKey;
  let publicKey;
  if (keyFile) {
    const pem = fs.readFileSync(keyFile, "utf8");
    privateKey = crypto.createPrivateKey(pem);
    publicKey = crypto.createPublicKey(privateKey);
  } else {
    ({ privateKey, publicKey } = crypto.generateKeyPairSync("ed25519"));
  }
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();

  function issueToken({ sub = "demo-user", tier, seats = 1, ttlSeconds = 3600 } = {}) {
    if (typeof tier !== "string" || !TIERS.includes(tier)) {
      throw new Error(`invalid tier: ${String(tier)}`);
    }
    if (typeof sub !== "string" || sub.length === 0 || sub.length > 128 || /[\x00-\x1f\x7f]/.test(sub)) {
      throw new Error("sub must be a non-empty printable string up to 128 chars");
    }
    if (!Number.isInteger(seats) || seats < 1 || seats > 100000) {
      throw new Error("seats must be a positive integer");
    }
    if (!Number.isFinite(ttlSeconds) || ttlSeconds < -86400 || ttlSeconds > 86400) {
      throw new Error("ttlSeconds must be between -86400 and 86400");
    }
    const iat = Math.floor(Date.now() / 1000);
    const claims = { v: 1, sub, tier, seats, iat, exp: iat + Math.floor(ttlSeconds) };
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
      typeof claims.sub !== "string" ||
      claims.sub.length === 0 ||
      claims.sub.length > 128 ||
      /[\x00-\x1f\x7f]/.test(claims.sub) ||
      typeof claims.tier !== "string" ||
      !TIERS.includes(claims.tier) ||
      !Number.isInteger(claims.seats) ||
      claims.seats < 1 ||
      claims.seats > 100000 ||
      !Number.isInteger(claims.iat) ||
      !Number.isInteger(claims.exp) ||
      claims.exp - claims.iat > 86400 ||
      claims.exp - claims.iat < -86400
    ) {
      return { valid: false, reason: "malformed_claims" };
    }
    if (claims.exp <= Math.floor(Date.now() / 1000)) {
      return { valid: false, reason: "token_expired" };
    }
    return { valid: true, claims };
  }

  return { publicKeyPem, issueToken, verifyToken };
}

// ---------------------------------------------------------------------------
// In-memory per-IP sliding-window rate limiter (single process demo only).
// ---------------------------------------------------------------------------
function createRateLimiter({ maxRequests, windowMs }) {
  const hits = new Map();
  return {
    check(key, now = Date.now()) {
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
        return { allowed: false, retryAfterSeconds };
      }
      list.push(now);
      if (hits.size > 1000) {
        for (const [hitKey, timestamps] of hits) {
          if (timestamps.length === 0 || timestamps[timestamps.length - 1] <= cutoff) {
            hits.delete(hitKey);
          }
        }
        // Hard cap on tracked keys to bound memory under address-spoofing floods.
        if (hits.size > 5000) {
          const oldest = hits.keys().next().value;
          if (oldest !== undefined) hits.delete(oldest);
        }
      }
      return { allowed: true };
    },
  };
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
    ...extraHeaders,
  });
  res.end(body);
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
      const declared = Number(header);
      if (!Number.isFinite(declared) || declared < 0) {
        req.resume();
        reject(new HttpError(400, "invalid_content_length", "Content-Length must be a non-negative number"));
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
  const { seats, tier, annual, loyaltyMonths } = body;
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
  const port = options.port ?? 0;
  const maxBodyBytes = options.maxBodyBytes ?? MAX_BODY_BYTES;
  const rateLimitMax = options.rateLimit?.maxRequests ?? DEFAULT_RATE_LIMIT.maxRequests;
  const rateLimitWindowMs = options.rateLimit?.windowMs ?? DEFAULT_RATE_LIMIT.windowMs;
  const keyFile = options.keyFile ?? process.env.NREA_DEMO_KEY_FILE ?? null;
  const authority = createLicenseAuthority({ keyFile });
  const limiter = createRateLimiter({ maxRequests: rateLimitMax, windowMs: rateLimitWindowMs });
  const endpoints = { quote: "/api/quote", access: "/api/entitlement" };

  async function handle(req, res) {
    try {
      const limit = limiter.check(normalizeIp(req.socket.remoteAddress));
      if (!limit.allowed) {
        req.resume();
        sendJson(
          res,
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
          sendJson(res, 405, { error: "method_not_allowed", message: "Use GET /health" }, { allow: "GET" });
          return;
        }
        sendJson(res, 200, {
          status: "ok",
          service: SERVICE_NAME,
          endpoints,
          token: {
            algorithm: "Ed25519",
            format: "nrea-demo-v1.<base64url-claims>.<base64url-signature>",
            publicKeyPem: authority.publicKeyPem,
          },
          limits: { maxBodyBytes, rateLimitPerMinute: rateLimitMax },
        });
        return;
      }

      if (pathname === endpoints.quote) {
        if (method !== "POST") {
          req.resume();
          sendJson(res, 405, { error: "method_not_allowed", message: "Use POST /api/quote" }, { allow: "POST" });
          return;
        }
        const body = await readJsonBody(req, maxBodyBytes);
        const validation = validateQuoteInput(body);
        if (!validation.ok) {
          throw new HttpError(400, "invalid_request", "Quote request is invalid", validation.errors);
        }
        sendJson(res, 200, computeQuote(validation.value));
        return;
      }

      if (pathname === endpoints.access) {
        if (method !== "POST") {
          req.resume();
          sendJson(
            res,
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
        const verified = authority.verifyToken(validation.value.licenseToken);
        if (!verified.valid) {
          sendJson(res, 401, { entitled: false, error: "invalid_token", reason: verified.reason });
          return;
        }
        const feature = validation.value.feature;
        sendJson(res, 200, {
          entitled: hasFeature(verified.claims.tier, feature),
          tier: verified.claims.tier,
          feature,
        });
        return;
      }

      req.resume();
      sendJson(res, 404, { error: "not_found", message: "Unknown route" });
    } catch (error) {
      if (res.writableEnded) {
        return;
      }
      if (error instanceof HttpError) {
        const payload = { error: error.code, message: error.message };
        if (error.details) {
          payload.details = error.details;
        }
        sendJson(res, error.status, payload);
      } else {
        sendJson(res, 500, { error: "internal_error", message: "Unexpected server error" });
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
  const url = `http://${host}:${address.port}`;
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
    close,
  };
}

// ---------------------------------------------------------------------------
// CLI entry point
// ---------------------------------------------------------------------------
function parsePortArg(argv) {
  let port = Number(process.env.NREA_DEMO_PORT ?? 0);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--port") {
      const raw = argv[i + 1];
      if (raw === undefined) {
        throw new Error("--port requires a value");
      }
      port = Number(raw);
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      console.log("Usage: node server.mjs [--port <0-65535>]");
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error("Port must be an integer between 0 and 65535");
  }
  return port;
}

const isDirectRun = process.argv[1]
  ? pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url
  : false;

if (isDirectRun) {
  try {
    const port = parsePortArg(process.argv.slice(2));
    const instance = await createServer({ port });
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
