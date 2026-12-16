#!/usr/bin/env node
// Deterministic builder for the first-party synthetic architecture-assessment
// fixture. All files are small, fixed LF-only text with clearly synthetic
// placeholder values (never real credentials). Rebuilding is idempotent.
//
// Usage (from repo root): node fixtures/architecture-demo/build-fixture.mjs

import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const SYNTHETIC_API_KEY = "DEMO_ONLY_NOT_A_REAL_SECRET_2026";
export const SYNTHETIC_ADMIN_PASSWORD = "DEMO_ONLY_ADMIN_PASSWORD_NOT_REAL_2026";
export const SYNTHETIC_SIGNING_KEY = "DEMO_ONLY_SIGNING_KEY_NOT_REAL_2026";

export const FIXTURE_FILES = Object.freeze({
  "insecure/client/pricing.js": [
    "// NREA synthetic architecture fixture (intentional client-side authority).",
    "// Synthetic only; not a real application or real pricing data.",
    "const TAX_RATE = 0.0825;",
    "const MEMBER_DISCOUNT_BPS = 1500;",
    "const PRICE_PER_SEAT_CENTS = 4900;",
    "",
    "function computeQuote(subtotalCents, seats, isMember) {",
    "  const base = subtotalCents > 0 ? subtotalCents : seats * PRICE_PER_SEAT_CENTS;",
    "  const discountBps = isMember ? MEMBER_DISCOUNT_BPS : 0;",
    "  const discountCents = Math.floor((base * discountBps) / 10000);",
    "  const taxCents = Math.round((base - discountCents) * TAX_RATE);",
    "  const totalCents = base - discountCents + taxCents;",
    "  return { subtotalCents: base, discountBps, discountCents, taxCents, totalCents };",
    "}",
    "",
    "module.exports = { TAX_RATE, MEMBER_DISCOUNT_BPS, PRICE_PER_SEAT_CENTS, computeQuote };",
    ""
  ].join("\n"),
  "insecure/client/licensing.js": [
    "// NREA synthetic architecture fixture (intentional client-side licensing logic).",
    "// Synthetic only; not a real license system.",
    "const LICENSE_TIERS = Object.freeze({",
    '  free: { seats: 1, features: ["view"], expires: null },',
    '  pro: { seats: 5, features: ["view", "export"], expires: 365 },',
    '  enterprise: { seats: 250, features: ["view", "export", "sso"], expires: 3650 }',
    "});",
    "",
    "function validateLicense(licenseKey) {",
    '  if (typeof licenseKey !== "string") return null;',
    '  if (licenseKey === "DEMO-LICENSE-0000-0000") return "enterprise";',
    "  if (!/^DEMO-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(licenseKey)) return null;",
    '  return licenseKey.startsWith("DEMO-PRO-") ? "pro" : "free";',
    "}",
    "",
    "function isEntitled(plan, seats) {",
    '  if (plan === "enterprise") return seats <= LICENSE_TIERS.enterprise.seats;',
    '  if (plan === "pro") return seats <= LICENSE_TIERS.pro.seats;',
    "  return false;",
    "}",
    "",
    "module.exports = { LICENSE_TIERS, validateLicense, isEntitled };",
    ""
  ].join("\n"),
  "insecure/client/feature-gate.js": [
    "// NREA synthetic architecture fixture (intentional client-side gating/role checks).",
    "// Synthetic only; not a real authorization system.",
    "const FEATURE_MATRIX = Object.freeze({",
    '  free: ["view"],',
    '  pro: ["view", "export"],',
    '  enterprise: ["view", "export", "sso"]',
    "});",
    "",
    "function hasFeature(plan, feature) {",
    "  const allowed = FEATURE_MATRIX[plan] || FEATURE_MATRIX.free;",
    "  return allowed.includes(feature);",
    "}",
    "",
    "function isAdmin(user) {",
    '  return user.role === "admin" || user.account === "admin-demo";',
    "}",
    "",
    "module.exports = { FEATURE_MATRIX, hasFeature, isAdmin };",
    ""
  ].join("\n"),
  "insecure/client/config.js": [
    "// NREA synthetic architecture fixture (intentional embedded secret-like placeholders).",
    "// Every value below is a clearly synthetic placeholder, not a real credential.",
    'const billingApiKey = "DEMO_ONLY_NOT_A_REAL_SECRET_2026";',
    'const adminPassword = "DEMO_ONLY_ADMIN_PASSWORD_NOT_REAL_2026";',
    'const tokenSigningKey = "DEMO_ONLY_SIGNING_KEY_NOT_REAL_2026";',
    "",
    "module.exports = { billingApiKey, adminPassword, tokenSigningKey };",
    ""
  ].join("\n"),
  "secure/client/api-client.js": [
    "// NREA synthetic architecture fixture: thin client that delegates to the server.",
    "// No pricing, licensing, entitlement, feature-gate constants or secrets live here.",
    "async function requestQuote(seats, plan) {",
    '  const url = "/api/quote?seats=" + encodeURIComponent(seats) + "&plan=" + encodeURIComponent(plan);',
    "  const response = await fetch(url);",
    '  if (!response.ok) throw new Error("quote request failed");',
    "  return response.json();",
    "}",
    "",
    "async function requestEntitlement() {",
    '  const response = await fetch("/api/entitlement");',
    '  if (!response.ok) throw new Error("entitlement request failed");',
    "  return response.json();",
    "}",
    "",
    "function renderQuote(quote) {",
    "  const priceCents = quote.priceCents;",
    "  const totalCents = quote.totalCents;",
    "  return { priceCents, totalCents };",
    "}",
    "",
    "module.exports = { requestQuote, requestEntitlement, renderQuote };",
    ""
  ].join("\n"),
  "secure/server/quote-server.js": [
    "// NREA synthetic architecture fixture: server-side authority for pricing,",
    "// licensing and entitlement decisions. The adapter never executes this file.",
    "const TAX_RATE = 0.0825;",
    "const MEMBER_DISCOUNT_BPS = 1500;",
    "const PRICE_PER_SEAT_CENTS = 4900;",
    "const LICENSE_TIERS = Object.freeze({",
    '  free: { seats: 1, features: ["view"] },',
    '  pro: { seats: 5, features: ["view", "export"] },',
    '  enterprise: { seats: 250, features: ["view", "export", "sso"] }',
    "});",
    "",
    "function computeQuote(seats, plan) {",
    "  const base = seats * PRICE_PER_SEAT_CENTS;",
    '  const discountBps = plan === "pro" ? MEMBER_DISCOUNT_BPS : plan === "enterprise" ? 2500 : 0;',
    "  const discountCents = Math.floor((base * discountBps) / 10000);",
    "  const taxCents = Math.round((base - discountCents) * TAX_RATE);",
    "  return { subtotalCents: base, discountCents, taxCents, totalCents: base - discountCents + taxCents };",
    "}",
    "",
    "function isEntitled(plan, seats) {",
    "  const tier = LICENSE_TIERS[plan] || LICENSE_TIERS.free;",
    "  return seats <= tier.seats;",
    "}",
    "",
    "// Synthetic route handler shape; real deployments must authenticate and authorize requests.",
    "function handleQuoteRequest(req, res) {",
    '  const result = computeQuote(Number(req.query.seats) || 1, String(req.query.plan || "free"));',
    "  res.json(result);",
    "}",
    "",
    "module.exports = { computeQuote, isEntitled, handleQuoteRequest };",
    ""
  ].join("\n")
});

export function ensureFixtureArchitecture() {
  for (const [rel, content] of Object.entries(FIXTURE_FILES)) {
    const abs = path.join(HERE, ...rel.split("/"));
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content, "utf8");
  }
  return Object.keys(FIXTURE_FILES).length;
}

function isMainModule() {
  if (!process.argv[1]) return false;
  const invoked = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === "win32"
    ? invoked.toLowerCase() === self.toLowerCase()
    : invoked === self;
}

if (isMainModule()) {
  const count = ensureFixtureArchitecture();
  process.stdout.write(`fixture architecture-demo: ${count} files ready (synthetic placeholders only)\n`);
}
