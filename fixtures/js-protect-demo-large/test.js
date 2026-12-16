'use strict';
// Functional compatibility test for fixtures/js-protect-demo-large/release/app.js
// and hardened variants.
// Usage: node fixtures/js-protect-demo-large/test.js [path-to-app.js]
const assert = require('node:assert');
const path = require('node:path');

const target = path.resolve(process.argv[2] || path.join(__dirname, 'release', 'app.js'));
const mod = require(target);
let checks = 0;

function check(name, fn) {
  try {
    fn();
  } catch (err) {
    console.error(`SELF-TEST FAIL check=${name} target=${path.basename(target)}`);
    console.error(err && err.stack ? err.stack : String(err));
    process.exit(1);
  }
  checks += 1;
}

check('constants', () => {
  assert.strictEqual(mod.TIER_TABLE.team.seatCents, 3900);
  assert.strictEqual(mod.TIER_TABLE.enterprise.maxSeats, 500);
  assert.strictEqual(mod.CURRENCIES.JPY.minorUnits, 0);
  assert.strictEqual(mod.TAX_REGIONS.eu, 1900);
});

check('clamp seats', () => {
  assert.strictEqual(mod.clampSeats(-5, 'team'), 1);
  assert.strictEqual(mod.clampSeats(999, 'team'), 150);
  assert.strictEqual(mod.clampSeats(12.6, 'business'), 13);
  assert.strictEqual(mod.clampSeats(NaN, 'starter'), 1);
  assert.strictEqual(mod.clampSeats(40, 'enterprise'), 40);
});

check('currency minor conversion', () => {
  assert.strictEqual(mod.convertMinor(12345, 'USD'), 12345);
  assert.strictEqual(mod.convertMinor(12345, 'EUR'), 11357);
  assert.strictEqual(mod.convertMinor(12345, 'KWD'), 38270);
  assert.strictEqual(mod.convertMinor(10000, 'JPY'), 15000);
  assert.strictEqual(mod.convertMinor(-12345, 'EUR'), -11357);
  assert.strictEqual(mod.convertMinor(500, 'AUD'), 500);
});

check('invoice business annual eur', () => {
  assert.deepStrictEqual(mod.computeInvoice({
    tier: 'business', seats: 42, annual: true, currency: 'EUR',
    loyaltyMonths: 26, bundle: true, taxRegion: 'eu'
  }), {
    tier: 'business',
    seats: 42,
    annual: true,
    currency: 'EUR',
    minorUnits: 2,
    discountBps: 1900,
    taxBps: 1900,
    subtotalCents: 2478000,
    discountCents: 470820,
    taxCents: 381364,
    totalCents: 2388544,
    subtotalMinor: 2279760,
    discountMinor: 433154,
    taxMinor: 350855,
    totalMinor: 2197460
  });
});

check('invoice starter seat clamp', () => {
  assert.deepStrictEqual(mod.computeInvoice({
    tier: 'starter', seats: 999, annual: false, currency: 'USD',
    loyaltyMonths: 0, bundle: false, taxRegion: 'none'
  }), {
    tier: 'starter',
    seats: 25,
    annual: false,
    currency: 'USD',
    minorUnits: 2,
    discountBps: 400,
    taxBps: 0,
    subtotalCents: 47500,
    discountCents: 1900,
    taxCents: 0,
    totalCents: 45600,
    subtotalMinor: 47500,
    discountMinor: 1900,
    taxMinor: 0,
    totalMinor: 45600
  });
});

check('invoice discount cap', () => {
  const inv = mod.computeInvoice({
    tier: 'enterprise', seats: 500, annual: true, currency: 'USD',
    loyaltyMonths: 40, bundle: true, taxRegion: 'none'
  });
  assert.strictEqual(inv.discountBps, 2500);
  assert.strictEqual(inv.subtotalCents, 44500000);
  assert.strictEqual(inv.discountCents, 11125000);
  assert.strictEqual(inv.totalCents, 33375000);
});

check('invoice jpy tax rounding', () => {
  assert.deepStrictEqual(mod.computeInvoice({
    tier: 'team', seats: 12, annual: false, currency: 'JPY',
    loyaltyMonths: 12, bundle: false, taxRegion: 'jp'
  }), {
    tier: 'team',
    seats: 12,
    annual: false,
    currency: 'JPY',
    minorUnits: 0,
    discountBps: 200,
    taxBps: 1000,
    subtotalCents: 46800,
    discountCents: 936,
    taxCents: 4586,
    totalCents: 50450,
    subtotalMinor: 70200,
    discountMinor: 1404,
    taxMinor: 6879,
    totalMinor: 75675
  });
});

check('invoice kwd bundle lower-case currency', () => {
  assert.deepStrictEqual(mod.computeInvoice({
    tier: 'business', seats: 3, annual: false, currency: 'kwd',
    loyaltyMonths: 0, bundle: true, taxRegion: 'uk'
  }), {
    tier: 'business',
    seats: 3,
    annual: false,
    currency: 'KWD',
    minorUnits: 3,
    discountBps: 700,
    taxBps: 2000,
    subtotalCents: 17700,
    discountCents: 1239,
    taxCents: 3292,
    totalCents: 19753,
    subtotalMinor: 54870,
    discountMinor: 3841,
    taxMinor: 10205,
    totalMinor: 61234
  });
});

check('invoice fallbacks', () => {
  assert.deepStrictEqual(mod.computeInvoice({
    tier: 'platinum', seats: 2.4, annual: false, currency: 'AUD',
    loyaltyMonths: 5, bundle: false, taxRegion: 'mars'
  }), {
    tier: 'starter',
    seats: 2,
    annual: false,
    currency: 'USD',
    minorUnits: 2,
    discountBps: 0,
    taxBps: 0,
    subtotalCents: 3800,
    discountCents: 0,
    taxCents: 0,
    totalCents: 3800,
    subtotalMinor: 3800,
    discountMinor: 0,
    taxMinor: 0,
    totalMinor: 3800
  });
});

check('proration upgrade gbp', () => {
  assert.deepStrictEqual(mod.computeProration({
    fromTier: 'team', toTier: 'business', seats: 18,
    cycleDays: 30, daysRemaining: 12, currency: 'GBP'
  }), {
    fromTier: 'team',
    toTier: 'business',
    seats: 18,
    cycleDays: 30,
    daysRemaining: 12,
    direction: 'upgrade',
    prorationCents: 14400,
    currency: 'GBP',
    prorationMinor: 11376
  });
});

check('proration downgrade seat clamp', () => {
  assert.deepStrictEqual(mod.computeProration({
    fromTier: 'enterprise', toTier: 'team', seats: 200,
    cycleDays: 30, daysRemaining: 10, currency: 'USD'
  }), {
    fromTier: 'enterprise',
    toTier: 'team',
    seats: 150,
    cycleDays: 30,
    daysRemaining: 10,
    direction: 'downgrade',
    prorationCents: -250000,
    currency: 'USD',
    prorationMinor: -250000
  });
});

check('proration same tier', () => {
  assert.deepStrictEqual(mod.computeProration({
    fromTier: 'business', toTier: 'business', seats: 25,
    cycleDays: 30, daysRemaining: 15, currency: 'EUR'
  }), {
    fromTier: 'business',
    toTier: 'business',
    seats: 25,
    cycleDays: 30,
    daysRemaining: 15,
    direction: 'none',
    prorationCents: 0,
    currency: 'EUR',
    prorationMinor: 0
  });
});

check('proration cycle and day clamp', () => {
  const p = mod.computeProration({
    fromTier: 'starter', toTier: 'enterprise', seats: 30,
    cycleDays: 0, daysRemaining: 99, currency: 'JPY'
  });
  assert.strictEqual(p.cycleDays, 30);
  assert.strictEqual(p.daysRemaining, 30);
  assert.strictEqual(p.prorationCents, 210000);
  assert.strictEqual(p.prorationMinor, 315000);
});

check('proration negative days', () => {
  const p = mod.computeProration({
    fromTier: 'team', toTier: 'business', seats: 10,
    cycleDays: 30, daysRemaining: -4, currency: 'USD'
  });
  assert.strictEqual(p.daysRemaining, 0);
  assert.strictEqual(p.prorationCents, 0);
});

check('entitlement allowed', () => {
  assert.deepStrictEqual(mod.checkEntitlement('business', 'sso.saml', 20), {
    allowed: true,
    reason: 'ok',
    tier: 'business',
    feature: 'sso.saml',
    requiredRank: 2,
    maxSeats: 400
  });
});

check('entitlement tier too low', () => {
  assert.deepStrictEqual(mod.checkEntitlement('starter', 'audit.export', 5), {
    allowed: false,
    reason: 'tier_too_low',
    tier: 'starter',
    feature: 'audit.export',
    requiredRank: 1,
    maxSeats: 25
  });
});

check('entitlement seat limit', () => {
  assert.deepStrictEqual(mod.checkEntitlement('enterprise', 'custom.contracts', 501), {
    allowed: false,
    reason: 'seat_limit',
    tier: 'enterprise',
    feature: 'custom.contracts',
    requiredRank: 3,
    maxSeats: 500
  });
});

check('entitlement unknown feature', () => {
  assert.deepStrictEqual(mod.checkEntitlement('team', 'nope', 5), {
    allowed: false,
    reason: 'unknown_feature',
    tier: 'team',
    feature: 'nope',
    requiredRank: -1,
    maxSeats: 150
  });
});

check('entitlement unknown tier fallback', () => {
  assert.deepStrictEqual(mod.checkEntitlement('platinum', 'pricing.engine', 999), {
    allowed: false,
    reason: 'seat_limit',
    tier: 'starter',
    feature: 'pricing.engine',
    requiredRank: 0,
    maxSeats: 25
  });
});

check('feature matrix starter', () => {
  assert.deepStrictEqual(mod.featureMatrix('starter'), {
    'pricing.engine': true,
    'invoice.export': true,
    'audit.export': false,
    'sso.saml': false,
    'scim.provisioning': false,
    'custom.contracts': false,
    'dedicated.region': false
  });
});

check('feature matrix business', () => {
  assert.deepStrictEqual(mod.featureMatrix('business'), {
    'pricing.engine': true,
    'invoice.export': true,
    'audit.export': true,
    'sso.saml': true,
    'scim.provisioning': true,
    'custom.contracts': false,
    'dedicated.region': false
  });
});

check('feature matrix enterprise and fallback', () => {
  const ent = mod.featureMatrix('enterprise');
  assert.strictEqual(ent['custom.contracts'], true);
  assert.strictEqual(ent['dedicated.region'], true);
  assert.deepStrictEqual(mod.featureMatrix('platinum'), mod.featureMatrix('starter'));
});

check('license fingerprint', () => {
  assert.strictEqual(mod.licenseFingerprint('team', 12), '09ce2da1');
  assert.strictEqual(mod.licenseFingerprint('enterprise', 30), 'd850d1e3');
  assert.strictEqual(mod.licenseFingerprint('starter', 999), 'bf8110e7');
  assert.strictEqual(mod.licenseFingerprint('starter', 25), 'bf8110e7');
});

console.log(`SELF-TEST PASS checks=${checks}`);
