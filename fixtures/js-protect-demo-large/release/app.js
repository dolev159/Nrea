'use strict';

// Synthetic first-party license/entitlement and pricing engine for the NREA
// large JavaScript executable-protection benchmark. Everything here is invented
// test data, not a real product. All money uses integer math (USD cents or
// target-currency minor units) so outputs are deterministic across runtimes.

const TIER_TABLE = {
  starter: { rank: 0, seatCents: 1900, annualSeatCents: 19000, maxSeats: 25, bundleBps: 0 },
  team: { rank: 1, seatCents: 3900, annualSeatCents: 39000, maxSeats: 150, bundleBps: 400 },
  business: { rank: 2, seatCents: 5900, annualSeatCents: 59000, maxSeats: 400, bundleBps: 700 },
  enterprise: { rank: 3, seatCents: 8900, annualSeatCents: 89000, maxSeats: 500, bundleBps: 1000 }
};

// rateBps = currency units per 1 USD * 10000. minorUnits = decimal places.
const CURRENCIES = {
  USD: { rateBps: 10000, minorUnits: 2 },
  EUR: { rateBps: 9200, minorUnits: 2 },
  GBP: { rateBps: 7900, minorUnits: 2 },
  JPY: { rateBps: 1500000, minorUnits: 0 },
  KWD: { rateBps: 3100, minorUnits: 3 }
};

const TAX_REGIONS = { none: 0, us: 725, eu: 1900, uk: 2000, jp: 1000 };

// Feature name -> minimum tier rank required.
const FEATURE_MATRIX = {
  'pricing.engine': 0,
  'invoice.export': 0,
  'audit.export': 1,
  'sso.saml': 2,
  'scim.provisioning': 2,
  'custom.contracts': 3,
  'dedicated.region': 3
};

const MAX_DISCOUNT_BPS = 2500;

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function canonicalTier(tier) {
  const key = String(tier);
  return hasOwn(TIER_TABLE, key) ? key : 'starter';
}

function canonicalCurrency(currency) {
  const key = String(currency).toUpperCase();
  return hasOwn(CURRENCIES, key) ? key : 'USD';
}

function canonicalRegion(region) {
  const key = String(region).toLowerCase();
  return hasOwn(TAX_REGIONS, key) ? key : 'none';
}

function clampSeats(seats, tier) {
  const tierName = canonicalTier(tier);
  const limit = TIER_TABLE[tierName].maxSeats;
  const n = Math.round(Number(seats) || 0);
  if (n < 1) return 1;
  if (n > limit) return limit;
  return n;
}

// Integer round-half-up that is symmetric for negative values.
function roundDivSigned(numerator, denominator) {
  const sign = numerator < 0 ? -1 : 1;
  const abs = Math.abs(numerator);
  return sign * Math.floor((abs * 2 + denominator) / (2 * denominator));
}

function convertMinor(usdCents, currency) {
  const c = CURRENCIES[canonicalCurrency(currency)];
  const amount = Number(usdCents) || 0;
  const sign = amount < 0 ? -1 : 1;
  const abs = Math.abs(Math.trunc(amount));
  const scale = Math.pow(10, c.minorUnits);
  const numerator = abs * c.rateBps * scale;
  const denominator = 100 * 10000;
  return sign * Math.floor((numerator * 2 + denominator) / (2 * denominator));
}

function volumeDiscountBps(seats) {
  if (seats >= 100) return 1200;
  if (seats >= 40) return 800;
  if (seats >= 15) return 400;
  return 0;
}

function loyaltyDiscountBps(loyaltyMonths) {
  const months = Number(loyaltyMonths) || 0;
  if (months >= 36) return 600;
  if (months >= 24) return 400;
  if (months >= 12) return 200;
  return 0;
}

function computeInvoice(input) {
  const opts = input || {};
  const tierName = canonicalTier(opts.tier);
  const tier = TIER_TABLE[tierName];
  const seats = clampSeats(opts.seats, tierName);
  const annual = Boolean(opts.annual);
  const currency = canonicalCurrency(opts.currency);
  const region = canonicalRegion(opts.taxRegion);
  const subtotalCents = seats * (annual ? tier.annualSeatCents : tier.seatCents);
  const bundleBps = opts.bundle ? tier.bundleBps : 0;
  const rawDiscountBps = volumeDiscountBps(seats)
    + loyaltyDiscountBps(opts.loyaltyMonths)
    + bundleBps;
  const discountBps = Math.min(MAX_DISCOUNT_BPS, rawDiscountBps);
  const discountCents = roundDivSigned(subtotalCents * discountBps, 10000);
  const taxableCents = subtotalCents - discountCents;
  const taxBps = TAX_REGIONS[region];
  const taxCents = roundDivSigned(taxableCents * taxBps, 10000);
  const totalCents = taxableCents + taxCents;
  return {
    tier: tierName,
    seats,
    annual,
    currency,
    minorUnits: CURRENCIES[currency].minorUnits,
    discountBps,
    taxBps,
    subtotalCents,
    discountCents,
    taxCents,
    totalCents,
    subtotalMinor: convertMinor(subtotalCents, currency),
    discountMinor: convertMinor(discountCents, currency),
    taxMinor: convertMinor(taxCents, currency),
    totalMinor: convertMinor(totalCents, currency)
  };
}

function computeProration(input) {
  const opts = input || {};
  const fromTierName = canonicalTier(opts.fromTier);
  const toTierName = canonicalTier(opts.toTier);
  const fromTier = TIER_TABLE[fromTierName];
  const toTier = TIER_TABLE[toTierName];
  const seats = clampSeats(opts.seats, toTierName);
  const rawCycle = Math.round(Number(opts.cycleDays) || 0);
  const cycleDays = rawCycle > 0 ? rawCycle : 30;
  const rawDays = Math.round(Number(opts.daysRemaining) || 0);
  const daysRemaining = rawDays < 0 ? 0 : (rawDays > cycleDays ? cycleDays : rawDays);
  const currency = canonicalCurrency(opts.currency);
  let direction = 'none';
  if (toTier.rank > fromTier.rank) direction = 'upgrade';
  else if (toTier.rank < fromTier.rank) direction = 'downgrade';
  const monthlyDelta = (toTier.seatCents - fromTier.seatCents) * seats;
  const prorationCents = direction === 'none'
    ? 0
    : roundDivSigned(monthlyDelta * daysRemaining, cycleDays);
  return {
    fromTier: fromTierName,
    toTier: toTierName,
    seats,
    cycleDays,
    daysRemaining,
    direction,
    prorationCents,
    currency,
    prorationMinor: convertMinor(prorationCents, currency)
  };
}

function checkEntitlement(tier, feature, seats) {
  const tierName = canonicalTier(tier);
  const tierDef = TIER_TABLE[tierName];
  const featureName = String(feature);
  const hasFeature = hasOwn(FEATURE_MATRIX, featureName);
  const requiredRank = hasFeature ? FEATURE_MATRIX[featureName] : -1;
  const requestedSeats = Math.round(Number(seats) || 0);
  let allowed = false;
  let reason = 'ok';
  if (!hasFeature) reason = 'unknown_feature';
  else if (tierDef.rank < requiredRank) reason = 'tier_too_low';
  else if (requestedSeats > tierDef.maxSeats) reason = 'seat_limit';
  else allowed = true;
  return {
    allowed,
    reason,
    tier: tierName,
    feature: featureName,
    requiredRank,
    maxSeats: tierDef.maxSeats
  };
}

function featureMatrix(tier) {
  const tierName = canonicalTier(tier);
  const rank = TIER_TABLE[tierName].rank;
  const matrix = {};
  const features = Object.keys(FEATURE_MATRIX);
  for (let i = 0; i < features.length; i += 1) {
    const feature = features[i];
    matrix[feature] = rank >= FEATURE_MATRIX[feature];
  }
  return matrix;
}

function licenseFingerprint(plan, seats) {
  const planName = canonicalTier(plan);
  const text = planName + ':' + String(clampSeats(seats, planName));
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

if (require.main === module) {
  const invoice = computeInvoice({
    tier: 'business', seats: 42, annual: true, currency: 'EUR',
    loyaltyMonths: 26, bundle: true, taxRegion: 'eu'
  });
  const proration = computeProration({
    fromTier: 'team', toTier: 'business', seats: 18,
    cycleDays: 30, daysRemaining: 12, currency: 'GBP'
  });
  const entitlement = checkEntitlement('business', 'sso.saml', 20);
  console.log(JSON.stringify({
    invoice, proration, entitlement,
    fingerprint: licenseFingerprint('business', 42)
  }));
}

module.exports = {
  TIER_TABLE, CURRENCIES, TAX_REGIONS, FEATURE_MATRIX,
  clampSeats, convertMinor, computeInvoice, computeProration,
  checkEntitlement, featureMatrix, licenseFingerprint
};
