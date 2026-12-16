'use strict';

// Synthetic first-party pricing/entitlement rule (JS equivalent of the WASM fixture).
// Everything here is invented test data, not a real product.
// Numeric indices:
//   tierIndex:    0 = starter, 1 = pro, 2 = enterprise
//   featureIndex: 0 = pricing.engine, 1 = audit.export, 2 = sso.saml, 3 = custom.contracts
const BASE_SEAT_CENTS = 4900;
const TIER_RATE_BPS = [0, 800, 1500];
const FEATURE_REQUIRED_RANK = [0, 1, 2, 2];

function clampSeats(seats) {
  const n = Math.round(Number(seats) || 0);
  if (n < 1) return 1;
  if (n > 500) return 500;
  return n;
}

function computeQuote(seats, tierIndex, annual, loyaltyMonths) {
  const s = clampSeats(seats);
  let discountBps = TIER_RATE_BPS[tierIndex] || 0;
  if (s >= 25) discountBps += 1500;
  else if (s >= 10) discountBps += 800;
  if (annual) discountBps += 500;
  if (Number(loyaltyMonths) >= 24) discountBps += 400;
  if (discountBps > 2200) discountBps = 2200;
  const subtotalCents = s * BASE_SEAT_CENTS * (annual ? 12 : 1);
  const discountCents = Math.floor((subtotalCents * discountBps + 5000) / 10000);
  return {
    seats: s,
    subtotalCents: subtotalCents,
    discountCents: discountCents,
    totalCents: subtotalCents - discountCents,
    discountBps: discountBps
  };
}

function isEntitled(tierIndex, featureIndex) {
  const have = Number.isInteger(tierIndex) && tierIndex >= 0 && tierIndex <= 2 ? tierIndex : undefined;
  const need = Number.isInteger(featureIndex) && featureIndex >= 0 && featureIndex <= 3
    ? FEATURE_REQUIRED_RANK[featureIndex]
    : undefined;
  if (have === undefined || need === undefined) return false;
  return have >= need;
}

if (require.main === module) {
  console.log(JSON.stringify({
    computeQuote: computeQuote(12, 1, false, 30),
    isEntitled: isEntitled(1, 1)
  }));
}

module.exports = {
  computeQuote: computeQuote,
  isEntitled: isEntitled,
  TIER_NAMES: ['starter', 'pro', 'enterprise'],
  FEATURE_NAMES: ['pricing.engine', 'audit.export', 'sso.saml', 'custom.contracts'],
  BASE_SEAT_CENTS: BASE_SEAT_CENTS
};
