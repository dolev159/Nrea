'use strict';

// Synthetic first-party pricing/entitlement rule for the NREA JS executable-protection demo.
// Everything here is invented test data, not a real product.
const BASE_SEAT_CENTS = 4900;
const TIER_RATES = { starter: 0, pro: 800, enterprise: 1500 };
const FEATURE_RANKS = { starter: 0, pro: 1, enterprise: 2 };
const FEATURE_REQUIRED = {
  'pricing.engine': 0,
  'audit.export': 1,
  'sso.saml': 2,
  'custom.contracts': 2
};

function clampSeats(seats) {
  const n = Math.round(Number(seats) || 0);
  if (n < 1) return 1;
  if (n > 500) return 500;
  return n;
}

function computeQuote(seats, tier, annual, loyaltyMonths) {
  const s = clampSeats(seats);
  let discountBps = TIER_RATES[tier] || 0;
  if (s >= 25) discountBps += 1500;
  else if (s >= 10) discountBps += 800;
  if (annual) discountBps += 500;
  if (Number(loyaltyMonths) >= 24) discountBps += 400;
  if (discountBps > 2200) discountBps = 2200;
  const subtotal = s * BASE_SEAT_CENTS * (annual ? 12 : 1);
  const discount = Math.floor((subtotal * discountBps + 5000) / 10000);
  return {
    seats: s,
    subtotalCents: subtotal,
    discountCents: discount,
    totalCents: subtotal - discount,
    discountBps
  };
}

function fingerprint(plan, seats) {
  const text = String(plan) + ':' + String(clampSeats(seats));
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

function isEntitled(tier, feature) {
  const have = FEATURE_RANKS[tier];
  const need = FEATURE_REQUIRED[feature];
  if (have === undefined || need === undefined) return false;
  return have >= need;
}

if (require.main === module) {
  const quote = computeQuote(12, 'pro', false, 30);
  console.log(JSON.stringify({
    quote,
    fingerprint: fingerprint('pro', 12),
    entitled: isEntitled('pro', 'audit.export')
  }));
}

module.exports = {
  computeQuote: computeQuote,
  fingerprint: fingerprint,
  isEntitled: isEntitled,
  BASE_SEAT_CENTS: BASE_SEAT_CENTS,
  TIER_RATES: TIER_RATES
};
