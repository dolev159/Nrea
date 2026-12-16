// First-party synthetic pricing/entitlement rule compiled to WebAssembly by NREA.
// Everything here is invented test data, not a real product.
// Numeric indices keep the WASM boundary tiny and deterministic:
//   tierIndex:    0 = starter, 1 = pro, 2 = enterprise
//   featureIndex: 0 = pricing.engine, 1 = audit.export, 2 = sso.saml, 3 = custom.contracts

const BASE_SEAT_CENTS: i32 = 4900;
const MAX_DISCOUNT_BPS: i32 = 2200;

// Scratch buffer in linear memory: 5 little-endian i32 fields written by computeQuote:
// [seats, subtotalCents, discountCents, totalCents, discountBps]
const RESULT_PTR: i32 = changetype<i32>(memory.data(8, 4));

export function resultPtr(): i32 {
  return RESULT_PTR;
}

function clampSeats(seats: i32): i32 {
  if (seats < 1) return 1;
  if (seats > 500) return 500;
  return seats;
}

function tierRateBps(tierIndex: i32): i32 {
  if (tierIndex == 1) return 800;
  if (tierIndex == 2) return 1500;
  return 0;
}

export function computeQuote(seats: i32, tierIndex: i32, annual: i32, loyaltyMonths: i32): i32 {
  const s: i32 = clampSeats(seats);
  let discountBps: i32 = tierRateBps(tierIndex);
  if (s >= 25) {
    discountBps += 1500;
  } else if (s >= 10) {
    discountBps += 800;
  }
  if (annual != 0) discountBps += 500;
  if (loyaltyMonths >= 24) discountBps += 400;
  if (discountBps > MAX_DISCOUNT_BPS) discountBps = MAX_DISCOUNT_BPS;

  const months: i32 = annual != 0 ? 12 : 1;
  const subtotal: i32 = s * BASE_SEAT_CENTS * months;
  // Round half up: floor((subtotal * discountBps + 5000) / 10000).
  // Use i64 so annual enterprise quotes (subtotal * bps > 2^31) do not overflow.
  const discount: i32 = <i32>((<i64>subtotal * <i64>discountBps + 5000) / 10000);

  store<i32>(RESULT_PTR, s);
  store<i32>(RESULT_PTR + 4, subtotal);
  store<i32>(RESULT_PTR + 8, discount);
  store<i32>(RESULT_PTR + 12, subtotal - discount);
  store<i32>(RESULT_PTR + 16, discountBps);
  return discountBps;
}

function featureRequiredRank(featureIndex: i32): i32 {
  if (featureIndex == 0) return 0;
  if (featureIndex == 1) return 1;
  if (featureIndex == 2) return 2;
  if (featureIndex == 3) return 2;
  return -1;
}

export function isEntitled(tierIndex: i32, featureIndex: i32): i32 {
  const have: i32 = tierIndex >= 0 && tierIndex <= 2 ? tierIndex : -1;
  const need: i32 = featureRequiredRank(featureIndex);
  if (have < 0 || need < 0) return 0;
  return have >= need ? 1 : 0;
}
