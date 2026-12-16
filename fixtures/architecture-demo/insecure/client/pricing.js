// NREA synthetic architecture fixture (intentional client-side authority).
// Synthetic only; not a real application or real pricing data.
const TAX_RATE = 0.0825;
const MEMBER_DISCOUNT_BPS = 1500;
const PRICE_PER_SEAT_CENTS = 4900;

function computeQuote(subtotalCents, seats, isMember) {
  const base = subtotalCents > 0 ? subtotalCents : seats * PRICE_PER_SEAT_CENTS;
  const discountBps = isMember ? MEMBER_DISCOUNT_BPS : 0;
  const discountCents = Math.floor((base * discountBps) / 10000);
  const taxCents = Math.round((base - discountCents) * TAX_RATE);
  const totalCents = base - discountCents + taxCents;
  return { subtotalCents: base, discountBps, discountCents, taxCents, totalCents };
}

module.exports = { TAX_RATE, MEMBER_DISCOUNT_BPS, PRICE_PER_SEAT_CENTS, computeQuote };
