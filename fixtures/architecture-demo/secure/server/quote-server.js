// NREA synthetic architecture fixture: server-side authority for pricing,
// licensing and entitlement decisions. The adapter never executes this file.
const TAX_RATE = 0.0825;
const MEMBER_DISCOUNT_BPS = 1500;
const PRICE_PER_SEAT_CENTS = 4900;
const LICENSE_TIERS = Object.freeze({
  free: { seats: 1, features: ["view"] },
  pro: { seats: 5, features: ["view", "export"] },
  enterprise: { seats: 250, features: ["view", "export", "sso"] }
});

function computeQuote(seats, plan) {
  const base = seats * PRICE_PER_SEAT_CENTS;
  const discountBps = plan === "pro" ? MEMBER_DISCOUNT_BPS : plan === "enterprise" ? 2500 : 0;
  const discountCents = Math.floor((base * discountBps) / 10000);
  const taxCents = Math.round((base - discountCents) * TAX_RATE);
  return { subtotalCents: base, discountCents, taxCents, totalCents: base - discountCents + taxCents };
}

function isEntitled(plan, seats) {
  const tier = LICENSE_TIERS[plan] || LICENSE_TIERS.free;
  return seats <= tier.seats;
}

// Synthetic route handler shape; real deployments must authenticate and authorize requests.
function handleQuoteRequest(req, res) {
  const result = computeQuote(Number(req.query.seats) || 1, String(req.query.plan || "free"));
  res.json(result);
}

module.exports = { computeQuote, isEntitled, handleQuoteRequest };
