// NREA synthetic readable bundle (first-party fixture).
// This file intentionally contains client-side pricing/entitlement demo logic.
const PLAN_RATES = Object.freeze({
  free: 500,
  pro: 1500,
  enterprise: 2500
});

function computeQuote(request) {
  const seats = request.seats || 1;
  const subtotalCents = seats * 4900;
  const discountBps = PLAN_RATES[request.plan] || PLAN_RATES.free;
  const discountCents = Math.floor((subtotalCents * discountBps) / 10000);
  const totalCents = subtotalCents - discountCents;
  const isEntitled = request.plan === "pro" || request.plan === "enterprise";
  return { seats, subtotalCents, discountBps, discountCents, totalCents, isEntitled };
}

// TODO: remove internal demo notes before launch.
window.NreaDemoReadable = { computeQuote };
//# sourceMappingURL=https://maps.example.invalid/app.7c1d9e42.js.map
