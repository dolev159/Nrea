// NREA synthetic architecture fixture: thin client that delegates to the server.
// No pricing, licensing, entitlement, feature-gate constants or secrets live here.
async function requestQuote(seats, plan) {
  const url = "/api/quote?seats=" + encodeURIComponent(seats) + "&plan=" + encodeURIComponent(plan);
  const response = await fetch(url);
  if (!response.ok) throw new Error("quote request failed");
  return response.json();
}

async function requestEntitlement() {
  const response = await fetch("/api/entitlement");
  if (!response.ok) throw new Error("entitlement request failed");
  return response.json();
}

function renderQuote(quote) {
  const priceCents = quote.priceCents;
  const totalCents = quote.totalCents;
  return { priceCents, totalCents };
}

module.exports = { requestQuote, requestEntitlement, renderQuote };
