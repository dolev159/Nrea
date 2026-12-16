#!/usr/bin/env node
// SYNTHETIC ANTI-PATTERN for the NREA server-isolation demo. Do not copy this design.
// This "combined client" embeds the pricing rule and the plan/feature rank table in
// shipped client code, which an analyst can read and modify. `nrea scan` flags this
// file with NREA-ARCH-001 (architecture advisory) using the policy keyword match.

const BaseSeatPriceCents = 4900;
const VolumeTierTwoThreshold = 10;
const VolumeTierThreeThreshold = 25;
const VolumeTierTwoBps = 800;
const VolumeTierThreeBps = 1500;
const LoyaltyBonusBps = 400;
const AnnualBonusBps = 500;
const MaxDiscountBps = 2200;

const entitlementRanks = { starter: 0, pro: 1, enterprise: 2 };
const featureRanks = {
  "pricing.engine": 0,
  "audit.export": 1,
  "sso.saml": 2,
  "custom.contracts": 2,
};

function isEntitled(tier, feature) {
  return entitlementRanks[tier] >= featureRanks[feature];
}

function checkLicense(licenseKey) {
  // A client-side check like this can always be patched by the user.
  return typeof licenseKey === "string" && licenseKey.length > 0;
}

function computeQuote(seats, tier, annual, loyalty) {
  const subtotalCents = seats * BaseSeatPriceCents;
  let rateBps = seats >= VolumeTierThreeThreshold ? VolumeTierThreeBps : seats >= VolumeTierTwoThreshold ? VolumeTierTwoBps : 0;
  if (loyalty) rateBps += LoyaltyBonusBps;
  if (annual) rateBps += AnnualBonusBps;
  rateBps = Math.min(rateBps, MaxDiscountBps);
  const discountCents = Math.floor((subtotalCents * rateBps + 5000) / 10000);
  return { tier, subtotalCents, discountRateBps: rateBps, discountCents, totalCents: subtotalCents - discountCents };
}

if (process.argv[1] && process.argv[1].endsWith("app.mjs")) {
  const quote = computeQuote(12, "pro", true, true);
  console.log(
    JSON.stringify({
      ...quote,
      entitled: isEntitled("pro", "audit.export"),
      licenseOk: checkLicense("synthetic-demo-key"),
    }),
  );
}
