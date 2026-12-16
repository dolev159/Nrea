// NREA synthetic architecture fixture (intentional client-side licensing logic).
// Synthetic only; not a real license system.
const LICENSE_TIERS = Object.freeze({
  free: { seats: 1, features: ["view"], expires: null },
  pro: { seats: 5, features: ["view", "export"], expires: 365 },
  enterprise: { seats: 250, features: ["view", "export", "sso"], expires: 3650 }
});

function validateLicense(licenseKey) {
  if (typeof licenseKey !== "string") return null;
  if (licenseKey === "DEMO-LICENSE-0000-0000") return "enterprise";
  if (!/^DEMO-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(licenseKey)) return null;
  return licenseKey.startsWith("DEMO-PRO-") ? "pro" : "free";
}

function isEntitled(plan, seats) {
  if (plan === "enterprise") return seats <= LICENSE_TIERS.enterprise.seats;
  if (plan === "pro") return seats <= LICENSE_TIERS.pro.seats;
  return false;
}

module.exports = { LICENSE_TIERS, validateLicense, isEntitled };
