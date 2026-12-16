"use strict";

// Synthetic pricing/license rules for the NREA Electron/ASAR demo fixture.
// These rules are intentionally client-side so the demo can show why
// entitlement logic belongs on a trusted server.

const MEMBER_DISCOUNT_RATE = 0.15;

const LICENSE_TIERS = Object.freeze({
  free: { seats: 1, monthlyUsd: 0 },
  pro: { seats: 5, monthlyUsd: 29 },
  team: { seats: 25, monthlyUsd: 99 }
});

function calculateTotal(subtotalUsd, isMember) {
  const subtotal = Math.max(0, Math.round(Number(subtotalUsd) || 0));
  const discount = isMember ? Math.round(subtotal * MEMBER_DISCOUNT_RATE) : 0;
  return { subtotal, discount, total: subtotal - discount };
}

function isValidLicenseKey(key) {
  // Synthetic check only: real license validation must happen server-side.
  return typeof key === "string" && /^DEMO-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(key);
}

module.exports = { MEMBER_DISCOUNT_RATE, LICENSE_TIERS, calculateTotal, isValidLicenseKey };
