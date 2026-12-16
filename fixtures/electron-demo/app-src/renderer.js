"use strict";

// Synthetic renderer helper (browser-side formatting logic).
function formatPrice(cents) {
  return `$${(Number(cents) / 100).toFixed(2)}`;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { formatPrice };
}
