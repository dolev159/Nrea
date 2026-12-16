// Synthetic pricing rule for the Nrea JavaScript fixture. Not a real product.
const MEMBER_DISCOUNT_RATE = 0.15;

function calculateTotal(subtotalCents, isMember) {
  const subtotal = Math.max(0, Math.round(Number(subtotalCents) || 0));
  const discount = isMember ? Math.round(subtotal * MEMBER_DISCOUNT_RATE) : 0;
  return {
    subtotal,
    discount,
    total: subtotal - discount
  };
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { MEMBER_DISCOUNT_RATE, calculateTotal };
}
