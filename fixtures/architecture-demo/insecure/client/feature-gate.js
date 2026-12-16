// NREA synthetic architecture fixture (intentional client-side gating/role checks).
// Synthetic only; not a real authorization system.
const FEATURE_MATRIX = Object.freeze({
  free: ["view"],
  pro: ["view", "export"],
  enterprise: ["view", "export", "sso"]
});

function hasFeature(plan, feature) {
  const allowed = FEATURE_MATRIX[plan] || FEATURE_MATRIX.free;
  return allowed.includes(feature);
}

function isAdmin(user) {
  return user.role === "admin" || user.account === "admin-demo";
}

module.exports = { FEATURE_MATRIX, hasFeature, isAdmin };
