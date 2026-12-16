"use strict";

// Synthetic Electron main-process entry. The Electron runtime is not bundled
// with this fixture; the file runs under plain Node for verification.

const { LICENSE_TIERS, calculateTotal, isValidLicenseKey } = require("./src/pricing");

function createWindowPlan() {
  return {
    width: 1024,
    height: 720,
    webPreferences: { contextIsolation: true, nodeIntegration: false }
  };
}

function runDemo() {
  return {
    app: "nrea-electron-demo",
    plan: createWindowPlan(),
    total: calculateTotal(1200, true),
    licenseTier: LICENSE_TIERS.pro,
    licenseKeyAccepted: isValidLicenseKey("DEMO-1234-ABCD")
  };
}

if (require.main === module) {
  process.stdout.write(`${JSON.stringify(runDemo())}\n`);
}

module.exports = { createWindowPlan, runDemo, calculateTotal, LICENSE_TIERS };
