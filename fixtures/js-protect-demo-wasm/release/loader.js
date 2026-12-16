'use strict';

// Thin plain-JS loader for the NREA WASM-protected pricing/entitlement fixture.
// The rule logic lives in app.wasm (compiled from first-party AssemblyScript);
// this file only instantiates the module and marshals numeric arguments/results.
const fs = require('node:fs');
const path = require('node:path');

const WASM_PATH = path.join(__dirname, 'app.wasm');
const wasmBytes = fs.readFileSync(WASM_PATH);

// Synchronous compile + instantiate (standard WebAssembly API, no imports).
const wasmModule = new WebAssembly.Module(wasmBytes);
const wasmInstance = new WebAssembly.Instance(wasmModule, {});
const wasm = wasmInstance.exports;
const memory = wasm.memory;
const resultPtr = wasm.resultPtr();

const TIER_NAMES = ['starter', 'pro', 'enterprise'];
const FEATURE_NAMES = ['pricing.engine', 'audit.export', 'sso.saml', 'custom.contracts'];
const BASE_SEAT_CENTS = 4900;

function normalizeTier(tierIndex) {
  return tierIndex === 1 ? 1 : tierIndex === 2 ? 2 : 0;
}

function computeQuote(seats, tierIndex, annual, loyaltyMonths) {
  const s = Math.round(Number(seats) || 0) | 0;
  const tier = normalizeTier(tierIndex);
  const annualFlag = annual ? 1 : 0;
  const loyalty = Math.trunc(Number(loyaltyMonths) || 0) | 0;
  wasm.computeQuote(s, tier, annualFlag, loyalty);
  const out = new Int32Array(memory.buffer, resultPtr, 5);
  return {
    seats: out[0],
    subtotalCents: out[1],
    discountCents: out[2],
    totalCents: out[3],
    discountBps: out[4]
  };
}

function isEntitled(tierIndex, featureIndex) {
  const tier = Number.isInteger(tierIndex) && tierIndex >= 0 && tierIndex <= 2 ? tierIndex : -1;
  const feature = Number.isInteger(featureIndex) && featureIndex >= 0 && featureIndex <= 3 ? featureIndex : -1;
  if (tier < 0 || feature < 0) return false;
  return wasm.isEntitled(tier, feature) === 1;
}

if (require.main === module) {
  console.log(JSON.stringify({
    computeQuote: computeQuote(12, 1, false, 30),
    isEntitled: isEntitled(1, 1)
  }));
}

module.exports = {
  computeQuote: computeQuote,
  isEntitled: isEntitled,
  TIER_NAMES: TIER_NAMES,
  FEATURE_NAMES: FEATURE_NAMES,
  BASE_SEAT_CENTS: BASE_SEAT_CENTS
};
