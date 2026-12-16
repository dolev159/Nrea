'use strict';
// Functional compatibility test for the WASM release (release/loader.js + app.wasm)
// and the JS baseline equivalent (baseline/loader.js + app.js).
// Usage: node fixtures/js-protect-demo-wasm/test.js [release-dir]
const assert = require('node:assert');
const path = require('node:path');

const targetDir = path.resolve(process.argv[2] || path.join(__dirname, 'release'));
const loaderPath = path.join(targetDir, 'loader.js');
const mod = require(loaderPath);
let checks = 0;

function check(name, fn) {
  try {
    fn();
  } catch (err) {
    console.error(`SELF-TEST FAIL check=${name} error=${err && err.message ? err.message : err}`);
    process.exit(1);
  }
  checks += 1;
}

function quote(seats, tierIndex, annual, loyaltyMonths) {
  return mod.computeQuote(seats, tierIndex, annual, loyaltyMonths);
}

// ---- computeQuote: full result objects ----
check('quote1', () => {
  assert.deepStrictEqual(quote(12, 1, false, 30), {
    seats: 12, subtotalCents: 58800, discountCents: 11760, totalCents: 47040, discountBps: 2000
  });
});
check('quote2', () => {
  assert.deepStrictEqual(quote(30, 2, true, 6), {
    seats: 30, subtotalCents: 1764000, discountCents: 388080, totalCents: 1375920, discountBps: 2200
  });
});
check('quote3', () => {
  assert.deepStrictEqual(quote(3, 0, false, 0), {
    seats: 3, subtotalCents: 14700, discountCents: 0, totalCents: 14700, discountBps: 0
  });
});
check('quote4', () => {
  assert.deepStrictEqual(quote(25, 1, false, 24), {
    seats: 25, subtotalCents: 122500, discountCents: 26950, totalCents: 95550, discountBps: 2200
  });
});
check('quote5', () => {
  assert.deepStrictEqual(quote(10, 1, false, 0), {
    seats: 10, subtotalCents: 49000, discountCents: 7840, totalCents: 41160, discountBps: 1600
  });
});
check('quote6', () => {
  assert.deepStrictEqual(quote(40, 2, true, 36), {
    seats: 40, subtotalCents: 2352000, discountCents: 517440, totalCents: 1834560, discountBps: 2200
  });
});
check('quote7', () => {
  assert.deepStrictEqual(quote(20, 0, true, 24), {
    seats: 20, subtotalCents: 1176000, discountCents: 199920, totalCents: 976080, discountBps: 1700
  });
});
check('quote8-fractional-seats', () => {
  assert.deepStrictEqual(quote(12.6, 1, false, 0), {
    seats: 13, subtotalCents: 63700, discountCents: 10192, totalCents: 53508, discountBps: 1600
  });
});
check('quote9-unknown-tier', () => {
  assert.deepStrictEqual(quote(5, 9, false, 0), {
    seats: 5, subtotalCents: 24500, discountCents: 0, totalCents: 24500, discountBps: 0
  });
});
check('quote10-clamp-low', () => {
  assert.deepStrictEqual(quote(-5, 1, false, 0), {
    seats: 1, subtotalCents: 4900, discountCents: 392, totalCents: 4508, discountBps: 800
  });
});
check('quote11-clamp-high', () => {
  assert.deepStrictEqual(quote(999, 0, false, 0), {
    seats: 500, subtotalCents: 2450000, discountCents: 367500, totalCents: 2082500, discountBps: 1500
  });
});

// ---- isEntitled: booleans ----
check('entitled-starter-pricing', () => assert.strictEqual(mod.isEntitled(0, 0), true));
check('not-entitled-starter-audit', () => assert.strictEqual(mod.isEntitled(0, 1), false));
check('entitled-pro-audit', () => assert.strictEqual(mod.isEntitled(1, 1), true));
check('not-entitled-pro-sso', () => assert.strictEqual(mod.isEntitled(1, 2), false));
check('entitled-enterprise-sso', () => assert.strictEqual(mod.isEntitled(2, 2), true));
check('entitled-enterprise-custom', () => assert.strictEqual(mod.isEntitled(2, 3), true));
check('unknown-feature-false', () => assert.strictEqual(mod.isEntitled(1, 99), false));
check('unknown-tier-false', () => assert.strictEqual(mod.isEntitled(9, 0), false));

console.log(`SELF-TEST PASS checks=${checks} target=${path.basename(targetDir)}`);
