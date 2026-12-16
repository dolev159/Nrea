'use strict';
// Functional compatibility test for fixtures/js-protect-demo/release/app.js and hardened variants.
// Usage: node fixtures/js-protect-demo/test.js [path-to-app.js]
const assert = require('node:assert');
const path = require('node:path');

const target = path.resolve(process.argv[2] || path.join(__dirname, 'release', 'app.js'));
const mod = require(target);
let checks = 0;

function check(name, fn) {
  fn();
  checks += 1;
}

check('quote1', () => {
  assert.deepStrictEqual(mod.computeQuote(12, 'pro', false, 30), {
    seats: 12,
    subtotalCents: 58800,
    discountCents: 11760,
    totalCents: 47040,
    discountBps: 2000
  });
});
check('quote2', () => {
  assert.deepStrictEqual(mod.computeQuote(30, 'enterprise', true, 6), {
    seats: 30,
    subtotalCents: 1764000,
    discountCents: 388080,
    totalCents: 1375920,
    discountBps: 2200
  });
});
check('quote3', () => {
  assert.deepStrictEqual(mod.computeQuote(3, 'starter', false, 0), {
    seats: 3,
    subtotalCents: 14700,
    discountCents: 0,
    totalCents: 14700,
    discountBps: 0
  });
});
check('quote clamp', () => {
  assert.strictEqual(mod.computeQuote(-5, 'pro', false, 0).seats, 1);
  assert.strictEqual(mod.computeQuote(999, 'pro', false, 0).seats, 500);
});
check('fingerprint1', () => assert.strictEqual(mod.fingerprint('pro', 12), '3bb3b825'));
check('fingerprint2', () => assert.strictEqual(mod.fingerprint('enterprise', 30), 'd850d1e3'));
check('entitled pro audit', () => assert.strictEqual(mod.isEntitled('pro', 'audit.export'), true));
check('not entitled starter audit', () => assert.strictEqual(mod.isEntitled('starter', 'audit.export'), false));
check('entitled enterprise custom', () => assert.strictEqual(mod.isEntitled('enterprise', 'custom.contracts'), true));
check('unknown feature false', () => assert.strictEqual(mod.isEntitled('pro', 'nope'), false));
check('constants', () => {
  assert.strictEqual(mod.BASE_SEAT_CENTS, 4900);
  assert.strictEqual(mod.TIER_RATES.enterprise, 1500);
});

console.log(`SELF-TEST PASS checks=${checks} target=${path.basename(target)}`);
