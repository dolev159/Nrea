// NREA hardening wrapper around javascript-obfuscator (BSD-2-Clause).
// Usage: node nrea-js-obfuscator.mjs <input.js> <output.js>
// Deterministic options (fixed seed). Defensive boundaries: debugProtection, selfDefending,
// deadCodeInjection, and disableConsoleOutput are all explicitly disabled (no anti-debug or
// analyzer-disruption tricks).
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import JavaScriptObfuscator from 'javascript-obfuscator';

const require = createRequire(import.meta.url);
const pkg = require('javascript-obfuscator/package.json');
const [, , input, output] = process.argv;
if (!input || !output) {
  console.error('usage: node nrea-js-obfuscator.mjs <input.js> <output.js>');
  process.exit(2);
}
const code = readFileSync(input, 'utf8');
const result = JavaScriptObfuscator.obfuscate(code, {
  compact: true,
  controlFlowFlattening: true,
  controlFlowFlatteningThreshold: 0.5,
  deadCodeInjection: false,
  debugProtection: false,
  disableConsoleOutput: false,
  identifierNamesGenerator: 'hexadecimal',
  log: false,
  numbersToExpressions: true,
  renameGlobals: false,
  selfDefending: false,
  simplify: true,
  splitStrings: true,
  splitStringsChunkLength: 5,
  stringArray: true,
  stringArrayEncoding: ['base64'],
  stringArrayRotate: true,
  stringArrayShuffle: true,
  stringArrayThreshold: 0.75,
  transformObjectKeys: true,
  unicodeEscapeSequence: false,
  seed: 20261216
});
const out = result.getObfuscatedCode();
writeFileSync(output, out, 'utf8');
console.log(JSON.stringify({
  tool: 'javascript-obfuscator',
  version: pkg.version,
  bytes_in: Buffer.byteLength(code),
  bytes_out: Buffer.byteLength(out)
}));
