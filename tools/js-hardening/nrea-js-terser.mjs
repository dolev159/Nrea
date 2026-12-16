// NREA hardening wrapper around Terser (BSD-2-Clause).
// Usage: node nrea-js-terser.mjs <input.js> <output.js>
// Applies compress + toplevel identifier mangling. No dead-code tricks, no debugger traps.
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { minify } from 'terser';

const require = createRequire(import.meta.url);
const pkg = require('terser/package.json');
const [, , input, output] = process.argv;
if (!input || !output) {
  console.error('usage: node nrea-js-terser.mjs <input.js> <output.js>');
  process.exit(2);
}
const code = readFileSync(input, 'utf8');
const result = await minify(code, {
  compress: { passes: 2 },
  mangle: { toplevel: true },
  module: true,
  format: { comments: false }
});
if (!result || typeof result.code !== 'string') {
  console.error('terser produced no output');
  process.exit(1);
}
writeFileSync(output, result.code, 'utf8');
console.log(JSON.stringify({
  tool: 'terser',
  version: pkg.version,
  bytes_in: Buffer.byteLength(code),
  bytes_out: Buffer.byteLength(result.code)
}));
