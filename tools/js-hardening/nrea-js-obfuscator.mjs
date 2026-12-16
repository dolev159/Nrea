// NREA hardening wrapper around javascript-obfuscator (BSD-2-Clause).
// Usage: node nrea-js-obfuscator.mjs <input.js> <output.js>
// Deterministic options (fixed seed). Defensive boundaries: debugProtection, selfDefending,
// deadCodeInjection, and disableConsoleOutput are all explicitly disabled (no anti-debug or
// analyzer-disruption tricks).
//
// Optional research profiles (set env NREA_JS_OBFUSCATOR_PROFILE=strong1|strong2|strong3|strong4):
//   strong1  stronger control-flow flattening + RC4 string array + function wrappers
//   strong2  strong1 + string-array calls transform + hexadecimal indexes + chained wrappers (target node)
//   strong3  Terser pre-minify (same options as nrea-js-terser.mjs) then strong2 options (different seed)
//   strong4  strong2 + mangled identifiers + mixed base64/rc4 string encoding (different seed)
// When the variable is unset the default options and output are unchanged (backwards compatible).
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import JavaScriptObfuscator from 'javascript-obfuscator';
import { minify } from 'terser';

const require = createRequire(import.meta.url);
const pkg = require('javascript-obfuscator/package.json');
const [, , input, output] = process.argv;
if (!input || !output) {
  console.error('usage: node nrea-js-obfuscator.mjs <input.js> <output.js>');
  process.exit(2);
}

const baseOptions = {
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
};

const strong1Options = {
  ...baseOptions,
  controlFlowFlatteningThreshold: 1.0,
  identifierNamesGenerator: 'hexadecimal',
  splitStrings: true,
  splitStringsChunkLength: 4,
  stringArray: true,
  stringArrayEncoding: ['rc4'],
  stringArrayRotate: true,
  stringArrayShuffle: true,
  stringArrayThreshold: 1.0,
  stringArrayWrappersType: 'function',
  stringArrayWrappersCount: 2,
  target: 'node',
  transformObjectKeys: true,
  numbersToExpressions: true,
  renameGlobals: false,
  seed: 20261216
};

const strong2Options = {
  ...strong1Options,
  stringArrayCallsTransform: true,
  stringArrayCallsTransformThreshold: 1.0,
  stringArrayIndexesType: ['hexadecimal-number'],
  stringArrayIndexShift: true,
  stringArrayWrappersChainedCalls: true,
  stringArrayWrappersParametersMaxCount: 2,
  target: 'node',
  seed: 20261216
};

const profiles = Object.freeze({
  strong1: { options: strong1Options, preMinify: false },
  strong2: { options: strong2Options, preMinify: false },
  strong3: { options: { ...strong2Options, seed: 20261217 }, preMinify: true },
  strong4: {
    options: {
      ...strong2Options,
      identifierNamesGenerator: 'mangled',
      stringArrayEncoding: ['base64', 'rc4'],
      seed: 20261218
    },
    preMinify: false
  }
});

const profileName = process.env.NREA_JS_OBFUSCATOR_PROFILE || '';
let profile = null;
if (profileName !== '') {
  if (!Object.hasOwn(profiles, profileName)) {
    const safeName = profileName.replace(/[^\x20-\x7e]/g, '?').slice(0, 40);
    console.error(
      `unknown NREA_JS_OBFUSCATOR_PROFILE '${safeName}' (expected strong1|strong2|strong3|strong4)`
    );
    process.exit(2);
  }
  profile = profiles[profileName];
}

let code = readFileSync(input, 'utf8');
const bytesIn = Buffer.byteLength(code);
if (profile && profile.preMinify) {
  const minified = await minify(code, {
    compress: { passes: 2 },
    mangle: { toplevel: true },
    module: true,
    format: { comments: false }
  });
  if (!minified || typeof minified.code !== 'string') {
    console.error('terser produced no output');
    process.exit(1);
  }
  code = minified.code;
}

const options = profile ? profile.options : baseOptions;
const result = JavaScriptObfuscator.obfuscate(code, options);
const out = result.getObfuscatedCode();
writeFileSync(output, out, 'utf8');
const meta = {
  tool: 'javascript-obfuscator',
  version: pkg.version,
  bytes_in: bytesIn,
  bytes_out: Buffer.byteLength(out)
};
if (profileName !== '') meta.profile = profileName;
console.log(JSON.stringify(meta));
