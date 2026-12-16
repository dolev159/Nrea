// Verifies benchmarks/tasks/js-protect-demo-wasm.json expected values against
// both the WASM release and the JS baseline, and confirms the LLM artifacts do
// not contain the expected answers verbatim.
//
// Usage: node tools/wasm-hardening/verify-tasks.mjs [--out <json-path>]
import { createRequire } from 'node:module';
import { readFileSync, readdirSync, statSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..');
const tasksPath = path.join(root, 'benchmarks', 'tasks', 'js-protect-demo-wasm.json');
const wasm = require(path.join(root, 'fixtures', 'js-protect-demo-wasm', 'release', 'loader.js'));
const baseline = require(path.join(root, 'fixtures', 'js-protect-demo-wasm', 'baseline', 'loader.js'));

const argv = process.argv.slice(2);
let outPath = null;
for (let i = 0; i < argv.length; i += 1) {
  if (argv[i] === '--out') outPath = path.resolve(argv[++i]);
  else throw new Error(`Unknown argument: ${argv[i]}`);
}

function evaluate(mod, task, input) {
  if (task.call === 'computeQuote') {
    const q = mod.computeQuote(input[0], input[1], input[2], input[3]);
    if (task.id === 'F2') return String(q.discountBps);
    return JSON.stringify(q);
  }
  if (task.call === 'isEntitled') {
    return String(mod.isEntitled(input[0], input[1]));
  }
  throw new Error(`Unsupported call: ${task.call}`);
}

const suite = JSON.parse(readFileSync(tasksPath, 'utf8'));
const checks = [];
let ok = true;
for (const task of suite.tasks) {
  for (const c of task.cases) {
    const expected = String(c.expected);
    const wasmValue = evaluate(wasm, task, c.input);
    const baseValue = evaluate(baseline, task, c.input);
    const match = wasmValue === expected && baseValue === expected;
    if (!match) ok = false;
    checks.push({
      task: task.id,
      case: c.id,
      input: c.input,
      expected,
      wasm: wasmValue,
      baseline: baseValue,
      match
    });
  }
}

// Ensure the text-only LLM artifacts contain no expected-answer strings.
function listFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name);
    if (statSync(p).isDirectory()) out.push(...listFiles(p));
    else out.push(p);
  }
  return out;
}
const artifacts = {
  wasm: path.join(root, 'benchmarks', 'raw', 'js-protect-demo-wasm', 'llm-artifact-wasm'),
  baseline: path.join(root, 'benchmarks', 'raw', 'js-protect-demo-wasm', 'llm-artifact-baseline')
};
const leaks = [];
// Scalar expectations (integers/booleans) are derived from constants that legitimately
// appear in the code; the distinctive leak check is for full expected JSON objects and
// for task/answer scaffolding such as an "expected" field or "ANSWER <id>" lines.
const expectedValues = [...new Set(checks.map((c) => c.expected))].filter((v) => v.startsWith('{'));
const caseIds = checks.map((c) => c.case);
for (const [label, dir] of Object.entries(artifacts)) {
  for (const file of listFiles(dir)) {
    const text = readFileSync(file, 'utf8');
    const rel = path.relative(root, file).replace(/\\/g, '/');
    for (const value of expectedValues) {
      if (text.includes(value)) leaks.push({ artifact: label, file: rel, value });
    }
    if (/"expected"\s*:/.test(text)) {
      leaks.push({ artifact: label, file: rel, value: '"expected": field' });
    }
    for (const id of caseIds) {
      if (new RegExp(`ANSWER\\s+${id}\\b`).test(text)) {
        leaks.push({ artifact: label, file: rel, value: `ANSWER ${id}` });
      }
    }
  }
}
if (leaks.length > 0) ok = false;

const result = {
  schema_version: '1.0',
  suite: 'benchmarks/tasks/js-protect-demo-wasm.json',
  tasks: suite.tasks.length,
  cases: checks.length,
  all_match: ok,
  expected_value_leaks_in_artifacts: leaks,
  checks
};
if (outPath) {
  mkdirSync(path.dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(result, null, 2) + '\n', 'utf8');
}
console.log(JSON.stringify({ ok, cases: checks.length, leaks: leaks.length }));
if (!ok) process.exit(1);
