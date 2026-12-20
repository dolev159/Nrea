#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

async function load(dir) {
  const bytes = fs.readFileSync(path.join(dir, "prism.wasm"));
  const { instance } = await WebAssembly.instantiate(bytes);
  return instance.exports;
}

async function main() {
  const dir = process.argv[2] || __dirname;
  const api = await load(dir);
  const mixed = api.mix(4, 5);
  const open = api.gate(7);
  const shut = api.gate(3);
  if (mixed !== 23 || open !== 1 || shut !== 0) {
    throw new Error(`PRISM_FAIL mix=${mixed} open=${open} shut=${shut}`);
  }
  console.log(`PRISM_GATE_PASS mix=${mixed}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
