#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const release = process.argv[2];
if (!release) {
  console.error("usage: smoke.js <release-dir>");
  process.exit(2);
}

function loadRules(dir) {
  const candidates = [
    path.join(dir, "js", "rules.js"),
    path.join(dir, "rules.js"),
  ];
  const file = candidates.find((candidate) => fs.existsSync(candidate));
  if (!file) {
    throw new Error("compiled rules.js missing from release");
  }
  const source = fs.readFileSync(file, "utf8").replace(/export /g, "");
  const context = { module: { exports: {} }, exports: {} };
  vm.createContext(context);
  vm.runInContext(
    `${source}\nmodule.exports = { growPlot, harvestScore, canUnlockGate };`,
    context
  );
  return context.module.exports;
}

const rules = loadRules(release);
const plots = [rules.growPlot(4, 3), rules.growPlot(5, 4), rules.growPlot(6, 5)];
const score = rules.harvestScore(plots);
if (score !== 69) {
  throw new Error(`unexpected harvest score ${score}`);
}
if (!rules.canUnlockGate(score) || rules.canUnlockGate(10)) {
  throw new Error("gate rule mismatch");
}
if (!fs.existsSync(path.join(release, "index.html"))) {
  throw new Error("index.html missing");
}
console.log(`ORBIT_GARDEN_PASS score=${score}`);
