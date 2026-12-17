#!/usr/bin/env bash
# Run the ELF fixture self-tests on Linux or WSL.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
passed=0
total=0
for rel in \
  baseline/linux/native-audit-debug.elf \
  baseline/linux/native-audit-symbols.elf \
  baseline/linux/native-audit-debuglink.elf \
  stripped/linux/native-audit-stripped.elf; do
  total=$((total + 1))
  out="$("$ROOT/release/$rel" --self-test)"
  if [ "$out" != "PASS 5/5 checks" ]; then
    echo "FAIL $rel: $out"
    exit 1
  fi
  passed=$((passed + 1))
  echo "ok $(basename "$rel") (self-test): $out"
done
echo "native-audit-demo ELF self-test: $passed/$total checks passed"
