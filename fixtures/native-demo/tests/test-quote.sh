#!/usr/bin/env bash
# Functional checks for the synthetic native quote fixture.
# Usage: bash tests/test-quote.sh <binary> [<binary> ...]
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "usage: $0 <quote-binary> [<quote-binary> ...]" >&2
  exit 2
fi

check_vector() {
  local bin="$1"
  local args="$2"
  local expected="$3"
  local got
  got="$("$bin" --quote $args)"
  if [ "$got" != "$expected" ]; then
    echo "FAIL: $bin --quote $args" >&2
    echo "  expected: $expected" >&2
    echo "  got:      $got" >&2
    exit 1
  fi
}

for bin in "$@"; do
  test -x "$bin"
  "$bin" --self-test >/dev/null

  check_vector "$bin" "5 0 0 0" \
    '{"seats":5,"tier":"starter","annual":0,"loyalty":0,"term_months":1,"subtotal_cents":14500,"volume_discount_cents":0,"annual_discount_cents":0,"loyalty_discount_cents":0,"total_cents":14500,"per_seat_cents":2900,"entitlement":"valid","fingerprint":"987272f6"}'
  check_vector "$bin" "12 1 1 2" \
    '{"seats":12,"tier":"team","annual":1,"loyalty":2,"term_months":12,"subtotal_cents":777600,"volume_discount_cents":38880,"annual_discount_cents":110808,"loyalty_discount_cents":25116,"total_cents":602796,"per_seat_cents":50233,"entitlement":"valid","fingerprint":"341db487"}'
  check_vector "$bin" "75 2 1 3" \
    '{"seats":75,"tier":"business","annual":1,"loyalty":3,"term_months":12,"subtotal_cents":8010000,"volume_discount_cents":801000,"annual_discount_cents":1081350,"loyalty_discount_cents":367659,"total_cents":5759991,"per_seat_cents":76800,"entitlement":"valid","fingerprint":"223c7c2f"}'
  check_vector "$bin" "250 3 1 5" \
    '{"seats":250,"tier":"enterprise","annual":1,"loyalty":5,"term_months":12,"subtotal_cents":44700000,"volume_discount_cents":6705000,"annual_discount_cents":5699250,"loyalty_discount_cents":3229575,"total_cents":29066175,"per_seat_cents":116265,"entitlement":"valid","fingerprint":"b7a14a88"}'
  check_vector "$bin" "25 0 1 5" \
    '{"seats":25,"tier":"starter","annual":1,"loyalty":5,"term_months":12,"subtotal_cents":870000,"volume_discount_cents":43500,"annual_discount_cents":123975,"loyalty_discount_cents":70253,"total_cents":632272,"per_seat_cents":25291,"entitlement":"valid","fingerprint":"d463f868"}'
  check_vector "$bin" "26 0 1 0" \
    '{"seats":26,"tier_index":0,"annual":1,"loyalty":0,"entitlement":"denied","total_cents":0,"fingerprint":null}'

  # Invalid CLI arguments must exit 2.
  set +e
  "$bin" --quote 5 0 0 >/dev/null 2>&1
  rc=$?
  "$bin" --quote 5 0 0 xyz >/dev/null 2>&1
  rc2=$?
  set -e
  if [ "$rc" -ne 2 ] || [ "$rc2" -ne 2 ]; then
    echo "FAIL: $bin invalid argument exit codes: $rc, $rc2 (expected 2, 2)" >&2
    exit 1
  fi
  echo "functional tests OK: $bin"
done

if [ "$#" -ge 2 ]; then
  first="$1"
  shift
  for other in "$@"; do
    for args in "5 0 0 0" "12 1 1 2" "75 2 1 3" "250 3 1 5" "25 0 1 5" "26 0 1 0" "0 0 0 0" "5 9 0 0" "5 0 2 0" "5 0 0 9"; do
      if [ "$("$first" --quote $args)" != "$("$other" --quote $args)" ]; then
        echo "FAIL: output differs between $first and $other for --quote $args" >&2
        exit 1
      fi
    done
  done
  echo "cross-binary output equivalence OK"
fi
