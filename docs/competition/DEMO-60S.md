# 60-second demo

Prerequisite: `cargo build --release -p nrea-cli`. Compile time is outside the 60 seconds.

Sample-game path:

```bash
bash scripts/demo_60s.sh ./target/release/nrea
```

Wave 2 MEASURED this on 2026-12-20 with `nrea 1.3.1`:

```text
BEFORE  nrea scan fixtures/sample-game
scanned 11 files (1351 bytes) in 'sample-game': 7 findings (critical 0, high 3, medium 2, low 2, info 0)
policy gate: 3 finding(s) at or above 'high'
  findings: 7  high=3  complete=True

PROTECT  nrea protect fixtures/sample-game --output protected --vm --sign-key private.json
virtualized 3 logic file(s) into signed bytecode modules
protected 'sample-game' -> 'protected': copied 6 files (852 bytes), removed 3, archived 2, manifest written: true, signed: true
findings: 7 -> 0

AFTER   nrea scan protected
scanned 12 files (546366 bytes) in 'protected': 0 findings (critical 0, high 0, medium 0, low 0, info 0)

RUN     nrea vm run protected/logic/license.nrea.nreavm --func check_license --arg 424242
  check_license(424242) = 1

VERIFY  nrea verify protected --public-key public.json --require-signature
verify 'protected': OK (expected 6, verified 6, missing 0, modified 0, unexpected 0, signature: valid, trusted)

TAMPER  flip one byte in protected/game.dat
verify 'protected': FAILED (expected 6, verified 5, missing 0, modified 1, unexpected 0, signature: valid, trusted)
  tamper detected (exit 1)

DEMO_60S: PASS
```

Real-world 60-second variant: build Atlas Board, scan, protect, smoke. Full nine-step capture: [DEMO-3MIN.md](DEMO-3MIN.md).
