# Sample game release

Bundled first-party fixture for the 60-second NREA quickstart:

```bash
nrea scan fixtures/sample-game
nrea protect fixtures/sample-game --output /tmp/nrea-protected --vm --sign-key /tmp/nrea-private.json
nrea verify /tmp/nrea-protected --public-key /tmp/nrea-public.json --require-signature
```

`logic/license.nrea`, `logic/rules.js`, and `logic/score.wasm` are virtualized by `nrea protect --vm`.
