# NREA configuration templates

Copy these files into your project and edit them. CLI flags always override config values.

| File | Use |
|---|---|
| `nrea.config.json` | Default local scan gate: standard profile, fail on high. Copy to the working directory as `nrea.config.json`, or pass `--config configs/nrea.config.json`. |
| `nrea.config.ci.json` | CI gate: game policy, fail on high, fail closed on incomplete scans. |
| `nrea.config.strict.json` | Hardened profile, fail on medium, require complete scans. Pair with signed `protect`/`verify`. |
| `policies/game.policy.json` | Starter policy from `nrea init --preset game`. |
| `policies/app.policy.json` | Starter policy from `nrea init --preset app`. |
| `policies/agent.policy.json` | Starter policy from `nrea init --preset agent`. |
| `policies/strict.policy.json` | Starter policy from `nrea init --preset strict`. |

## Copy-paste

```bash
cargo build --release -p nrea-cli
export PATH="$PWD/target/release:$PATH"
nrea --config configs/nrea.config.json scan fixtures/sample-game
```

That scan exits 1 because `fixtures/sample-game` is a leaky sample. Point the same command at the directory you intend to ship.

CI:

```bash
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
nrea --config configs/nrea.config.ci.json scan examples/javascript/release --json "$work/nrea-report.json"
```

That CI scan also exits 1 on the leaky JavaScript sample.

Signed release:

```bash
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
nrea --no-config keygen --out "$work/private.json" --public-out "$work/public.json"
nrea --no-config protect fixtures/sample-game --output "$work/protected" --policy configs/policies/strict.policy.json --sign-key "$work/private.json"
nrea --no-config verify "$work/protected" --public-key "$work/public.json" --require-signature
```

Keep `private.json` out of the release and out of git. Treat committed config and policy files as trusted input: in CI, pass explicit `--fail-on` / `--policy` flags or a config path from a trusted branch.

Schema: [`schemas/config.schema.json`](../schemas/config.schema.json), [`schemas/policy.schema.json`](../schemas/policy.schema.json).
