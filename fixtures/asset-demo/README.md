# NREA asset-demo fixture

Synthetic, small release directory for exercising the asset distribution
metadata workflow (`nrea assets manifest` and `nrea assets verify`).

| File | Policy classification | Sensitivity | Distribution |
| --- | --- | --- | --- |
| `README.txt` | `assets.public_globs` (`**/*.txt`) | `public` | `public` |
| `README.md` | `assets.public_globs` (`**/*.md`) | `public` | `public` |
| `assets/level1.dat` | `assets.internal_globs` (`**/*.dat`) | `internal` | `authenticated` |
| `assets/private-design.dat` | `assets.sensitive_globs` (`**/*private*`) | `sensitive` | `private` |
| `config/prod.json` | no rule matched | `unknown` | `authenticated` |

All content is synthetic and contains no real credentials.

```sh
# Build the manifest in the fixture root (writes nrea-assets.json)
nrea assets manifest fixtures/asset-demo

# Verify it (unsigned: integrity only)
nrea assets verify fixtures/asset-demo

# Sign with a throwaway key kept outside the repository
nrea keygen --out /tmp/nrea-asset-key.json --public-out /tmp/nrea-asset-pub.json
nrea assets manifest fixtures/asset-demo --sign-key /tmp/nrea-asset-key.json
nrea assets verify fixtures/asset-demo --public-key /tmp/nrea-asset-pub.json --require-signature
```

See [`docs/asset-protection.md`](../../docs/asset-protection.md) for the full
classification model, authenticated-delivery guidance, and limitations.
Raw evidence from the demo run lives in `benchmarks/raw/asset-demo/`.
