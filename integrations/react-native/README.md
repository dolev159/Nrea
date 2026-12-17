# React Native release checks: Hermes canaries

**EXPERIMENTAL, development only.** This separate Python adapter checks the directory you intend to distribute, not just the compiler output. For an authorized first-party test build, give every bundle a harmless public canary in a retained string and place distinct synthetic markers in the checkout directory name and the rule you want to keep server-side. Do not pass real secrets: command arguments may be visible in logs.

```sh
python3 integrations/react-native/check_hermes.py path/to/release \
  --control NREA_PUBLIC_BUILD_CONTROL \
  --forbid NREA_CHECKOUT_CANARY --forbid NREA_PRIVATE_PRICE_BAND
```

- **Exit 0**: every recognized bundle has the control, no forbidden literal or `.map` file found. This is not a clean bill of health.
- **Exit 1**: findings. `hits` follows `--forbid` order, counting files, not occurrences. Check `bundle_files` versus `other_files`. Archive maps privately and remove authoritative decisions from the client; rerun on the actual distribution.
- **Exit 2**: incomplete or usage error. Empty, corrupt, unsupported or over-budget inputs cannot count as protection. Require every expected bundle separately in your packaging manifest: this tool cannot know a missing module's name.

Use 1–16 distinct non-overlapping forbidden markers and one control, each 8–128 ASCII letters, digits, `_` or `-`. Reads raw ASCII and UTF-16LE substrings in all files, not encoded, compressed, escaped or fragmented equivalents. All `.map` filenames trigger the packaging policy regardless of contents. Recognizes `.bundle`, `.jsbundle`, `.hbc` and Hermes magic. Checks the observed HBC 98 envelope (magic, version, file length, trailing SHA-1 checksum for corruption only); not a bytecode validator, authenticator or decompiler. Use an immutable, unpackaged directory under trusted parents. No links or special files. Limits: depth 12, 2,048 entries, 32 MiB per file, 128 MiB total. Nothing executed by the checker.

## Reproduce on Linux x64

```sh
python3 integrations/react-native/test_check_hermes.py
tools_dir=$(mktemp -d)
npm install --prefix "$tools_dir" --ignore-scripts --no-fund --no-audit hermes-compiler@250829098.0.19
python3 integrations/react-native/replay.py "$tools_dir/node_modules/hermes-compiler/hermesc/linux64-bin/hermesc"
```

The replay invokes a trusted compiler only on its own synthetic JavaScript. It runs the actual checker CLI and requires the expected exit codes and file counts. [Raw results](../../benchmarks/raw/hermes-demo/replay.json) include compiler and bundle hashes. **MEASURED**: two differently named checkout directories per variant, one bundle each, all compiled with `-O`. Columns count releases with a hit; equality compares the two bundles, not sidecars.

| Variant | Checkout in bundle | Checkout in other files | Price marker in bundle | Equal bundle hashes |
|---|---:|---:|---:|---|
| `-g2` | 2/2 | 0/2 | 2/2 | no |
| `-g2 -output-source-map`, published map | 0/2 | 2/2 | 2/2 | yes |
| Same, private map | 0/2 | 0/2 | 2/2 | yes |
| `-g0` | 0/2 | 0/2 | 2/2 | yes |
| Thin client, `-g0` | 0/2 | 0/2 | 0/2 | yes |

The thin source omits the price marker by design. It is a negative control, not a running backend. Equal bundle hashes did not exclude checkout exposure in the public map. **NOT MEASURED**: inference, rule recovery, Metro, APK/IPA integration, device execution, performance or other HBC versions. Next: check a first-party Metro release and its final packaged file inventory.
