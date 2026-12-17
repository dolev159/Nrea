# Check the exact npm tarball before publishing

**EXPERIMENTAL — development only.** A source tree, pack preview and final release are different inputs. Run this standalone Python check on the immutable `.tgz` you intend to distribute. It does not run npm, install dependencies, extract files to disk, evaluate scripts or publish anything.

Keep the reviewed policy outside the package, for example `review.json`:

```json
{"name":"nrea-publish-demo","version":"1.0.0","files":["package.json","index.js"]}
```

```sh
python3 integrations/npm/check_pack.py release.tgz review.json
```

`files` lists **every** permitted and required regular file, including `package.json` and any README or license. Use exact package-relative names, not npm glob patterns. Review the listing from a trusted build before approving it. Optionally include `integrity` in the policy: the full `sha512-…` value from an independently trusted `npm pack --json` record. Don't set it from the candidate being checked. Use the pinned check when promoting the same bytes between stages; changing the version requires explicit review.

- Exit **0**: exact inventory and identity, no policy findings. `pin_matched: false` means no pin was supplied, **not** verification of contents.
- Exit **1**: review unexpected or missing files, identity drift, private flag, shipped `.map`, root `binding.gyp` or `preinstall`/`install`/`postinstall` hooks. Counts omit file names and command text. Narrow the package's `files` field, remove unintended hooks or files and repack. Legitimate hooks and native builds require separate review; this conservative gate still fails them.
- Exit **2**: reject mismatched pin, invalid input, unsupported archive or usage error. Don't silently treat this as an empty scan.

Supports one gzip member (16 MiB compressed, 64 MiB decoded), regular USTAR files under `package/`, at most 4,096 files, 256 KiB per JSON input. Portable subset: ASCII letters, digits, `_@.+-` and `/` separators, no trailing dots, up to 255 path characters. Rejects case collisions, duplicate keys, links, directories, extended headers and special members. Use stable inputs under trusted parents. This is not a general tar validator, dependency review, secret scan, publisher signature, or guarantee of install safety. No check for inline maps or arbitrary code behavior.

## Reproduce

```sh
python3 integrations/npm/test_check_pack.py
python3 integrations/npm/replay.py
```

Only the replay invokes npm, using `pack --offline --ignore-scripts` on temporary first-party fixtures with a separate output directory. [MEASURED with npm 11.19.1](../../benchmarks/raw/npm-demo/replay.json): file counts and SHA-512 values agreed with npm for all four tarballs. The default contained four files including TypeScript and a map; an explicit package `files` list shipped only two. Adding a postinstall hook still triggered the gate. A same-length change kept the same inventory but failed the original pin. No public registry interaction required. Other npm versions, package managers, installation and performance: NOT MEASURED. Next: scope a separate compatibility profile for packages requiring extended headers.
