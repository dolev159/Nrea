# JavaScript and TypeScript release validation

Status: **Supported** for directory scanning, source-map detection, and virtualization of JavaScript marked `// nrea-vm`.

## What NREA inspects

- `src/**/*.ts`, `src/**/*.js`, JSON source maps, inline source maps
- `config/dev.json` and internal notes
- Architecture keywords in shipped text

`nrea harden` can call Terser or javascript-obfuscator when those tools are installed. Obfuscation did not stop reconstruction of small synthetic functions in prior measurements. Virtualization applies only to the marked subset.

## Sample

```bash
bash examples/javascript/validate.sh
```

MEASURED on Linux, `nrea 1.2.0`: **5 → 0** findings. `logic/rules.js` becomes `logic/rules.js.nreavm`.

## Remediation

1. Publish the bundler output, not `src/` and not `.map` files.
2. Confirm no inline `sourceMappingURL=data:` remains.
3. Move license and pricing authority to a server.
