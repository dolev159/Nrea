# GOAL — NREA v0.1.0

**NREA — Protect. Verify. Prove.**

Build a free, local-first, open-source software-protection platform for the AI era that:

1. Finds unintended intellectual-property exposure in release artifacts (source, symbols, source maps,
   dev configs, internal docs, metadata, secret patterns, sensitive assets).
2. Safely and reversibly hardens releases in a staging copy (never editing originals), with dry-run,
   action logs, private symbol/map archive, and deterministic manifests + optional Ed25519 signatures.
3. Verifies integrity and detects tampering with clear reports.
4. Measures reconstruction resistance on first-party synthetic fixtures with honest labels
   (MEASURED / MODELED / NOT MEASURED), without prompt injection or analyzer disruption.
5. Ships usable integrations (.NET MSBuild, Unity package marked experimental until a real Unity build
   verifies it, JS wrapper, GitHub Action) and professional JSON/SARIF/HTML reports.
6. Stays strictly defensive: no malware concealment, anti-debug/anti-VM, analyzer interference,
   credential theft, DRM bypass, exploit/cheat tooling, or kernel components.

Success = working software with verified evidence, accurate support matrix, and honest limitations,
not a skeleton or inflated claims.
