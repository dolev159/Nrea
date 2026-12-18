# Managed verifier discovery prerequisites

The Java and .NET envelope test is proposed in [the SDK review](https://github.com/dolev159/Nrea/pull/74), not part of main. After integrating that test and `scripts/test_toolchains.py`, apply only this prerequisite change at the checkout root:

```sh
git apply --check docs/proposals/managed-test-tools.patch &&
git apply docs/proposals/managed-test-tools.patch &&
python3 -m unittest discover -s scripts
```

Install the full JDK, .NET SDK and Python test dependencies first. Missing tools must fail the suite before creating the signed fixture. The Java reconstruction suite also needs `javap`. Offline path comparisons do not need Zig or pyelftools; real builds still use the pinned tools. A prerequisite failure is **not** evidence of verifier behavior.
