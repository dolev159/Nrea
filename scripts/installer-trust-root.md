# Installer checksums, authenticity, and trust root

The default `install.sh` / `install.ps1` path downloads a release binary and its
`.sha256` sidecar from the same GitHub release channel.

## Integrity versus authenticity

- **SHA-256 verification** checks that the downloaded bytes match the sidecar
  digest. That is an integrity check. A checksum hosted next to the binary does
  **not** prove who published the binary.
- **Cryptographic authenticity** requires signed release metadata
  (`nrea-release-metadata-v1`) verified with a trusted Ed25519 public key.

Installers print both facts after a successful checksum check. Passing
`--metadata` / `-Metadata` without a trust root fails closed.

## Trust root

This repository does **not** commit a publisher private key or a baked-in
publisher public key. The trust root for optional signed-metadata verification
is the public key supplied by the operator:

```text
# POSIX
sh scripts/install.sh --version v1.3.1 \
  --metadata ./nrea-release-metadata.json \
  --metadata-public-key ./trusted-release.pub.pem

# Windows
powershell -File scripts/install.ps1 -Version v1.3.1 `
  -Metadata .\nrea-release-metadata.json `
  -MetadataPublicKey .\trusted-release.pub.pem
```

Obtain the public key out of band from the release owner. Do not treat a key
downloaded from the same release page as an independent trust root unless you
already pinned that key.

`scripts/verify_installer_metadata.py` verifies the metadata signature, requires
the metadata tag to equal the requested version, and requires the installed
asset digest to match the signed asset entry.

## Offline install

```text
sh scripts/install.sh --offline --archive ./nrea-linux-x86_64 --checksum ./nrea-linux-x86_64.sha256
```

Offline mode refuses network downloads and requires a local archive (release
binary or a directory that contains the platform asset) plus a checksum file.
