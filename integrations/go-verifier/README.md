# Go verifier — experimental, development checkout

Use this standard-library package in a trusted installer to check an immutable Linux staging directory **before** promoting it. It does not execute the payload. Build with Go 1.24+ (`os.Root`); tested locally on Linux amd64. Copy this module into your project or use a local `go.mod` replace pointing at this directory. No published Go module version is implied.

```go
import (
    "crypto/ed25519"
    "errors"
    nrea "github.com/dolev159/Nrea/integrations/go-verifier"
)

func checkRelease(dir string, trusted ed25519.PublicKey) error {
    if err := nrea.Verify(dir, trusted); err != nil {
        return errors.New("release verification failed: " + err.Error())
    }
    return nil
}
```

Supply a genuine Ed25519 public key provisioned **outside** the release, not a key from its signature. Decode the `public_key` hex field from the trusted public key file first. Reject the entire release on any error. Only `nil` means success.

## Deliberately narrow contract

- Use untouched output of `nrea protect --sign-key`. Both metadata files must have the exact field order, indentation, sorted file list and final LF written by NREA. Unlike `nrea verify`, this profile rejects reformatting, duplicate or unknown fields, and paths containing U+2028/U+2029. The signature covers the actual manifest bytes. Counts, exact sizes and lowercase SHA-256 digests are mandatory.
- Only the root manifest, signature and optional **unauthenticated** `nrea-actions.json` report are outside the payload. Never load the report as code or policy. Other unexpected files, even `nrea-*`, fail. Empty directories, permissions, ownership and timestamps are not authenticated.
- Pass a clean directory path without a trailing separator. No symlinks or special files. Limits: manifest 16 MiB, signature 64 KiB, payload 16 GiB, 100,000 entries including directories and metadata, directory depth 32, relative paths 4096 bytes. Payload hashing streams; directory enumeration is batched.
- Use a trusted local filesystem, stable parents and exclusive control of staging through installation. No protection against concurrent writers, mounts, hard-link modifications, rollback, a compromised installer or signing key. No provenance or expiry checks. Other OSes and performance are NOT MEASURED.

## Reproduce

From this directory with Node available, run `go vet ./...` and `go test -count=1 -v ./...`. The suite creates disposable keys and directories. It checks an independent Node verification of the Go fixture. To exercise the real Rust producer, set `NREA_CLI` to the absolute path of a trusted local build for the test command; without it only that case is skipped. It runs keygen, protect and verify, checks the signed output in Go, then changes a payload and requires rejection.
