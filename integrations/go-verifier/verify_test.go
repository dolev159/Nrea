package nrea

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func must(test *testing.T, err error) {
	test.Helper()
	if err != nil {
		test.Fatal(err)
	}
}

func write(test *testing.T, directory, name string, data []byte) {
	test.Helper()
	file := filepath.Join(directory, name)
	must(test, os.MkdirAll(filepath.Dir(file), 0700))
	must(test, os.WriteFile(file, data, 0600))
}

func sum(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func sign(test *testing.T, dir string, data []byte) ed25519.PublicKey {
	test.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	must(test, err)
	signed, err := canonical(envelope{"1.0", "ed25519", hex.EncodeToString(public), sum(data), hex.EncodeToString(ed25519.Sign(private, data))})
	must(test, err)
	write(test, dir, manifestName, data)
	write(test, dir, signatureName, signed)
	return public
}

func fixture(test *testing.T) (string, ed25519.PublicKey) {
	test.Helper()
	dir := test.TempDir()
	write(test, dir, "app", []byte("abc"))
	write(test, dir, "data/雪&.bin", nil)
	write(test, dir, "nrea-actions.json", []byte("{}"))
	data, err := canonical(manifest{"1.0", "sha256", 2, 3, []record{{"app", 3, sum([]byte("abc"))}, {"data/雪&.bin", 0, sum(nil)}}})
	must(test, err)
	return dir, sign(test, dir, data)
}

func reject(test *testing.T, dir string, key ed25519.PublicKey) {
	test.Helper()
	if Verify(dir, key) == nil {
		test.Fatal("unexpected verification success")
	}
}

func TestPinnedRelease(test *testing.T) {
	dir, key := fixture(test)
	must(test, Verify(dir, key))
	reject(test, dir, nil)
	other, _, err := ed25519.GenerateKey(nil)
	must(test, err)
	reject(test, dir, other)
	reject(test, "/", key)
	reject(test, "", key)
}

func TestChanges(test *testing.T) {
	for _, change := range []string{"missing", "modified", "grown", "unexpected", "nrea-extra", "unsigned", "manifest", "signature", "oversize", "link", "metadata-link", "root-link", "parent-link", "depth"} {
		test.Run(change, func(test *testing.T) {
			dir, key := fixture(test)
			must(test, Verify(dir, key))
			switch change {
			case "missing":
				must(test, os.Remove(filepath.Join(dir, "app")))
			case "modified":
				write(test, dir, "app", []byte("abd"))
			case "grown":
				write(test, dir, "app", []byte("abcd"))
			case "unexpected", "nrea-extra":
				write(test, dir, change, nil)
			case "unsigned":
				must(test, os.Remove(filepath.Join(dir, signatureName)))
			case "manifest":
				data, err := os.ReadFile(filepath.Join(dir, manifestName))
				must(test, err)
				write(test, dir, manifestName, append(data, '\n'))
			case "signature":
				data, err := os.ReadFile(filepath.Join(dir, signatureName))
				must(test, err)
				var signed envelope
				must(test, decode(data, &signed))
				signed.Signature = strings.Repeat("0", 128)
				data, err = canonical(signed)
				must(test, err)
				write(test, dir, signatureName, data)
			case "oversize":
				must(test, os.Truncate(filepath.Join(dir, manifestName), (16<<20)+1))
			case "link", "metadata-link":
				name := "app"
				if change == "metadata-link" {
					name = signatureName
				}
				original := filepath.Join(dir, name)
				outside := filepath.Join(test.TempDir(), name)
				must(test, os.Rename(original, outside))
				must(test, os.Symlink(outside, original))
			case "root-link", "parent-link":
				link := filepath.Join(test.TempDir(), "linked")
				if change == "root-link" {
					must(test, os.Symlink(dir, link))
					dir = link
				} else {
					must(test, os.Symlink(filepath.Dir(dir), link))
					dir = filepath.Join(link, filepath.Base(dir))
				}
			case "depth":
				must(test, os.MkdirAll(filepath.Join(dir, strings.Repeat("x/", maxDepth+1)), 0700))
			}
			reject(test, dir, key)
		})
	}
}

func TestSignedInvalidMetadata(test *testing.T) {
	for _, field := range []string{"count", "total", "oversize", "schema", "algorithm", "duplicate", "order", "digest", "alias", "null", "duplicate-key", "unknown-key", "invalid-utf8"} {
		test.Run(field, func(test *testing.T) {
			dir, _ := fixture(test)
			raw, err := os.ReadFile(filepath.Join(dir, manifestName))
			must(test, err)
			var inventory manifest
			must(test, decode(raw, &inventory))
			switch field {
			case "count":
				inventory.Count++
			case "total":
				inventory.Total++
			case "oversize":
				inventory.Total = maxBytes + 1
				inventory.Files[0].Size = inventory.Total
			case "schema":
				inventory.Schema = "2.0"
			case "algorithm":
				inventory.Algorithm = "other"
			case "duplicate":
				inventory.Files[1].Path = inventory.Files[0].Path
			case "order":
				inventory.Files[1], inventory.Files[0] = inventory.Files[0], inventory.Files[1]
			case "digest":
				inventory.Files[0].SHA256 = strings.Repeat("g", 64)
			case "alias":
				inventory.Files[1].Path = "data/./雪&.bin"
			case "null":
				inventory.Files = nil
				inventory.Count = 0
				inventory.Total = 0
			}
			raw, err = canonical(inventory)
			must(test, err)
			switch field {
			case "duplicate-key":
				raw = bytes.Replace(raw, []byte("{"), []byte(`{"file_count":2,`), 1)
			case "unknown-key":
				raw = bytes.Replace(raw, []byte("{"), []byte(`{"extra":true,`), 1)
			case "invalid-utf8":
				raw = bytes.Replace(raw, []byte("雪"), []byte{255}, 1)
			}
			key := sign(test, dir, raw)
			signed, err := os.ReadFile(filepath.Join(dir, signatureName))
			must(test, err)
			if _, err := authenticate(raw, signed, key); err == nil {
				test.Fatal("invalid signed manifest accepted")
			}
		})
	}
}

func TestPathRules(test *testing.T) {
	for _, name := range []string{"", ".", "/abs", "../file", "a//b", "a/./b", "a/", "a\\b", "a:b", "a\x00", "a\u0080", "x\u2028", "a.", "a ", "AUX", "x/Com1 .txt", "LPT9", "nrea-extra", strings.Repeat("x", 4097)} {
		if validPath(name) {
			test.Errorf("accepted %q", name)
		}
	}
}

func TestNodeInterop(test *testing.T) {
	dir, public := fixture(test)
	command := exec.Command("node", "../javascript/verify-manifest.mjs", dir, "--require-signature", "--public-key", hex.EncodeToString(public))
	if output, err := command.CombinedOutput(); err != nil {
		test.Fatalf("Node rejected Go fixture: %v: %s", err, output)
	}
}

func TestRustInterop(test *testing.T) {
	binary := os.Getenv("NREA_CLI")
	if binary == "" {
		test.Skip("set NREA_CLI to the trusted absolute nrea binary")
	}
	if !filepath.IsAbs(binary) {
		test.Fatal("expected an absolute path")
	}
	base := test.TempDir()
	input, output := filepath.Join(base, "input"), filepath.Join(base, "prepared")
	write(test, input, "data/雪&.bin", []byte("payload"))
	write(test, input, "app.bin", []byte("abc"))
	private, public := filepath.Join(base, "sign.json"), filepath.Join(base, "pub.json")
	for _, args := range [][]string{{"keygen", "--out", private, "--public-out", public}, {"protect", input, "--output", output, "--sign-key", private}, {"verify", output, "--public-key", public, "--require-signature"}} {
		command := exec.Command(binary, append([]string{"--no-config"}, args...)...)
		command.Dir = base
		must(test, command.Run())
	}
	data, err := os.ReadFile(public)
	must(test, err)
	var pin struct {
		Key string `json:"public_key"`
	}
	must(test, json.Unmarshal(data, &pin))
	key, err := hex.DecodeString(pin.Key)
	must(test, err)
	must(test, Verify(output, key))
	write(test, output, "app.bin", []byte("abd"))
	reject(test, output, key)
}
