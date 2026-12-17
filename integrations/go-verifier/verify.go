package nrea

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
)

const (
	manifestName  = "nrea-manifest.json"
	signatureName = "nrea-manifest.sig.json"
	maxEntries    = 100_000
	maxDepth      = 32
	maxBytes      = 16 << 30
)

type envelope struct {
	Schema    string `json:"schema_version"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
	Digest    string `json:"manifest_sha256"`
	Signature string `json:"signature"`
}

type manifest struct {
	Schema    string   `json:"schema_version"`
	Algorithm string   `json:"algorithm"`
	Count     uint64   `json:"file_count"`
	Total     uint64   `json:"total_bytes"`
	Files     []record `json:"files"`
}

type record struct {
	Path   string `json:"path"`
	Size   uint64 `json:"size"`
	SHA256 string `json:"sha256"`
}

func canonical(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(value)
	return buffer.Bytes(), err
}

func decode(raw []byte, target any) error {
	if json.Unmarshal(raw, target) != nil {
		return errors.New("invalid JSON")
	}
	encoded, err := canonical(target)
	if err != nil || !bytes.Equal(raw, encoded) {
		return errors.New("expected unmodified NREA JSON")
	}
	return nil
}

func validPath(name string) bool {
	if !fs.ValidPath(name) || name == "." || len(name) > 4096 || strings.Count(name, "/") > maxDepth ||
		strings.ContainsAny(name, "\\:\u2028\u2029") || strings.IndexFunc(name, unicode.IsControl) >= 0 ||
		(!strings.Contains(name, "/") && strings.HasPrefix(name, "nrea-")) {
		return false
	}
	for _, segment := range strings.Split(name, "/") {
		if strings.HasSuffix(segment, ".") || strings.HasSuffix(segment, " ") {
			return false
		}
		base, _, _ := strings.Cut(segment, ".")
		base = strings.ToUpper(strings.TrimRight(base, " "))
		switch base {
		case "AUX", "CON", "PRN", "NUL":
			return false
		}
		if len(base) == 4 && (base[:3] == "COM" || base[:3] == "LPT") && base[3] >= '1' && base[3] <= '9' {
			return false
		}
	}
	return true
}

func authenticate(raw, signature []byte, trusted ed25519.PublicKey) (map[string]record, error) {
	var signed envelope
	if err := decode(signature, &signed); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	digest := sha256.Sum256(raw)
	sig, err := hex.DecodeString(signed.Signature)
	if err != nil || signed.Schema != "1.0" || signed.Algorithm != "ed25519" ||
		signed.PublicKey != hex.EncodeToString(trusted) || signed.Digest != hex.EncodeToString(digest[:]) ||
		!ed25519.Verify(trusted, raw, sig) {
		return nil, errors.New("signature verification failed")
	}
	var inventory manifest
	if err := decode(raw, &inventory); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if inventory.Schema != "1.0" || inventory.Algorithm != "sha256" || inventory.Files == nil ||
		inventory.Count != uint64(len(inventory.Files)) || inventory.Count > maxEntries || inventory.Total > maxBytes {
		return nil, errors.New("invalid manifest header or limits")
	}
	remaining := inventory.Total
	files := make(map[string]record, len(inventory.Files))
	previous := ""
	for _, item := range inventory.Files {
		if !validPath(item.Path) || item.Path <= previous || item.Size > remaining ||
			len(item.SHA256) != 64 || strings.Trim(item.SHA256, "0123456789abcdef") != "" {
			return nil, errors.New("invalid manifest entry, ordering or size")
		}
		remaining -= item.Size
		files[item.Path] = item
		previous = item.Path
	}
	if remaining != 0 {
		return nil, errors.New("incorrect total_bytes")
	}
	return files, nil
}

func readRegular(root *os.Root, name string, limit int64, destination io.Writer) (int64, error) {
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return 0, errors.New("missing, non-regular or oversized file")
	}
	file, err := root.Open(name)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		return 0, errors.New("file changed during open")
	}
	size, err := io.Copy(destination, io.LimitReader(file, limit+1))
	if err != nil || size > limit || size != before.Size() {
		return 0, errors.New("incomplete or oversized read")
	}
	return size, nil
}

type verifier struct {
	root    *os.Root
	pending map[string]record
	entries int
}

func (check *verifier) walk(dir string, depth int) error {
	if depth > maxDepth {
		return errors.New("directory depth exceeded")
	}
	folder, err := check.root.Open(dir)
	if err != nil {
		return err
	}
	defer folder.Close()
	for {
		names, err := folder.Readdirnames(128)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		for _, name := range names {
			check.entries++
			rel := path.Join(dir, name)
			if check.entries > maxEntries || len(rel) > 4096 || strings.Contains(name, "\\") {
				return errors.New("invalid directory entry or traversal limit exceeded")
			}
			info, err := check.root.Lstat(rel)
			if err != nil {
				return err
			}
			if info.IsDir() {
				if err := check.walk(rel, depth+1); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				return errors.New("links and special files are not supported")
			}
			switch rel {
			case manifestName, signatureName, "nrea-actions.json":
				continue
			}
			item, ok := check.pending[rel]
			if !ok {
				return fmt.Errorf("unexpected file %q", rel)
			}
			hash := sha256.New()
			size, err := readRegular(check.root, rel, int64(item.Size), hash)
			if err != nil || uint64(size) != item.Size || hex.EncodeToString(hash.Sum(nil)) != item.SHA256 {
				return fmt.Errorf("cannot verify %q", rel)
			}
			delete(check.pending, rel)
		}
	}
}

func Verify(directory string, trusted ed25519.PublicKey) error {
	if len(trusted) != ed25519.PublicKeySize {
		return errors.New("expected a pinned Ed25519 public key")
	}
	absolute, err := filepath.Abs(directory)
	if err != nil || directory == "" || absolute == filepath.Dir(absolute) || filepath.Clean(directory) != directory {
		return errors.New("expected a clean release directory path, not a filesystem root")
	}
	for current := absolute; current != filepath.Dir(current); current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() {
			return errors.New("expected real directories, not links")
		}
	}
	root, err := os.OpenRoot(absolute)
	if err != nil {
		return err
	}
	defer root.Close()
	var raw, signature bytes.Buffer
	if _, err := readRegular(root, signatureName, 64<<10, &signature); err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	if _, err := readRegular(root, manifestName, 16<<20, &raw); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	files, err := authenticate(raw.Bytes(), signature.Bytes(), trusted)
	if err != nil {
		return err
	}
	check := verifier{root: root, pending: files}
	if err := check.walk(".", 0); err != nil {
		return err
	}
	if len(files) != 0 {
		return fmt.Errorf("missing %d manifest files", len(files))
	}
	return nil
}
