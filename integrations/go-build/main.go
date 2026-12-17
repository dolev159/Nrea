package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime/debug"
	"strings"
)

const maxBinaryBytes = 512 << 20

type report struct {
	Status            string   `json:"status"`
	Bytes             int64    `json:"bytes,omitempty"`
	SHA256            string   `json:"sha256,omitempty"`
	Trimpath          bool     `json:"trimpath_recorded"`
	VCS               bool     `json:"vcs_stamp_recorded"`
	Dirty             bool     `json:"dirty_checkout_recorded"`
	DependencyCount   int      `json:"dependencies"`
	LocalReplacements int      `json:"local_replacements"`
	BuildArguments    bool     `json:"build_arguments_recorded"`
	Findings          []string `json:"findings"`
}

func assess(info *debug.BuildInfo) (report, error) {
	result := report{Status: "pass", DependencyCount: len(info.Deps), Findings: []string{}}
	seen := make(map[string]bool)
	for _, setting := range info.Settings {
		if seen[setting.Key] {
			return report{}, errors.New("ambiguous build information")
		}
		seen[setting.Key] = true
		switch setting.Key {
		case "-trimpath", "vcs.modified":
			if setting.Value != "true" && setting.Value != "false" {
				return report{}, errors.New("invalid boolean setting")
			}
			if setting.Key == "-trimpath" {
				result.Trimpath = setting.Value == "true"
			} else {
				result.Dirty = setting.Value == "true"
			}
		case "-ldflags", "-gcflags", "-asmflags", "CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_LDFLAGS":
			result.BuildArguments = result.BuildArguments || setting.Value != ""
		}
		if setting.Key == "vcs" || strings.HasPrefix(setting.Key, "vcs.") {
			result.VCS = true
		}
	}
	for _, dep := range info.Deps {
		if dep == nil {
			return report{}, errors.New("incomplete dependency")
		}
		if dep.Replace != nil && (dep.Replace.Version == "" || dep.Replace.Version == "(devel)") {
			result.LocalReplacements++
		}
	}
	if !result.Trimpath {
		result.Findings = append(result.Findings, "trimpath_not_recorded")
	}
	if result.Dirty {
		result.Findings = append(result.Findings, "dirty_checkout")
	}
	if result.LocalReplacements > 0 {
		result.Findings = append(result.Findings, "local_dependency_replacement")
	}
	if len(result.Findings) != 0 {
		result.Status = "review"
	}
	return result, nil
}

func inspect(name string) (report, error) {
	before, err := os.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() == 0 || before.Size() > maxBinaryBytes {
		return report{}, errors.New("expected a regular Go binary within the size limit")
	}
	file, err := os.Open(name)
	if err != nil {
		return report{}, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Size() != before.Size() {
		return report{}, errors.New("file changed")
	}
	info, err := buildinfo.Read(io.NewSectionReader(file, 0, opened.Size()))
	if err != nil {
		return report{}, err
	}
	result, err := assess(info)
	if err != nil {
		return report{}, err
	}
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, opened.Size()+1))
	if err != nil || size != opened.Size() {
		return report{}, errors.New("incomplete read")
	}
	result.Bytes = size
	result.SHA256 = hex.EncodeToString(hash.Sum(nil))
	return result, nil
}

func run(args []string, writer io.Writer) int {
	if len(args) != 1 {
		_, _ = io.WriteString(writer, "{\"status\":\"error\",\"reason\":\"expected_one_binary\"}\n")
		return 2
	}
	result, err := inspect(args[0])
	if err != nil {
		_, _ = io.WriteString(writer, "{\"status\":\"error\",\"reason\":\"build_info_unavailable\"}\n")
		return 2
	}
	if json.NewEncoder(writer).Encode(result) != nil {
		return 2
	}
	if len(result.Findings) != 0 {
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }
