package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

func TestReviewReasons(test *testing.T) {
	info := &debug.BuildInfo{
		Path: "private-marker",
		Settings: []debug.BuildSetting{
			{Key: "-trimpath", Value: "false"},
			{Key: "vcs.revision", Value: "private-marker"},
			{Key: "vcs.modified", Value: "true"},
			{Key: "-ldflags", Value: "private-marker"},
		},
		Deps: []*debug.Module{
			{Replace: &debug.Module{Path: "../private-marker"}},
			{Replace: &debug.Module{Path: "private-marker", Version: "v1.2.3"}},
		},
	}
	result, err := assess(info)
	if err != nil || result.Status != "review" || result.DependencyCount != 2 || result.LocalReplacements != 1 ||
		!result.Dirty || !result.VCS || !result.BuildArguments || result.Trimpath ||
		!slices.Equal(result.Findings, []string{"trimpath_not_recorded", "dirty_checkout", "local_dependency_replacement"}) {
		test.Fatal("expected distinct, stable review reasons")
	}
	data, err := json.Marshal(result)
	if err != nil || strings.Contains(string(data), "private-marker") {
		test.Fatal("report leaked settings")
	}
}

func TestCleanStampedBuild(test *testing.T) {
	result, err := assess(&debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "-trimpath", Value: "true"}, {Key: "vcs.modified", Value: "false"},
	}})
	if err != nil || result.Status != "pass" || !result.VCS || !result.Trimpath || result.Dirty || len(result.Findings) != 0 {
		test.Fatal("clean VCS stamp should not gate a release")
	}
}

func TestAmbiguousMetadata(test *testing.T) {
	for _, info := range []*debug.BuildInfo{
		{Settings: []debug.BuildSetting{{Key: "-trimpath", Value: "true"}, {Key: "-trimpath", Value: "false"}}},
		{Settings: []debug.BuildSetting{{Key: "vcs.modified", Value: "unknown"}}},
		{Deps: []*debug.Module{nil}},
	} {
		if _, err := assess(info); err == nil {
			test.Fatal("ambiguous input accepted")
		}
	}
}

func TestNonBinaryErrorsAreRedacted(test *testing.T) {
	root := test.TempDir()
	name := filepath.Join(root, "private-marker")
	if err := os.WriteFile(name, []byte("not executable"), 0600); err != nil {
		test.Fatal(err)
	}
	link := name + "-link"
	if err := os.Symlink(name, link); err != nil {
		test.Fatal(err)
	}
	for _, args := range [][]string{nil, {root}, {name}, {link}, {name + "-missing"}, {name, name}} {
		var output bytes.Buffer
		if run(args, &output) != 2 || !json.Valid(output.Bytes()) || strings.Contains(output.String(), "private-marker") {
			test.Fatal("expected redacted error")
		}
	}
	if err := os.Truncate(name, maxBinaryBytes+1); err != nil {
		test.Fatal(err)
	}
	if _, err := inspect(name); err == nil {
		test.Fatal("oversized input accepted")
	}
}

func TestCompiledLocalReplacement(test *testing.T) {
	root := test.TempDir()
	for file, content := range map[string]string{
		"lib/go.mod":  "module example.invalid/private-marker\n\ngo 1.22.0\n",
		"lib/lib.go":  "package lib\nfunc Value() int { return 42 }\n",
		"app/go.mod":  "module example.invalid/app\n\ngo 1.22.0\nrequire example.invalid/private-marker v0.0.0\nreplace example.invalid/private-marker => ../lib\n",
		"app/main.go": "package main\nimport \"example.invalid/private-marker\"\nfunc main(){println(lib.Value())}\n",
	} {
		name := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			test.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0600); err != nil {
			test.Fatal(err)
		}
	}
	binary := filepath.Join(root, "app.bin")
	command := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", binary, ".")
	command.Dir = filepath.Join(root, "app")
	command.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local", "GOFLAGS=")
	if err := command.Run(); err != nil {
		test.Fatal(err)
	}
	var output bytes.Buffer
	if run([]string{binary}, &output) != 1 || strings.Contains(output.String(), "private-marker") {
		test.Fatal("expected redacted gate failure")
	}
	var result report
	if json.Unmarshal(output.Bytes(), &result) != nil || !result.Trimpath || result.LocalReplacements != 1 ||
		!slices.Equal(result.Findings, []string{"local_dependency_replacement"}) {
		test.Fatal("expected local replacement")
	}
}
