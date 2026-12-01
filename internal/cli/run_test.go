package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zyniker13/Cursor3/internal/collect"
	"github.com/Zyniker13/Cursor3/internal/report"
)

func TestCLIUsageAndVersion(t *testing.T) {
	var out, err bytes.Buffer
	if code := Run([]string{"--version"}, &out, &err); code != 0 || !strings.Contains(out.String(), "fingerprint "+Version) {
		t.Fatalf("version code=%d out=%q err=%q", code, out.String(), err.String())
	}
	out.Reset()
	err.Reset()
	if code := Run([]string{"--help"}, &out, &err); code != 0 || !strings.Contains(out.String(), "does not need a new package manager") {
		t.Fatalf("help code=%d out=%q", code, out.String())
	}
	out.Reset()
	err.Reset()
	if code := Run([]string{"nope"}, &out, &err); code == 0 {
		t.Fatal("unknown command should fail")
	}
	out.Reset()
	err.Reset()
	if code := Run([]string{"diff"}, &out, &err); code == 0 {
		t.Fatal("diff without files should fail")
	}
	out.Reset()
	err.Reset()
	if code := Run([]string{"diff", "missing-a.json", "missing-b.json"}, &out, &err); code == 0 {
		t.Fatal("unreadable diff input should fail")
	}
	out.Reset()
	err.Reset()
	if code := Run([]string{"--section", "not-a-section"}, &out, &err); code == 0 {
		t.Fatal("bad section should fail")
	}
}

func TestCLIJSONOutAndSectionFilter(t *testing.T) {
	in := fixtureInput(t)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "report.json")
	var stdout, stderr bytes.Buffer
	code := RunWith([]string{"--json", "--out", outPath, "--section", "toolchain,locale"}, &stdout, &stderr, &in)
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout should stay empty when --out is set: %s", stdout.String())
	}
	b, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(b, []byte("\n")) {
		t.Fatal("missing trailing newline")
	}
	assertObjectKeysSorted(t, b)
	if bytes.Contains(b, []byte("\"dns\"")) || bytes.Contains(b, []byte("\"environment\"")) {
		t.Fatalf("section filter leaked: %s", b)
	}
	if !bytes.Contains(b, []byte("\"toolchain\"")) || !bytes.Contains(b, []byte("\"fingerprint\"")) {
		t.Fatalf("filtered JSON missing toolchain: %s", b)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["fingerprint"].(string); !ok || doc["fingerprint"] == "" {
		t.Fatalf("fingerprint = %#v", doc["fingerprint"])
	}
}

func TestCLITextDefaultAndDiff(t *testing.T) {
	leftIn := fixtureInput(t)
	rightIn := fixtureInput(t)
	rightIn.System.User = "runner"
	rightIn.System.UID = 1001
	rightIn.Environ = []string{"PATH=/usr/bin", "LANG=C", "CI=true", "GITHUB_ACTIONS=true"}
	left := collect.Collect(leftIn)
	right := collect.Collect(rightIn)
	dir := t.TempDir()
	leftPath := filepath.Join(dir, "left.json")
	rightPath := filepath.Join(dir, "right.json")
	lb, err := left.JSON(nil)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := right.JSON(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(leftPath, lb, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rightPath, rb, 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := RunWith(nil, &stdout, &stderr, &leftIn); code != 0 {
		t.Fatalf("default code=%d err=%s", code, stderr.String())
	}
	text := stdout.String()
	if !strings.Contains(text, "# toolchain") || !strings.Contains(text, "fingerprint=") {
		t.Fatalf("text report missing sections:\n%s", text)
	}
	if strings.Contains(text, "ghp_") {
		t.Fatal("token leaked in text")
	}

	stdout.Reset()
	code := Run([]string{"diff", leftPath, rightPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("diff code=%d err=%s", code, stderr.String())
	}
	diffText := stdout.String()
	if !strings.Contains(diffText, "CI environment:") || !strings.Contains(diffText, "user/uid mismatch:") {
		t.Fatalf("diff hints missing:\n%s", diffText)
	}
	if strings.Contains(diffText, "ghp_") || strings.Contains(diffText, "NOTAREAL") {
		t.Fatalf("diff leaked secret:\n%s", diffText)
	}

	stdout.Reset()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := Run([]string{"diff", leftPath, bad}, &stdout, &stderr); code == 0 {
		t.Fatal("invalid report should fail")
	}
}

func fixtureInput(t *testing.T) collect.Input {
	t.Helper()
	root := t.TempDir()
	p := filepath.Join(root, "usr", "bin", "git")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return collect.Input{
		FS: collect.DirFS{Root: root},
		Environ: []string{
			"PATH=/usr/bin",
			"LANG=en_US.UTF-8",
			"HOME=/home/dev",
			"GITHUB_TOKEN=ghp_" + strings.Repeat("E", 20),
		},
		System: collect.System{
			GOOS: "linux", Arch: "amd64", Machine: "x86_64",
			User: "dev", UID: 1000, GID: 1000, Cwd: "/work", Umask: 0o022,
			Hostname: "test-host",
		},
		Runner: stubRunner{out: map[string]string{"git": "git version 2.43.0\n"}},
		Now:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

func assertObjectKeysSorted(t *testing.T, b []byte) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	again, err := report.MarshalCanonical(v)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, again) {
		t.Fatalf("JSON is not canonical\n%s", b)
	}
}

type stubRunner struct{ out map[string]string }

func (s stubRunner) Run(_ context.Context, hostPath string, _ []string) (string, string, error) {
	return s.out[filepath.Base(hostPath)], "", nil
}
