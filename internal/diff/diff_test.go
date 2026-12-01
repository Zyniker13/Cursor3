package diff

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Zyniker13/Cursor3/internal/report"
)

func TestDiffRedactsSecretsAndIgnoresVolatile(t *testing.T) {
	token := "ghp_" + strings.Repeat("C", 20)
	left := report.Report{
		SchemaVersion: 1,
		Fingerprint:   "sha256:aaa",
		Volatile:      report.Volatile{Hostname: "laptop", CapturedAt: "2026-01-02T03:04:05Z"},
		Stable: report.Stable{
			Environment: report.Environment{
				Path: []string{"/usr/local/bin", "/usr/bin"},
				Variables: []report.Variable{
					{Name: "GITHUB_TOKEN", Value: token},
					{Name: "HOME", Value: "/home/dev"},
				},
			},
			Host: report.Host{
				User: "dev", UID: "1000", GID: "1000",
				Container: report.Container{Runtime: "none"},
				CI:        report.CI{Provider: "none"},
				Libc:      "glibc",
			},
			Locale: report.Locale{Timezone: "America/New_York", Encoding: "UTF-8", Lang: "en_US.UTF-8", Umask: "0022"},
		},
	}
	right := left
	right.Fingerprint = "sha256:bbb"
	right.Volatile = report.Volatile{Hostname: "ci", CapturedAt: "2026-01-02T05:06:07Z"}
	right.Stable.Environment.Variables = []report.Variable{
		{Name: "GITHUB_TOKEN", Value: "ghp_" + strings.Repeat("D", 20)},
		{Name: "HOME", Value: "/github/home"},
	}
	right.Stable.Environment.Path = []string{"/usr/bin", "/usr/local/bin"}
	right.Stable.Host.Container.Runtime = "docker"
	right.Stable.Host.Container.InContainer = true
	right.Stable.Host.CI.Provider = "github_actions"
	right.Stable.Host.CI.InCI = true
	right.Stable.Locale.Timezone = "UTC"

	ignored := Compare(left, right, Options{})
	text := ignored.Text()
	if strings.Contains(text, token) || strings.Contains(text, "ghp_") {
		t.Fatalf("diff printed a token:\n%s", text)
	}
	if strings.Contains(text, "volatile.hostname") || strings.Contains(text, "captured_at") {
		t.Fatalf("volatile field compared by default:\n%s", text)
	}
	for _, want := range []string{"PATH order differs:", "container vs host:", "CI environment:", "locale/timezone:", "<redacted len="} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q\n%s", want, text)
		}
	}
	js, err := ignored.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(js), token) || strings.Contains(string(js), "ghp_") {
		t.Fatalf("json diff leaked token: %s", js)
	}
	assertSortedJSON(t, js)

	sameStable := left
	sameStable.Volatile.Hostname = "other"
	only := Compare(left, sameStable, Options{})
	if only.Differences != 0 || !strings.Contains(only.Text(), "no stable differences") {
		t.Fatalf("%s", only.Text())
	}
	shown := Compare(left, sameStable, Options{IncludeVolatile: true})
	if !strings.Contains(shown.Text(), "volatile.hostname") {
		t.Fatalf("%s", shown.Text())
	}
}

func TestLoadRejectsBadInput(t *testing.T) {
	if _, err := Parse([]byte(`{}`)); err == nil {
		t.Fatal("expected missing schema error")
	}
	if _, err := Parse([]byte(`{"schema_version":1}`)); err == nil {
		t.Fatal("expected missing stable error")
	}
	if _, err := Parse([]byte(`not json`)); err == nil {
		t.Fatal("expected json error")
	}
	if _, err := Load("does-not-exist-fingerprint.json"); err == nil {
		t.Fatal("expected unreadable file")
	}
}

func assertSortedJSON(t *testing.T, b []byte) {
	t.Helper()
	// Reuse the report package's canonical property: remarshaling matches.
	again, err := report.MarshalCanonical(mustDecode(t, b))
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(b) {
		t.Fatalf("diff JSON not canonical\n%s", b)
	}
}

func mustDecode(t *testing.T, b []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}
