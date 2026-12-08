package collect

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zyniker13/Cursor3/internal/redact"
	"github.com/Zyniker13/Cursor3/internal/report"
)

func TestMissingToolsSkippedAndPathOrder(t *testing.T) {
	root := t.TempDir()
	touchTool(t, root, "usr/bin/git")
	// node is not installed. A runner answer for it must not appear.
	in := Input{
		FS: DirFS{Root: root},
		Environ: []string{
			"PATH=/c:/a:/b",
			"HOME=/home/dev",
			"KEYBOARD=en",
			"GITHUB_TOKEN=" + githubToken(),
			"NOTES=" + jwt(),
			"PATH=/usr/bin", // duplicate, first PATH wins
		},
		System: System{GOOS: "linux", Arch: "amd64", Umask: 0o022},
		Runner: mapRunner{stdout: map[string]string{
			"git":  "git version 2.43.0\n",
			"node": "v20.0.0\n",
		}},
		Now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	// The first PATH is the one that wins. It does not include /usr/bin, so git
	// is not visible and must be skipped even though the file exists.
	rep := Collect(in)
	if len(rep.Stable.Toolchain.Tools) != 0 {
		t.Fatalf("tools = %+v", rep.Stable.Toolchain.Tools)
	}

	in.Environ = []string{
		"PATH=/c:/a:/b:/usr/bin::/usr/bin",
		"HOME=/home/dev",
		"KEYBOARD=en",
		"GITHUB_TOKEN=" + githubToken(),
		"NOTES=" + jwt(),
		"AWS_SECRET_ACCESS_KEY=" + awsKey(),
		"DATABASE_URL=" + dbURL(),
		"PLAIN_MESSAGE=hello",
	}
	rep = Collect(in)
	if len(rep.Stable.Toolchain.Tools) != 1 || rep.Stable.Toolchain.Tools[0].Name != "git" {
		t.Fatalf("tools = %+v", rep.Stable.Toolchain.Tools)
	}
	tool := rep.Stable.Toolchain.Tools[0]
	if tool.Path != "/usr/bin/git" || !strings.Contains(tool.Version, "git version 2.43.0") {
		t.Fatalf("tool = %+v", tool)
	}
	if strings.Contains(tool.Path, root) {
		t.Fatalf("host temp path leaked: %s", tool.Path)
	}
	wantPath := []string{"/c", "/a", "/b", "/usr/bin", "", "/usr/bin"}
	if strings.Join(rep.Stable.Environment.Path, ",") != strings.Join(wantPath, ",") {
		t.Fatalf("PATH = %#v", rep.Stable.Environment.Path)
	}
	blob := mustTextAndJSON(t, rep)
	for _, secret := range []string{githubToken(), jwt(), awsKey(), dbURL(), "s3cret-value", "BEGIN "} {
		if strings.Contains(blob, secret) {
			t.Fatalf("secret %q leaked", secret)
		}
	}
	if !strings.Contains(blob, "environment.var[KEYBOARD]=en") {
		t.Fatalf("KEYBOARD should be visible:\n%s", blob)
	}
	if !strings.Contains(blob, "environment.var[GITHUB_TOKEN]=<redacted len=") {
		t.Fatalf("token not redacted:\n%s", blob)
	}
	if !strings.Contains(blob, "environment.var[NOTES]=<redacted len=") {
		t.Fatalf("jwt not redacted:\n%s", blob)
	}
	if !strings.Contains(blob, "environment.var[PLAIN_MESSAGE]=hello") {
		t.Fatalf("plain message missing:\n%s", blob)
	}
}

func TestJavaVersionFromStderr(t *testing.T) {
	root := t.TempDir()
	touchTool(t, root, "usr/bin/java")
	rep := Collect(Input{
		FS:      DirFS{Root: root},
		Environ: []string{"PATH=/usr/bin"},
		System:  System{GOOS: "linux"},
		Runner: mapRunner{stderr: map[string]string{
			"java": "openjdk version \"17.0.10\" 2024-01-16\n",
		}},
	})
	if len(rep.Stable.Toolchain.Tools) != 1 {
		t.Fatalf("%+v", rep.Stable.Toolchain.Tools)
	}
	if !strings.Contains(rep.Stable.Toolchain.Tools[0].Version, "openjdk version") {
		t.Fatalf("%+v", rep.Stable.Toolchain.Tools[0])
	}
}

func TestVersionRedactsBeforeLengthCap(t *testing.T) {
	root := t.TempDir()
	touchTool(t, root, "usr/bin/git")
	token := "ghp_" + strings.Repeat("Z", 36)
	// The token starts past the 200-byte cap, with fewer than 20 token
	// characters inside that window, so a clip-then-match would keep a prefix.
	banner := strings.Repeat("v", 190) + " " + token
	rep := Collect(Input{
		FS:      DirFS{Root: root},
		Environ: []string{"PATH=/usr/bin"},
		System:  System{GOOS: "linux"},
		Runner:  mapRunner{stdout: map[string]string{"git": banner + "\n"}},
	})
	if len(rep.Stable.Toolchain.Tools) != 1 {
		t.Fatalf("%+v", rep.Stable.Toolchain.Tools)
	}
	got := rep.Stable.Toolchain.Tools[0].Version
	if got != redact.Placeholder(banner) {
		t.Fatalf("version = %q", got)
	}
	blob := mustTextAndJSON(t, rep)
	if strings.Contains(blob, "ghp_") || strings.Contains(blob, "ZZZZ") {
		t.Fatalf("truncated version leaked token prefix:\n%s", blob)
	}

	plain := strings.Repeat("b", 250)
	plainRep := Collect(Input{
		FS:      DirFS{Root: root},
		Environ: []string{"PATH=/usr/bin"},
		System:  System{GOOS: "linux"},
		Runner:  mapRunner{stdout: map[string]string{"git": plain + "\n"}},
	})
	want := plain[:200] + "..."
	if plainRep.Stable.Toolchain.Tools[0].Version != want {
		t.Fatalf("plain version = %q", plainRep.Stable.Toolchain.Tools[0].Version)
	}
}

func TestVersionStderrSecretRedacted(t *testing.T) {
	root := t.TempDir()
	touchTool(t, root, "usr/bin/git")
	secret := "-----BEGIN PRIVATE KEY-----\nTk9UQVJFQUxQUklWQVRFS0VZQk9EWQ==\n-----END PRIVATE KEY-----\n"
	rep := Collect(Input{
		FS:      DirFS{Root: root},
		Environ: []string{"PATH=/usr/bin"},
		System:  System{GOOS: "linux"},
		Runner:  mapRunner{stderr: map[string]string{"git": secret}},
	})
	blob := mustTextAndJSON(t, rep)
	if strings.Contains(blob, "NOTAREAL") || strings.Contains(blob, "PRIVATE KEY") || strings.Contains(blob, "BEGIN ") {
		t.Fatalf("version stderr leaked key material:\n%s", blob)
	}
}

func TestStableAcrossRunsExceptVolatile(t *testing.T) {
	root := t.TempDir()
	touchTool(t, root, "usr/bin/git")
	base := Input{
		FS:      DirFS{Root: root},
		Environ: []string{"PATH=/usr/bin", "LANG=C.UTF-8", "HOME=/tmp"},
		System:  System{GOOS: "linux", Arch: "amd64", Machine: "x86_64", User: "dev", UID: 1, GID: 1, Cwd: "/work", Umask: 0o022, Hostname: "a"},
		Runner:  mapRunner{stdout: map[string]string{"git": "git version 2.43.0\n"}},
		Now:     time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	a := Collect(base)
	bIn := base
	bIn.Now = base.Now.Add(time.Hour)
	bIn.System.Hostname = "b"
	b := Collect(bIn)
	if a.Fingerprint == "" || a.Fingerprint != b.Fingerprint {
		t.Fatalf("fingerprint changed: %s vs %s", a.Fingerprint, b.Fingerprint)
	}
	aj, _ := report.MarshalCanonical(a.Stable)
	bj, _ := report.MarshalCanonical(b.Stable)
	if string(aj) != string(bj) {
		t.Fatalf("stable JSON differed\n%s\n%s", aj, bj)
	}
	if a.Volatile.Hostname == b.Volatile.Hostname || a.Volatile.CapturedAt == b.Volatile.CapturedAt {
		t.Fatal("volatile fields should differ")
	}
	fullA, _ := a.JSON(nil)
	fullB, _ := b.JSON(nil)
	if string(fullA) == string(fullB) {
		t.Fatal("full reports should differ in volatile fields")
	}
}

func TestLocaleTimezoneUmaskAndEncoding(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/zoneinfo/America/New_York", filepath.Join(root, "etc", "localtime")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "timezone"), []byte("Europe/Paris\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := Collect(Input{
		FS: DirFS{Root: root},
		Environ: []string{
			"LANG=en_US.UTF-8",
			"LC_COLLATE=en_US.UTF-8",
			"TZ=Pacific/Auckland",
		},
		System: System{GOOS: "linux", Umask: 0o027},
	})
	loc := rep.Stable.Locale
	if loc.Timezone != "Pacific/Auckland" {
		t.Fatalf("timezone = %q", loc.Timezone)
	}
	if loc.LocaltimeTarget != "/usr/share/zoneinfo/America/New_York" {
		t.Fatalf("localtime = %q", loc.LocaltimeTarget)
	}
	if loc.Encoding != "UTF-8" || loc.Umask != "0027" {
		t.Fatalf("%+v", loc)
	}
	if loc.LC["LC_COLLATE"] != "en_US.UTF-8" {
		t.Fatalf("lc = %#v", loc.LC)
	}

	bare := Collect(Input{
		FS:      emptyFS{},
		Environ: []string{"LANG=C"},
		System:  System{Umask: 0o022},
	})
	if bare.Stable.Locale.Encoding != "US-ASCII" {
		t.Fatalf("encoding = %q", bare.Stable.Locale.Encoding)
	}
	if bare.Stable.Locale.Umask != "0022" {
		t.Fatalf("umask = %q", bare.Stable.Locale.Umask)
	}
}

type mapRunner struct {
	stdout map[string]string
	stderr map[string]string
	err    map[string]error
}

func (m mapRunner) Run(_ context.Context, hostPath string, _ []string) (string, string, error) {
	base := filepath.Base(hostPath)
	var err error
	if m.err != nil {
		err = m.err[base]
	}
	return m.stdout[base], m.stderr[base], err
}

func touchTool(t *testing.T, root, rel string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustTextAndJSON(t *testing.T, rep report.Report) string {
	t.Helper()
	text := rep.Text(nil)
	js, err := rep.JSON(nil)
	if err != nil {
		t.Fatal(err)
	}
	return text + "\n" + string(js)
}

func githubToken() string { return "ghp_" + strings.Repeat("A", 20) }
func awsKey() string      { return "AKIA" + strings.Repeat("A", 16) }
func jwt() string {
	return strings.Join([]string{"eyJhbGciOiJub25lIn0", "eyJzdWIiOiJmYWtlIn0", "c2lnbmF0dXJl"}, ".")
}
func dbURL() string { return "postgres://app:" + "s3cret-value" + "@db.internal:5432/app" }
