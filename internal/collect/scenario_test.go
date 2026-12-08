package collect

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Zyniker13/Cursor3/internal/diff"
	"github.com/Zyniker13/Cursor3/internal/report"
)

func TestContainerAndCIDetectionFromFixtures(t *testing.T) {
	laptop := collectFixture(t, "laptop", Input{
		Environ: []string{"PATH=/usr/bin", "LANG=en_US.UTF-8"},
		System:  System{GOOS: "linux", Arch: "amd64", Machine: "x86_64", User: "dev", UID: 1000, GID: 1000, Cwd: "/home/dev"},
	})
	if laptop.Stable.Host.Container.InContainer || laptop.Stable.Host.Container.Runtime != "none" {
		t.Fatalf("laptop container = %+v", laptop.Stable.Host.Container)
	}
	if laptop.Stable.Host.CI.InCI || laptop.Stable.Host.CI.Provider != "none" {
		t.Fatalf("laptop ci = %+v", laptop.Stable.Host.CI)
	}
	if laptop.Stable.Host.Libc != "glibc" || laptop.Stable.Host.Kernel != "6.8.12-laptop" {
		t.Fatalf("laptop libc/kernel = %s %s", laptop.Stable.Host.Libc, laptop.Stable.Host.Kernel)
	}
	if laptop.Stable.Host.OS.ID != "ubuntu" || laptop.Stable.Locale.LocaltimeTarget != "/usr/share/zoneinfo/America/New_York" {
		t.Fatalf("os=%+v locale=%+v", laptop.Stable.Host.OS, laptop.Stable.Locale)
	}

	ci := collectFixture(t, "ci", Input{
		Environ: []string{"PATH=/usr/bin", "CI=true", "GITHUB_ACTIONS=true", "LANG=C.UTF-8"},
		System:  System{GOOS: "linux", Arch: "amd64", Machine: "x86_64", User: "runner", UID: 1001, GID: 121, Cwd: "/github/workspace"},
	})
	if ci.Stable.Host.Container.Runtime != "docker" || !ci.Stable.Host.Container.InContainer {
		t.Fatalf("ci container = %+v", ci.Stable.Host.Container)
	}
	if ci.Stable.Host.CI.Provider != "github_actions" || !ci.Stable.Host.CI.InCI {
		t.Fatalf("ci provider = %+v", ci.Stable.Host.CI)
	}
	if ci.Stable.Host.Libc != "musl" || ci.Stable.Host.OS.ID != "alpine" {
		t.Fatalf("ci os/libc = %+v %s", ci.Stable.Host.OS, ci.Stable.Host.Libc)
	}
	joined := strings.Join(ci.Stable.Host.Container.Signals, ",")
	if !strings.Contains(joined, "file:/.dockerenv") || !strings.Contains(joined, "cgroup:docker") || !strings.Contains(joined, "userns") {
		t.Fatalf("signals = %s", joined)
	}

	podman := collectFixture(t, "podman", Input{
		Environ: []string{"PATH=/usr/bin"},
		System:  System{GOOS: "linux", Arch: "amd64"},
	})
	if podman.Stable.Host.Container.Runtime != "podman" {
		t.Fatalf("podman = %+v", podman.Stable.Host.Container)
	}

	k8s := collectFixture(t, "k8s", Input{
		Environ: []string{"PATH=/usr/bin", "KUBERNETES_SERVICE_HOST=10.0.0.1"},
		System:  System{GOOS: "linux", Arch: "amd64"},
	})
	if k8s.Stable.Host.Container.Runtime != "kubernetes" {
		t.Fatalf("k8s = %+v", k8s.Stable.Host.Container)
	}

	for _, rep := range []report.Report{laptop, ci, podman, k8s} {
		blob := mustTextAndJSON(t, rep)
		for _, marker := range []string{
			"DO-NOT-LEAK-CGROUP",
			"DO-NOT-LEAK-MAPS",
			"DO-NOT-LEAK-PODMAN",
			"DO-NOT-LEAK-K8S-TOKEN",
		} {
			if strings.Contains(blob, marker) {
				t.Fatalf("marker %s leaked into report", marker)
			}
		}
	}
}

func TestProviderTable(t *testing.T) {
	cases := []struct {
		env      []string
		provider string
	}{
		{[]string{"GITLAB_CI=true"}, "gitlab"},
		{[]string{"CIRCLECI=true"}, "circleci"},
		{[]string{"BUILDKITE=true"}, "buildkite"},
		{[]string{"JENKINS_URL=http://jenkins.example"}, "jenkins"},
		{[]string{"TRAVIS=true"}, "travis"},
		{[]string{"TF_BUILD=True"}, "azure_pipelines"},
		{[]string{"TEAMCITY_VERSION=2024.1"}, "teamcity"},
		{[]string{"DRONE=true"}, "drone"},
		{[]string{"CI=true"}, "generic"},
		{[]string{"CI=false"}, "none"},
		{[]string{"REMOTE_CONTAINERS=true"}, "none"},
		{[]string{"GITHUB_ACTIONS=true", "CI=true"}, "github_actions"},
	}
	for _, tc := range cases {
		rep := Collect(Input{FS: emptyFS{}, Environ: tc.env, System: System{GOOS: "linux"}})
		if rep.Stable.Host.CI.Provider != tc.provider {
			t.Errorf("env %v provider = %s", tc.env, rep.Stable.Host.CI.Provider)
		}
	}
	dev := Collect(Input{FS: emptyFS{}, Environ: []string{"DEVCONTAINER=true"}, System: System{GOOS: "linux"}})
	if dev.Stable.Host.Container.Runtime != "devcontainer" || !dev.Stable.Host.Container.Devcontainer {
		t.Fatalf("devcontainer = %+v", dev.Stable.Host.Container)
	}
}

func TestLaptopVsCIDiffHints(t *testing.T) {
	leftRoot := copyFixture(t, "laptop")
	rightRoot := copyFixture(t, "ci")
	touchTool(t, leftRoot, "usr/local/go/bin/go")
	touchTool(t, leftRoot, "usr/bin/node")
	touchTool(t, leftRoot, "usr/bin/python3")
	touchTool(t, leftRoot, "usr/bin/git")
	touchTool(t, rightRoot, "usr/bin/go")
	touchTool(t, rightRoot, "usr/bin/python3")
	touchTool(t, rightRoot, "usr/bin/git")

	leftCert, _, _ := makeCert(t, "Laptop Root")
	leftExtra, _, _ := makeCert(t, "Laptop Extra")
	writeFile(t, leftRoot, "etc/ssl/certs/ca-certificates.crt", leftCert+"-----BEGIN PRIVATE KEY-----\nTk9UQVJFQUxQUklWQVRFS0VZQk9EWQ==\n-----END PRIVATE KEY-----\n")
	writeFile(t, leftRoot, "etc/ssl/extra.pem", leftExtra)
	rightCert, _, _ := makeCert(t, "CI Root")
	writeFile(t, rightRoot, "etc/ssl/certs/ca-certificates.crt", rightCert)

	left := Collect(Input{
		FS: DirFS{Root: leftRoot},
		Environ: []string{
			"PATH=/home/dev/.local/bin:/usr/local/go/bin:/usr/bin",
			"HOME=/home/dev",
			"USER=dev",
			"LANG=en_US.UTF-8",
			"LC_CTYPE=en_US.UTF-8",
			"TZ=America/New_York",
			"EDITOR=vim",
			"NODE_EXTRA_CA_CERTS=/etc/ssl/extra.pem",
			"GITHUB_TOKEN=" + githubToken(),
			"DATABASE_URL=" + dbURL(),
			"AWS_SECRET_ACCESS_KEY=" + awsKey(),
			"NOTES=" + jwt(),
		},
		System: System{
			GOOS: "linux", Arch: "amd64", Machine: "x86_64",
			User: "dev", UID: 1000, GID: 1000, Groups: []int{1000, 10},
			Cwd: "/home/dev/project", Umask: 0o022, Hostname: "laptop",
		},
		Runner: mapRunner{stdout: map[string]string{
			"go":      "go version go1.22.2 linux/amd64\n",
			"node":    "v20.11.0\n",
			"python3": "Python 3.12.3\n",
			"git":     "git version 2.43.0\n",
		}},
		Now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	})
	right := Collect(Input{
		FS: DirFS{Root: rightRoot},
		Environ: []string{
			"PATH=/usr/bin:/bin",
			"HOME=/github/home",
			"USER=runner",
			"LANG=C.UTF-8",
			"LC_ALL=C.UTF-8",
			"TZ=UTC",
			"EDITOR=vi",
			"CI=true",
			"GITHUB_ACTIONS=true",
			"GITHUB_REPOSITORY=example/demo",
			"GITHUB_TOKEN=" + githubToken(),
		},
		System: System{
			GOOS: "linux", Arch: "amd64", Machine: "x86_64",
			User: "runner", UID: 1001, GID: 121, Groups: []int{121},
			Cwd: "/github/workspace", Umask: 0o022, Hostname: "ci-runner",
		},
		Runner: mapRunner{stdout: map[string]string{
			"go":      "go version go1.21.0 linux/amd64\n",
			"python3": "Python 3.11.2\n",
			"git":     "git version 2.40.1\n",
		}},
		Now: time.Date(2026, 1, 2, 4, 5, 6, 0, time.UTC),
	})

	for _, rep := range []report.Report{left, right} {
		blob := mustTextAndJSON(t, rep)
		for _, secret := range []string{githubToken(), awsKey(), jwt(), dbURL(), "s3cret-value", "NOTAREAL", "PRIVATE KEY", "BEGIN CERTIFICATE", "DO-NOT-LEAK"} {
			if strings.Contains(blob, secret) {
				t.Fatalf("secret or marker %q leaked", secret)
			}
		}
		if strings.Contains(blob, leftRoot) || strings.Contains(blob, rightRoot) {
			t.Fatal("temp fixture path leaked into the report")
		}
	}
	if left.Fingerprint == right.Fingerprint {
		t.Fatal("laptop and CI fingerprints unexpectedly match")
	}
	// PATH order is the laptop order, not sorted.
	if strings.Join(left.Stable.Environment.Path, "|") != "/home/dev/.local/bin|/usr/local/go/bin|/usr/bin" {
		t.Fatalf("PATH = %#v", left.Stable.Environment.Path)
	}
	names := toolNames(left)
	if !names["node"] || !names["go"] || !names["git"] || !names["python3"] {
		t.Fatalf("laptop tools = %v", names)
	}
	if toolNames(right)["node"] {
		t.Fatal("CI report included node, which is not installed")
	}

	result := diff.Compare(left, right, diff.Options{})
	text := result.Text()
	js, err := result.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if result.VolatileIgnored != true {
		t.Fatal("volatile should be ignored by default")
	}
	if strings.Contains(text, "laptop") && strings.Contains(text, "volatile.hostname") {
		t.Fatal("default diff included hostname")
	}
	for _, hint := range []string{
		"missing tool: node",
		"toolchain version mismatch: go",
		"PATH differs:",
		"locale/timezone:",
		"CA trust store differs:",
		"DNS resolver differs:",
		"user/uid mismatch:",
		"container vs host:",
		"CI environment:",
		"libc differs:",
		"working directory differs:",
		"root filesystem differs:",
		"kernel differs:",
	} {
		if !strings.Contains(text, hint) {
			t.Errorf("diff missing hint %q\n%s", hint, text)
		}
	}
	for _, secret := range []string{githubToken(), awsKey(), jwt(), dbURL(), "s3cret-value", "PRIVATE KEY", "DO-NOT-LEAK"} {
		if strings.Contains(text, secret) || strings.Contains(string(js), secret) {
			t.Fatalf("diff leaked %q", secret)
		}
	}
	// Volatile-only difference is ignored, then shown when requested.
	onlyVol := diff.Compare(left, left, diff.Options{})
	if onlyVol.StableDifferences != 0 || !strings.Contains(onlyVol.Text(), "no stable differences") {
		t.Fatalf("identical reports: %+v\n%s", onlyVol, onlyVol.Text())
	}
	changed := left
	changed.Volatile.Hostname = "somewhere-else"
	changed.Volatile.CapturedAt = "1999-01-01T00:00:00Z"
	ignored := diff.Compare(left, changed, diff.Options{})
	if ignored.Differences != 0 {
		t.Fatalf("volatile diff not ignored: %s", ignored.Text())
	}
	shown := diff.Compare(left, changed, diff.Options{IncludeVolatile: true})
	if shown.Differences == 0 || !strings.Contains(shown.Text(), "volatile.hostname") {
		t.Fatalf("include-volatile missed hostname:\n%s", shown.Text())
	}
}

func collectFixture(t *testing.T, name string, in Input) report.Report {
	t.Helper()
	in.FS = DirFS{Root: copyFixture(t, name)}
	if in.Now.IsZero() {
		in.Now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	}
	return Collect(in)
}

func copyFixture(t *testing.T, name string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller")
	}
	src := filepath.Join(filepath.Dir(file), "..", "..", "testdata", name)
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		}
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func toolNames(rep report.Report) map[string]bool {
	out := map[string]bool{}
	for _, tool := range rep.Stable.Toolchain.Tools {
		out[tool.Name] = true
	}
	return out
}
