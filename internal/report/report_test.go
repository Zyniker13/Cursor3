package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCanonicalKeyOrderAndTrailingNewline(t *testing.T) {
	r := sampleReport()
	b, err := r.JSON(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(b, []byte("\n")) || bytes.HasSuffix(b, []byte("\n\n")) {
		t.Fatalf("want a single trailing newline, got %q", b[len(b)-2:])
	}
	assertKeysSorted(t, b)
	again, err := MarshalCanonical(mustGeneric(t, b))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, again) {
		t.Fatalf("canonical JSON is not idempotent\n%s\n%s", b, again)
	}
	// Top-level key order is alphabetical, not struct order.
	text := string(b)
	fp := strings.Index(text, "\n  \"fingerprint\"")
	schema := strings.Index(text, "\n  \"schema_version\"")
	stable := strings.Index(text, "\n  \"stable\"")
	vol := strings.Index(text, "\n  \"volatile\"")
	if !(fp >= 0 && fp < schema && schema < stable && stable < vol) {
		t.Fatalf("top-level order wrong: fp=%d schema=%d stable=%d vol=%d\n%s", fp, schema, stable, vol, text)
	}
	certs := strings.Index(text, "\"certificates\"")
	dns := strings.Index(text, "\"dns\"")
	env := strings.Index(text, "\"environment\"")
	host := strings.Index(text, "\"host\"")
	locale := strings.Index(text, "\"locale\"")
	tools := strings.Index(text, "\"toolchain\"")
	if !(certs < dns && dns < env && env < host && host < locale && locale < tools) {
		t.Fatalf("stable section key order is not alphabetical")
	}
}

func TestTextSectionOrderAndPathOrder(t *testing.T) {
	r := sampleReport()
	text := r.Text(nil)
	prev := -1
	for _, header := range []string{"# toolchain", "# environment", "# locale", "# certificates", "# dns", "# host", "# volatile"} {
		i := strings.Index(text, header)
		if i < 0 || i <= prev {
			t.Fatalf("section %s at %d (prev %d)\n%s", header, i, prev, text)
		}
		prev = i
	}
	p0 := strings.Index(text, "environment.path[0]=/c")
	p1 := strings.Index(text, "environment.path[1]=/a")
	p2 := strings.Index(text, "environment.path[2]=/b")
	if !(p0 >= 0 && p0 < p1 && p1 < p2) {
		t.Fatalf("PATH order not preserved:\n%s", text)
	}
	if strings.Contains(text, "super-secret-token-value") {
		t.Fatal("secret present in text report")
	}
	if !strings.Contains(text, "environment.var[GITHUB_TOKEN]=<redacted len=") {
		t.Fatalf("redaction marker missing:\n%s", text)
	}
}

func TestSectionFilterKeepsFingerprint(t *testing.T) {
	r := sampleReport()
	full, err := r.JSON(nil)
	if err != nil {
		t.Fatal(err)
	}
	partial, err := r.JSON(map[string]bool{"toolchain": true})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(partial, []byte("\"dns\"")) || bytes.Contains(partial, []byte("\"environment\"")) {
		t.Fatalf("filter leaked sections: %s", partial)
	}
	if !bytes.Contains(partial, []byte(r.Fingerprint)) || !bytes.Contains(full, []byte(r.Fingerprint)) {
		t.Fatal("fingerprint missing")
	}
	text := r.Text(map[string]bool{"dns": true})
	if strings.Contains(text, "# toolchain") || strings.Contains(text, "# host") {
		t.Fatalf("text filter failed:\n%s", text)
	}
	if !strings.Contains(text, "# dns") || !strings.Contains(text, "fingerprint=") {
		t.Fatalf("text filter dropped requested data:\n%s", text)
	}
}

func TestParseSections(t *testing.T) {
	got, err := ParseSections([]string{"tools, env", "certs"})
	if err != nil {
		t.Fatal(err)
	}
	if !got["toolchain"] || !got["environment"] || !got["certificates"] {
		t.Fatalf("%v", got)
	}
	if _, err := ParseSections([]string{"nope"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestHashIgnoresVolatile(t *testing.T) {
	a := sampleReport()
	b := sampleReport()
	b.Volatile.Hostname = "other"
	b.Volatile.CapturedAt = "1999-01-01T00:00:00Z"
	ha, err := a.Stable.Hash(a.SchemaVersion)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := b.Stable.Hash(b.SchemaVersion)
	if err != nil {
		t.Fatal(err)
	}
	if ha != hb || ha != a.Fingerprint {
		t.Fatalf("hash mismatch %s %s %s", ha, hb, a.Fingerprint)
	}
	b.Stable.Locale.Timezone = "UTC"
	hc, err := b.Stable.Hash(b.SchemaVersion)
	if err != nil {
		t.Fatal(err)
	}
	if hc == ha {
		t.Fatal("stable change did not change hash")
	}
}

func sampleReport() Report {
	r := Report{
		SchemaVersion: SchemaVersion,
		Stable: Stable{
			Toolchain: Toolchain{Tools: []Tool{{
				Name: "git", Command: "git --version", Path: "/usr/bin/git", Version: "git version 2.43.0",
			}}},
			Environment: Environment{
				Path: []string{"/c", "/a", "/b"},
				Variables: []Variable{
					{Name: "GITHUB_TOKEN", Value: "<redacted len=24 sha256:aabbccdd>"},
					{Name: "HOME", Value: "/home/dev"},
					{Name: "PATH", Value: "/c:/a:/b"},
				},
			},
			Locale: Locale{
				Encoding: "UTF-8", Lang: "en_US.UTF-8", Timezone: "America/New_York",
				LocaltimeTarget: "/usr/share/zoneinfo/America/New_York", Umask: "0022",
				LC: map[string]string{"LC_CTYPE": "en_US.UTF-8"},
			},
			Certificates: Certificates{
				Kind: "bundle", StorePath: "/etc/ssl/certs/ca-certificates.crt", Count: 1,
				CustomEnv: []Variable{{Name: "SSL_CERT_FILE", Value: ""}},
				Certs:     []Cert{{Fingerprint: "sha256:abc", Subject: "CN=Test"}},
				Extra:     []ExtraStore{},
			},
			DNS: DNS{
				Nameservers:   []string{"192.168.1.1", "192.168.1.2"},
				Search:        []string{"home.arpa"},
				Options:       []string{"ndots:1"},
				NsswitchHosts: "files dns",
				Hosts:         []HostEntry{{IP: "127.0.0.1", Names: []string{"localhost"}}},
			},
			Host: Host{
				Arch: "amd64", Machine: "x86_64", Kernel: "6.8.12", Libc: "glibc",
				User: "dev", UID: "1000", GID: "1000", Groups: []string{"1000"},
				Cwd:       "/home/dev/project",
				OS:        OSInfo{Family: "linux", ID: "ubuntu", Name: "Ubuntu", PrettyName: "Ubuntu 24.04", Version: "24.04"},
				CI:        CI{Provider: "none", Signals: []string{}},
				Container: Container{Runtime: "none", Signals: []string{}},
				Mounts:    []Mount{{Target: "/", Type: "ext4", Source: "/dev/nvme0n1p2", Access: "rw"}},
			},
		},
		Volatile: Volatile{Hostname: "laptop", CapturedAt: "2026-01-02T03:04:05Z"},
	}
	fp, err := r.Stable.Hash(r.SchemaVersion)
	if err != nil {
		panic(err)
	}
	r.Fingerprint = fp
	return r
}

func assertKeysSorted(t *testing.T, b []byte) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := walkSorted(t, dec); err != nil {
		t.Fatal(err)
	}
}

func walkSorted(t *testing.T, dec *json.Decoder) error {
	t.Helper()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch d := tok.(type) {
	case json.Delim:
		switch d {
		case '{':
			var keys []string
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := kt.(string)
				keys = append(keys, key)
				if err := walkSorted(t, dec); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
			if !sortedStrings(keys) {
				t.Fatalf("object keys not sorted: %v", keys)
			}
		case '[':
			for dec.More() {
				if err := walkSorted(t, dec); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
		}
	}
	return nil
}

func sortedStrings(keys []string) bool {
	for i := 1; i < len(keys); i++ {
		if keys[i] < keys[i-1] {
			return false
		}
	}
	return true
}

func mustGeneric(t *testing.T, b []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}
