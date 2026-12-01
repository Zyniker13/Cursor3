package collect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertificatesFingerprintsSkipPrivateKeys(t *testing.T) {
	root := t.TempDir()
	certPEM, fp, subjectNeedle := makeCert(t, "Laptop CA")
	keyBody := "NOTAREALPRIVATEKEYBODY"
	bundle := certPEM + "-----BEGIN PRIVATE KEY-----\nTk9UQVJFQUxQUklWQVRFS0VZQk9EWQ==\n-----END PRIVATE KEY-----\n"
	writeFile(t, root, "etc/ssl/certs/ca-certificates.crt", bundle)
	extraPEM, extraFP, _ := makeCert(t, "Extra CA")
	writeFile(t, root, "etc/ssl/extra.pem", extraPEM)

	rep := Collect(Input{
		FS: DirFS{Root: root},
		Environ: []string{
			"NODE_EXTRA_CA_CERTS=/etc/ssl/extra.pem",
			"SSL_CERT_FILE=" + certPEM,
		},
		System: System{GOOS: "linux"},
	})
	certs := rep.Stable.Certificates
	if certs.Kind != "bundle" || certs.StorePath != "/etc/ssl/certs/ca-certificates.crt" {
		t.Fatalf("store = %s %s", certs.Kind, certs.StorePath)
	}
	if certs.Count != 1 || certs.SkippedPrivateKeys != 1 {
		t.Fatalf("count=%d skipped=%d", certs.Count, certs.SkippedPrivateKeys)
	}
	if certs.Certs[0].Fingerprint != fp || !strings.Contains(certs.Certs[0].Subject, subjectNeedle) {
		t.Fatalf("cert = %+v want fp %s subject containing %s", certs.Certs[0], fp, subjectNeedle)
	}
	foundExtra := false
	for _, extra := range certs.Extra {
		if extra.Source == "env:NODE_EXTRA_CA_CERTS" && extra.Count == 1 && extra.Certs[0].Fingerprint == extraFP {
			foundExtra = true
		}
	}
	if !foundExtra {
		t.Fatalf("extra stores = %+v", certs.Extra)
	}
	blob := mustTextAndJSON(t, rep)
	if strings.Contains(blob, keyBody) || strings.Contains(blob, "PRIVATE KEY") || strings.Contains(blob, "BEGIN CERTIFICATE") || strings.Contains(blob, "Tk9UQVJFQUxQUklWQVRFS0VZQk9EWQ") {
		t.Fatalf("PEM material leaked:\n%s", blob)
	}
	// SSL_CERT_FILE was an inline certificate, not a path. It must be redacted
	// and still contribute fingerprints.
	var inline bool
	for _, v := range certs.CustomEnv {
		if v.Name == "SSL_CERT_FILE" && strings.HasPrefix(v.Value, "<redacted ") {
			inline = true
		}
	}
	if !inline {
		t.Fatalf("custom env = %+v", certs.CustomEnv)
	}
}

func TestDNSOrderAndHostSorting(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "etc/resolv.conf", "# comment\nnameserver 192.168.1.1\nnameserver 1.1.1.1\nsearch home.arpa lab.local\noptions ndots:1 timeout:2\n")
	writeFile(t, root, "etc/nsswitch.conf", "passwd: files\nhosts:   files dns myhostname\n# hosts: ignored\n")
	writeFile(t, root, "etc/hosts", "# comment\n10.1.0.1 zed alpha\n127.0.0.1 localhost\n::1 ip6-localhost\n")
	rep := Collect(Input{FS: DirFS{Root: root}, System: System{GOOS: "linux"}})
	dns := rep.Stable.DNS
	if strings.Join(dns.Nameservers, ",") != "192.168.1.1,1.1.1.1" {
		t.Fatalf("nameservers = %#v", dns.Nameservers)
	}
	if strings.Join(dns.Search, ",") != "home.arpa,lab.local" {
		t.Fatalf("search = %#v", dns.Search)
	}
	if dns.NsswitchHosts != "files dns myhostname" {
		t.Fatalf("nsswitch = %q", dns.NsswitchHosts)
	}
	if len(dns.Hosts) != 3 {
		t.Fatalf("hosts = %+v", dns.Hosts)
	}
	// Sorted by IP string. Names within an address are sorted.
	if dns.Hosts[0].IP != "10.1.0.1" || strings.Join(dns.Hosts[0].Names, ",") != "alpha,zed" {
		t.Fatalf("first host = %+v", dns.Hosts[0])
	}
	if dns.Hosts[1].IP != "127.0.0.1" || dns.Hosts[2].IP != "::1" {
		t.Fatalf("order = %+v", dns.Hosts)
	}
	text := rep.Text(nil)
	if strings.Index(text, "dns.nameserver[0]=192.168.1.1") > strings.Index(text, "dns.nameserver[1]=1.1.1.1") {
		t.Fatal("nameserver order lost in text")
	}
	if strings.Contains(text, "# comment") {
		t.Fatal("comment leaked")
	}
}

func TestProbeStaysOutOfStableHash(t *testing.T) {
	rep := Collect(Input{
		FS:    emptyFS{},
		Probe: true,
		Lookup: func(_ context.Context, host string) ([]string, error) {
			if host != "example.com" {
				t.Fatalf("lookup host = %s", host)
			}
			return []string{"203.0.113.5", "203.0.113.4"}, nil
		},
	})
	if rep.Volatile.DNSProbe == nil || rep.Volatile.DNSProbe.Name != "example.com" {
		t.Fatalf("probe = %+v", rep.Volatile.DNSProbe)
	}
	if strings.Join(rep.Volatile.DNSProbe.Results, ",") != "203.0.113.4,203.0.113.5" {
		t.Fatalf("results = %#v", rep.Volatile.DNSProbe.Results)
	}
	off := Collect(Input{FS: emptyFS{}})
	if off.Volatile.DNSProbe != nil {
		t.Fatal("default report included a live probe")
	}
	if off.Fingerprint != rep.Fingerprint {
		t.Fatalf("probe changed stable fingerprint %s vs %s", off.Fingerprint, rep.Fingerprint)
	}
	text := off.Text(nil)
	if strings.Contains(text, "dns_probe") {
		t.Fatalf("probe leaked into default text:\n%s", text)
	}
}

func makeCert(t *testing.T, cn string) (pemText, fingerprint, subjectNeedle string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Fingerprint Test"}},
		NotBefore:             time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2034, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return string(block), "sha256:" + hex.EncodeToString(sum[:]), "CN=" + cn
}

func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
