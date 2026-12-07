package collect

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/Zyniker13/Cursor3/internal/redact"
	"github.com/Zyniker13/Cursor3/internal/report"
)

// certEnvNames are recorded even when unset so a diff can see a variable
// appear on only one side. The list is sorted.
var certEnvNames = []string{
	"CURL_CA_BUNDLE",
	"GIT_SSL_CAINFO",
	"GIT_SSL_CAPATH",
	"NODE_EXTRA_CA_CERTS",
	"REQUESTS_CA_BUNDLE",
	"SSL_CERT_DIR",
	"SSL_CERT_FILE",
}

var bundleCandidates = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
	"/etc/ssl/ca-bundle.pem",
	"/etc/ssl/certs/ca-bundle.crt",
	"/opt/homebrew/etc/ca-certificates/cert.pem",
	"/usr/local/etc/openssl/cert.pem",
	"/usr/local/etc/openssl@3/cert.pem",
}

var dirCandidates = []string{
	"/etc/ssl/certs",
	"/etc/pki/tls/certs",
	"/etc/pki/ca-trust/extracted/pem",
}

type pemResult struct {
	certs    []report.Cert
	skipped  int
	unparsed int
	err      string
}

func collectCerts(fs FS, env map[string]string) report.Certificates {
	kind, storePath, parsed := loadSystemStore(fs)
	out := report.Certificates{
		Kind:               kind,
		StorePath:          storePath,
		Certs:              parsed.certs,
		SkippedPrivateKeys: parsed.skipped,
		Unparsed:           parsed.unparsed,
	}
	if out.Kind == "" {
		out.Kind = "none"
	}
	custom := make([]report.Variable, 0, len(certEnvNames))
	var extras []report.ExtraStore
	for _, name := range certEnvNames {
		raw := env[name]
		display, pemBody := presentCertEnv(raw)
		custom = append(custom, report.Variable{Name: name, Value: display})
		if pemBody != "" {
			cs, sk, un := parsePEMCerts([]byte(pemBody))
			cs = dedupeCerts(cs)
			extras = append(extras, report.ExtraStore{
				Source:             "env:" + name,
				Kind:               "pem",
				Certs:              cs,
				Count:              len(cs),
				SkippedPrivateKeys: sk,
				Unparsed:           un,
			})
			continue
		}
		if raw == "" || strings.HasPrefix(display, "<redacted ") {
			continue
		}
		if storePath != "" && path.Clean(raw) == path.Clean(storePath) {
			continue
		}
		extras = append(extras, loadExtra(fs, "env:"+name, raw))
	}
	out.CustomEnv = custom
	out.Extra = extras
	return out
}

func presentCertEnv(raw string) (display, pemBody string) {
	if raw == "" {
		return "", ""
	}
	if strings.Contains(raw, "-----BEGIN ") {
		// Any PEM is omitted from the report. Certificate PEMs are still parsed
		// into fingerprints; private keys are not parsed and never echoed.
		display = redact.Placeholder(raw)
		upper := strings.ToUpper(raw)
		if strings.Contains(upper, "PRIVATE KEY") {
			return display, ""
		}
		if strings.Contains(upper, "CERTIFICATE") {
			return display, raw
		}
		return display, ""
	}
	if redact.ValueHasSecret(raw) {
		return redact.Placeholder(raw), ""
	}
	return raw, ""
}

func loadSystemStore(fs FS) (kind, storePath string, parsed pemResult) {
	for _, c := range bundleCandidates {
		b, errStr := readLimited(fs, c, 8<<20)
		if errStr == "missing" || errStr == "directory" {
			continue
		}
		if errStr != "" {
			return "bundle", c, pemResult{err: errStr}
		}
		if len(b) == 0 {
			continue
		}
		cs, sk, un := parsePEMCerts(b)
		cs = dedupeCerts(cs)
		if len(cs) == 0 && sk == 0 {
			continue
		}
		return "bundle", c, pemResult{certs: cs, skipped: sk, unparsed: un}
	}
	for _, dir := range dirCandidates {
		st, err := fs.Stat(dir)
		if err != nil || !st.IsDir() {
			continue
		}
		cs, sk, un, errStr := parseDir(fs, dir)
		if errStr != "" {
			return "directory", dir, pemResult{err: errStr}
		}
		if len(cs) == 0 && sk == 0 {
			continue
		}
		return "directory", dir, pemResult{certs: cs, skipped: sk, unparsed: un}
	}
	return "none", "", pemResult{}
}

func loadExtra(fs FS, source, p string) report.ExtraStore {
	st, err := fs.Lstat(p)
	if err != nil {
		errStr := "unreadable"
		if os.IsNotExist(err) {
			errStr = "missing"
		}
		return report.ExtraStore{Source: source, Path: p, Kind: "file", Error: errStr}
	}
	st, err = fs.Stat(p)
	if err != nil {
		return report.ExtraStore{Source: source, Path: p, Kind: "file", Error: "unreadable"}
	}
	if st.IsDir() {
		cs, sk, un, errStr := parseDir(fs, p)
		return report.ExtraStore{
			Source:             source,
			Path:               p,
			Kind:               "directory",
			Error:              errStr,
			Certs:              cs,
			Count:              len(cs),
			SkippedPrivateKeys: sk,
			Unparsed:           un,
		}
	}
	b, errStr := readLimited(fs, p, 8<<20)
	if errStr != "" {
		return report.ExtraStore{Source: source, Path: p, Kind: "bundle", Error: errStr}
	}
	cs, sk, un := parsePEMCerts(b)
	cs = dedupeCerts(cs)
	return report.ExtraStore{
		Source:             source,
		Path:               p,
		Kind:               "bundle",
		Certs:              cs,
		Count:              len(cs),
		SkippedPrivateKeys: sk,
		Unparsed:           un,
	}
}

func parseDir(fs FS, dir string) (certs []report.Cert, skipped, unparsed int, errStr string) {
	entries, err := fs.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, 0, "missing"
		}
		return nil, 0, 0, "unreadable"
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if len(names) > 5000 {
		names = names[:5000]
	}
	for _, name := range names {
		p := path.Join(dir, name)
		b, e := readLimited(fs, p, 2<<20)
		if e != "" {
			continue
		}
		cs, sk, un := parsePEMCerts(b)
		certs = append(certs, cs...)
		skipped += sk
		unparsed += un
	}
	return dedupeCerts(certs), skipped, unparsed, ""
}

func parsePEMCerts(pemBytes []byte) (certs []report.Cert, skipped, unparsed int) {
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		typeUpper := strings.ToUpper(block.Type)
		if strings.Contains(typeUpper, "PRIVATE KEY") {
			skipped++
			continue
		}
		if typeUpper != "CERTIFICATE" && typeUpper != "TRUSTED CERTIFICATE" && typeUpper != "X509 CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			unparsed++
			continue
		}
		sum := sha256.Sum256(c.Raw)
		subject := cleanSubject(c.Subject.String())
		certs = append(certs, report.Cert{
			Fingerprint: "sha256:" + hex.EncodeToString(sum[:]),
			Subject:     subject,
		})
	}
	return certs, skipped, unparsed
}

func dedupeCerts(in []report.Cert) []report.Cert {
	if len(in) == 0 {
		return []report.Cert{}
	}
	sort.Slice(in, func(i, j int) bool { return in[i].Fingerprint < in[j].Fingerprint })
	out := make([]report.Cert, 0, len(in))
	prev := ""
	for _, c := range in {
		if c.Fingerprint == prev {
			continue
		}
		prev = c.Fingerprint
		out = append(out, c)
	}
	return out
}

func cleanSubject(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
