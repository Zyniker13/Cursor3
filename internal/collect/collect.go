// Package collect reads an environment into a report.Report.
// Every input is injected. Collect does not read the live machine unless the
// caller passes a DirFS rooted at "/" and the live environment.
package collect

import (
	"time"

	"github.com/Zyniker13/Cursor3/internal/report"
)

// Collect builds a report from in. Missing files and missing tools are
// skipped. The returned report is normalized and carries a stable fingerprint
// of the stable sections.
func Collect(in Input) report.Report {
	fs := in.fs()
	in.FS = fs
	env := envMap(in.Environ)
	var r report.Report
	r.SchemaVersion = report.SchemaVersion
	r.Stable.Toolchain = collectToolchain(in)
	r.Stable.Environment = collectEnvironment(in.Environ, in.System.GOOS)
	r.Stable.Locale = collectLocale(fs, env, in.System.Umask)
	r.Stable.Certificates = collectCerts(fs, env)
	r.Stable.DNS = collectDNS(fs)
	r.Stable.Host = collectHost(fs, env, in.System)
	capMounts(&r.Stable.Host)
	r.Volatile = report.Volatile{
		CapturedAt: formatTime(in.Now),
		Hostname:   in.System.Hostname,
	}
	if in.Probe {
		r.Volatile.DNSProbe = probeDNS(in)
	}
	r.Normalize()
	if fp, err := r.Stable.Hash(r.SchemaVersion); err == nil {
		r.Fingerprint = fp
	}
	return r
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
