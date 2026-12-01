package diff

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Zyniker13/Cursor3/internal/redact"
	"github.com/Zyniker13/Cursor3/internal/report"
)

func likelyCauses(left, right report.Stable, sections map[string]bool) []string {
	var hints []string
	if want(sections, "toolchain") {
		hints = append(hints, toolchainHints(left.Toolchain.Tools, right.Toolchain.Tools)...)
	}
	if want(sections, "environment") && !equalStrings(left.Environment.Path, right.Environment.Path) {
		if sameMultiset(left.Environment.Path, right.Environment.Path) {
			hints = append(hints, fmt.Sprintf("PATH order differs: %s -> %s. The first matching executable wins, so a reordered PATH can run a different binary than the laptop.", joinPath(left.Environment.Path), joinPath(right.Environment.Path)))
		} else {
			hints = append(hints, fmt.Sprintf("PATH differs: %s -> %s. The first matching executable wins, so a different PATH order or a missing directory changes which binary runs.", joinPath(left.Environment.Path), joinPath(right.Environment.Path)))
		}
	}
	if want(sections, "locale") && localeDiffers(left.Locale, right.Locale) {
		hints = append(hints, fmt.Sprintf("locale/timezone: timezone %q -> %q, encoding %q -> %q, lang %q -> %q, umask %s -> %s. Time formatting, collation, and file modes shift when TZ, LC_*, or umask differ between a laptop and CI.", left.Locale.Timezone, right.Locale.Timezone, left.Locale.Encoding, right.Locale.Encoding, left.Locale.Lang, right.Locale.Lang, left.Locale.Umask, right.Locale.Umask))
	}
	if want(sections, "certificates") && certsDiffer(left.Certificates, right.Certificates) {
		hints = append(hints, fmt.Sprintf("CA trust store differs: %s (%s) -> %s (%s). TLS verification fails when a CI image or container ships a smaller bundle, or when SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, or REQUESTS_CA_BUNDLE points at a root present on only one side.", emptyAs(left.Certificates.StorePath, "none"), certPhrase(left.Certificates.Count), emptyAs(right.Certificates.StorePath, "none"), certPhrase(right.Certificates.Count)))
	}
	if want(sections, "dns") && dnsDiffers(left.DNS, right.DNS) {
		hints = append(hints, fmt.Sprintf("DNS resolver differs: nameservers %s -> %s, search %s -> %s, nsswitch %q -> %q. Names that resolve on a laptop can fail in CI when resolv.conf or the hosts line differs.", joinComma(left.DNS.Nameservers), joinComma(right.DNS.Nameservers), joinComma(left.DNS.Search), joinComma(right.DNS.Search), left.DNS.NsswitchHosts, right.DNS.NsswitchHosts))
	}
	if want(sections, "host") {
		if left.Host.User != right.Host.User || left.Host.UID != right.Host.UID || left.Host.GID != right.Host.GID {
			hints = append(hints, fmt.Sprintf("user/uid mismatch: %s (%s:%s) -> %s (%s:%s). Permission and ownership checks fail when CI runs as a different user than the laptop.", left.Host.User, left.Host.UID, left.Host.GID, right.Host.User, right.Host.UID, right.Host.GID))
		}
		if left.Host.Container.Runtime != right.Host.Container.Runtime || left.Host.Container.InContainer != right.Host.Container.InContainer {
			hints = append(hints, fmt.Sprintf("container vs host: runtime %s -> %s. Overlay filesystems, a different user namespace, and a slim /etc are typical reasons a test passes on a laptop and fails in a container.", left.Host.Container.Runtime, right.Host.Container.Runtime))
		}
		if left.Host.CI.Provider != right.Host.CI.Provider || left.Host.CI.InCI != right.Host.CI.InCI {
			hints = append(hints, fmt.Sprintf("CI environment: provider %s -> %s. CI images set CI=true and often use a minimal locale, a different user, and a smaller CA bundle.", left.Host.CI.Provider, right.Host.CI.Provider))
		}
		if left.Host.Libc != right.Host.Libc {
			hints = append(hints, fmt.Sprintf("libc differs: %s -> %s. Binaries built against glibc fail on musl images such as Alpine, and the reverse fails too.", emptyAs(left.Host.Libc, "unknown"), emptyAs(right.Host.Libc, "unknown")))
		}
		if left.Host.Arch != right.Host.Arch || left.Host.Machine != right.Host.Machine {
			hints = append(hints, fmt.Sprintf("CPU architecture differs: %s/%s -> %s/%s. Native binaries and some fixtures are arch-specific.", left.Host.Arch, left.Host.Machine, right.Host.Arch, right.Host.Machine))
		}
		if left.Host.Cwd != right.Host.Cwd {
			hints = append(hints, fmt.Sprintf("working directory differs: %s -> %s. Relative paths and fixture lookups fail when CI checks out the repo somewhere else.", redact.Display("cwd", left.Host.Cwd), redact.Display("cwd", right.Host.Cwd)))
		}
		if rootType(left.Host.Mounts) != rootType(right.Host.Mounts) {
			hints = append(hints, fmt.Sprintf("root filesystem differs: %s -> %s. A laptop disk and a container overlay do not behave the same for file watches, permissions, or disk space.", rootType(left.Host.Mounts), rootType(right.Host.Mounts)))
		}
		if left.Host.Kernel != right.Host.Kernel {
			hints = append(hints, fmt.Sprintf("kernel differs: %s -> %s. Filesystem behavior and available syscalls can change across kernels.", emptyAs(left.Host.Kernel, "unknown"), emptyAs(right.Host.Kernel, "unknown")))
		}
	}
	return hints
}

func toolchainHints(left, right []report.Tool) []string {
	lm := map[string]report.Tool{}
	rm := map[string]report.Tool{}
	for _, t := range left {
		lm[t.Name] = t
	}
	for _, t := range right {
		rm[t.Name] = t
	}
	names := unionKeys(lm, rm)
	var missing []string
	var versions []string
	var paths []string
	for _, n := range names {
		a, aok := lm[n]
		b, bok := rm[n]
		switch {
		case aok && !bok:
			missing = append(missing, fmt.Sprintf("missing tool: %s is present only on the left (%s). A test that runs %s fails in the environment where it is not installed.", n, redact.Display("path", a.Path), n))
		case !aok && bok:
			missing = append(missing, fmt.Sprintf("missing tool: %s is present only on the right (%s). A test that runs %s fails in the environment where it is not installed.", n, redact.Display("path", b.Path), n))
		default:
			if a.Version != b.Version {
				versions = append(versions, fmt.Sprintf("toolchain version mismatch: %s changed from %q to %q. Tests can pass on one runtime and fail on the other when the compiler, interpreter, or package manager differs.", n, redact.Display("version", a.Version), redact.Display("version", b.Version)))
			} else if a.Path != b.Path {
				paths = append(paths, fmt.Sprintf("tool path differs: %s resolved to %s on the left and %s on the right. PATH or the install layout is resolving the same version to different binaries.", n, redact.Display("path", a.Path), redact.Display("path", b.Path)))
			}
		}
	}
	sort.Strings(missing)
	sort.Strings(versions)
	sort.Strings(paths)
	var out []string
	out = append(out, missing...)
	out = append(out, versions...)
	out = append(out, paths...)
	return out
}

func localeDiffers(l, r report.Locale) bool {
	if l.Timezone != r.Timezone || l.Lang != r.Lang || l.Encoding != r.Encoding || l.Umask != r.Umask || l.LocaltimeTarget != r.LocaltimeTarget {
		return true
	}
	if len(l.LC) != len(r.LC) {
		return true
	}
	for k, v := range l.LC {
		if r.LC[k] != v {
			return true
		}
	}
	return false
}

func certsDiffer(l, r report.Certificates) bool {
	if l.StorePath != r.StorePath || l.Count != r.Count || l.Kind != r.Kind || l.SkippedPrivateKeys != r.SkippedPrivateKeys {
		return true
	}
	if !sameCerts(l.Certs, r.Certs) || !sameVars(l.CustomEnv, r.CustomEnv) {
		return true
	}
	if len(l.Extra) != len(r.Extra) {
		return true
	}
	lm := map[string]report.ExtraStore{}
	for _, e := range l.Extra {
		lm[e.Source] = e
	}
	for _, e := range r.Extra {
		a, ok := lm[e.Source]
		if !ok || a.Path != e.Path || a.Error != e.Error || a.Count != e.Count || !sameCerts(a.Certs, e.Certs) {
			return true
		}
	}
	return false
}

func dnsDiffers(l, r report.DNS) bool {
	return !equalStrings(l.Nameservers, r.Nameservers) ||
		!equalStrings(l.Search, r.Search) ||
		!equalStrings(l.Options, r.Options) ||
		l.NsswitchHosts != r.NsswitchHosts ||
		!sameHosts(l.Hosts, r.Hosts)
}

func sameHosts(l, r []report.HostEntry) bool {
	if len(l) != len(r) {
		return false
	}
	lm := map[string]string{}
	for _, h := range l {
		lm[h.IP] = strings.Join(h.Names, ",")
	}
	for _, h := range r {
		if lm[h.IP] != strings.Join(h.Names, ",") {
			return false
		}
	}
	return true
}

func sameCerts(l, r []report.Cert) bool {
	if len(l) != len(r) {
		return false
	}
	lm := map[string]string{}
	for _, c := range l {
		lm[c.Fingerprint] = c.Subject
	}
	for _, c := range r {
		if lm[c.Fingerprint] != c.Subject {
			return false
		}
	}
	return true
}

func sameVars(l, r []report.Variable) bool {
	if len(l) != len(r) {
		return false
	}
	lm := map[string]string{}
	for _, v := range l {
		lm[v.Name] = v.Value
	}
	for _, v := range r {
		if lm[v.Name] != v.Value {
			return false
		}
	}
	return true
}

func sameMultiset(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]string(nil), a...)
	bb := append([]string(nil), b...)
	sort.Strings(aa)
	sort.Strings(bb)
	return equalStrings(aa, bb)
}

func rootType(mounts []report.Mount) string {
	for _, m := range mounts {
		if m.Target == "/" {
			return m.Type
		}
	}
	return "unknown"
}

func certPhrase(n int) string {
	if n == 1 {
		return "1 cert"
	}
	return fmt.Sprintf("%d certs", n)
}

func joinPath(parts []string) string {
	if len(parts) == 0 {
		return "<empty>"
	}
	return strings.Join(parts, "|")
}

func joinComma(parts []string) string {
	if len(parts) == 0 {
		return "<empty>"
	}
	return strings.Join(parts, ",")
}

func emptyAs(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
