// Package report is the stable document produced by fingerprint.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// SchemaVersion is the version of the JSON document. The stable fingerprint
// hash covers this number plus the stable sections.
const SchemaVersion = 1

// Report is the full document. Volatile is ignored by diff unless requested.
type Report struct {
	Fingerprint   string   `json:"fingerprint"`
	SchemaVersion int      `json:"schema_version"`
	Stable        Stable   `json:"stable"`
	Volatile      Volatile `json:"volatile"`
}

// Stable is the diffable core. It has no timestamps, hostnames, PIDs, or
// live DNS answers.
type Stable struct {
	Certificates Certificates `json:"certificates"`
	DNS          DNS          `json:"dns"`
	Environment  Environment  `json:"environment"`
	Host         Host         `json:"host"`
	Locale       Locale       `json:"locale"`
	Toolchain    Toolchain    `json:"toolchain"`
}

// Volatile holds values that change between otherwise identical runs.
type Volatile struct {
	CapturedAt string    `json:"captured_at"`
	DNSProbe   *DNSProbe `json:"dns_probe,omitempty"`
	Hostname   string    `json:"hostname"`
}

// DNSProbe is a live lookup. It is omitted unless --probe is set and diff
// ignores it by default.
type DNSProbe struct {
	Error   string   `json:"error,omitempty"`
	Name    string   `json:"name"`
	Results []string `json:"results"`
}

// Toolchain is the set of detected developer tools.
type Toolchain struct {
	Tools []Tool `json:"tools"`
}

// Tool is one installed command. Missing tools are omitted entirely.
type Tool struct {
	Command string `json:"command"`
	Name    string `json:"name"`
	Path    string `json:"path"`
	Version string `json:"version"`
}

// Environment is the process environment. Path preserves PATH order.
type Environment struct {
	Path      []string   `json:"path"`
	Variables []Variable `json:"variables"`
}

// Variable is one environment variable. Secret values are already redacted.
type Variable struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Locale is language, timezone, and file-creation mask.
type Locale struct {
	Encoding        string            `json:"encoding"`
	Lang            string            `json:"lang"`
	LC              map[string]string `json:"lc"`
	LocaltimeTarget string            `json:"localtime_target"`
	Timezone        string            `json:"timezone"`
	Umask           string            `json:"umask"`
}

// Certificates describes the trust store without PEM bodies or private keys.
type Certificates struct {
	Certs              []Cert       `json:"certs"`
	Count              int          `json:"count"`
	CustomEnv          []Variable   `json:"custom_env"`
	Extra              []ExtraStore `json:"extra"`
	Kind               string       `json:"kind"`
	SkippedPrivateKeys int          `json:"skipped_private_keys"`
	StorePath          string       `json:"store_path"`
	Unparsed           int          `json:"unparsed"`
}

// Cert is a CA fingerprint and subject.
type Cert struct {
	Fingerprint string `json:"fingerprint"`
	Subject     string `json:"subject"`
}

// ExtraStore is a trust bundle referenced by SSL_CERT_FILE and similar variables.
type ExtraStore struct {
	Certs              []Cert `json:"certs"`
	Count              int    `json:"count"`
	Error              string `json:"error,omitempty"`
	Kind               string `json:"kind"`
	Path               string `json:"path"`
	SkippedPrivateKeys int    `json:"skipped_private_keys"`
	Source             string `json:"source"`
	Unparsed           int    `json:"unparsed"`
}

// DNS is resolver configuration. Nameserver order is preserved.
type DNS struct {
	Hosts         []HostEntry `json:"hosts"`
	Nameservers   []string    `json:"nameservers"`
	NsswitchHosts string      `json:"nsswitch_hosts"`
	Options       []string    `json:"options"`
	Search        []string    `json:"search"`
}

// HostEntry is one /etc/hosts address and its names.
type HostEntry struct {
	IP    string   `json:"ip"`
	Names []string `json:"names"`
}

// Host is the machine, user, mount, container, and CI picture.
type Host struct {
	Arch            string    `json:"arch"`
	CI              CI        `json:"ci"`
	Container       Container `json:"container"`
	Cwd             string    `json:"cwd"`
	GID             string    `json:"gid"`
	Groups          []string  `json:"groups"`
	Kernel          string    `json:"kernel"`
	Libc            string    `json:"libc"`
	Machine         string    `json:"machine"`
	Mounts          []Mount   `json:"mounts"`
	MountsTruncated bool      `json:"mounts_truncated"`
	OS              OSInfo    `json:"os"`
	UID             string    `json:"uid"`
	User            string    `json:"user"`
}

// OSInfo is the operating system identity.
type OSInfo struct {
	Family     string `json:"family"`
	ID         string `json:"id"`
	Name       string `json:"name"`
	PrettyName string `json:"pretty_name"`
	Version    string `json:"version"`
}

// Container is host-versus-container detection.
type Container struct {
	Devcontainer bool     `json:"devcontainer"`
	InContainer  bool     `json:"in_container"`
	Runtime      string   `json:"runtime"`
	Signals      []string `json:"signals"`
}

// CI is continuous-integration detection.
type CI struct {
	InCI     bool     `json:"in_ci"`
	Provider string   `json:"provider"`
	Signals  []string `json:"signals"`
}

// Mount is a notable filesystem mount.
type Mount struct {
	Access string `json:"access"`
	Source string `json:"source"`
	Target string `json:"target"`
	Type   string `json:"type"`
}

// SectionOrder is the text-report order. JSON objects are sorted by key
// instead, which is alphabetical and stable.
var SectionOrder = []string{
	"toolchain",
	"environment",
	"locale",
	"certificates",
	"dns",
	"host",
	"volatile",
}

// Normalize fills empty collections, sorts set-like fields, and leaves
// ordered fields (PATH, nameservers, search, options) in their original order.
func (r *Report) Normalize() {
	if r.SchemaVersion == 0 {
		r.SchemaVersion = SchemaVersion
	}
	s := &r.Stable

	sort.Slice(s.Toolchain.Tools, func(i, j int) bool {
		return s.Toolchain.Tools[i].Name < s.Toolchain.Tools[j].Name
	})
	s.Toolchain.Tools = nz(s.Toolchain.Tools)

	s.Environment.Path = nz(s.Environment.Path)
	sort.Slice(s.Environment.Variables, func(i, j int) bool {
		return s.Environment.Variables[i].Name < s.Environment.Variables[j].Name
	})
	s.Environment.Variables = nz(s.Environment.Variables)

	if s.Locale.LC == nil {
		s.Locale.LC = map[string]string{}
	}

	sort.Slice(s.Certificates.Certs, func(i, j int) bool {
		return s.Certificates.Certs[i].Fingerprint < s.Certificates.Certs[j].Fingerprint
	})
	s.Certificates.Certs = nz(s.Certificates.Certs)
	s.Certificates.Count = len(s.Certificates.Certs)
	sort.Slice(s.Certificates.CustomEnv, func(i, j int) bool {
		return s.Certificates.CustomEnv[i].Name < s.Certificates.CustomEnv[j].Name
	})
	s.Certificates.CustomEnv = nz(s.Certificates.CustomEnv)
	for i := range s.Certificates.Extra {
		e := &s.Certificates.Extra[i]
		sort.Slice(e.Certs, func(a, b int) bool {
			return e.Certs[a].Fingerprint < e.Certs[b].Fingerprint
		})
		e.Certs = nz(e.Certs)
		e.Count = len(e.Certs)
	}
	sort.Slice(s.Certificates.Extra, func(i, j int) bool {
		return s.Certificates.Extra[i].Source < s.Certificates.Extra[j].Source
	})
	s.Certificates.Extra = nz(s.Certificates.Extra)
	if s.Certificates.Kind == "" {
		s.Certificates.Kind = "none"
	}

	s.DNS.Nameservers = nz(s.DNS.Nameservers)
	s.DNS.Search = nz(s.DNS.Search)
	s.DNS.Options = nz(s.DNS.Options)
	for i := range s.DNS.Hosts {
		sort.Strings(s.DNS.Hosts[i].Names)
		s.DNS.Hosts[i].Names = nz(s.DNS.Hosts[i].Names)
	}
	sort.Slice(s.DNS.Hosts, func(i, j int) bool {
		if s.DNS.Hosts[i].IP != s.DNS.Hosts[j].IP {
			return s.DNS.Hosts[i].IP < s.DNS.Hosts[j].IP
		}
		return strings.Join(s.DNS.Hosts[i].Names, ",") < strings.Join(s.DNS.Hosts[j].Names, ",")
	})
	s.DNS.Hosts = nz(s.DNS.Hosts)

	s.Host.Groups = nz(s.Host.Groups)
	sort.Slice(s.Host.Mounts, func(i, j int) bool {
		if s.Host.Mounts[i].Target != s.Host.Mounts[j].Target {
			return s.Host.Mounts[i].Target < s.Host.Mounts[j].Target
		}
		if s.Host.Mounts[i].Type != s.Host.Mounts[j].Type {
			return s.Host.Mounts[i].Type < s.Host.Mounts[j].Type
		}
		return s.Host.Mounts[i].Source < s.Host.Mounts[j].Source
	})
	s.Host.Mounts = nz(s.Host.Mounts)
	sort.Strings(s.Host.Container.Signals)
	s.Host.Container.Signals = uniq(s.Host.Container.Signals)
	sort.Strings(s.Host.CI.Signals)
	s.Host.CI.Signals = uniq(s.Host.CI.Signals)
	if s.Host.Container.Runtime == "" {
		s.Host.Container.Runtime = "none"
	}
	if s.Host.CI.Provider == "" {
		s.Host.CI.Provider = "none"
	}
	if s.Host.Libc == "" {
		s.Host.Libc = "unknown"
	}
	if s.Host.OS.Family == "" {
		s.Host.OS.Family = "unknown"
	}

	if r.Volatile.DNSProbe != nil {
		sort.Strings(r.Volatile.DNSProbe.Results)
		r.Volatile.DNSProbe.Results = nz(r.Volatile.DNSProbe.Results)
	}
}

// Hash is the fingerprint of the stable subset. Two runs with the same stable
// inputs produce the same hash. Volatile fields are not part of the input.
func (s Stable) Hash(schema int) (string, error) {
	payload := struct {
		SchemaVersion int    `json:"schema_version"`
		Stable        Stable `json:"stable"`
	}{SchemaVersion: schema, Stable: s}
	b, err := MarshalCompact(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func nz[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func uniq(s []string) []string {
	if len(s) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(s))
	var prev string
	for i, v := range s {
		if i > 0 && v == prev {
			continue
		}
		out = append(out, v)
		prev = v
	}
	return out
}
