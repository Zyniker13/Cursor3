// Package diff compares two fingerprint reports. Volatile fields are ignored
// unless Options ask for them.
package diff

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/Zyniker13/Cursor3/internal/redact"
	"github.com/Zyniker13/Cursor3/internal/report"
)

// Change is one stable (or explicitly requested volatile) difference.
type Change struct {
	Field   string `json:"field"`
	Left    string `json:"left"`
	Op      string `json:"op"`
	Right   string `json:"right"`
	Section string `json:"section"`
}

// Result is a categorized diff plus likely-cause hints.
type Result struct {
	Changes           []Change `json:"changes"`
	Differences       int      `json:"differences"`
	Hints             []string `json:"hints"`
	LeftFingerprint   string   `json:"left_fingerprint"`
	RightFingerprint  string   `json:"right_fingerprint"`
	StableDifferences int      `json:"stable_differences"`
	VolatileIgnored   bool     `json:"volatile_ignored"`
}

// Options controls which parts of the report are compared.
type Options struct {
	IncludeVolatile bool
	Sections        map[string]bool
}

// Load reads a fingerprint JSON report. The file must contain schema_version
// and a stable object.
func Load(path string) (report.Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return report.Report{}, err
	}
	return Parse(b)
}

// Parse decodes a report from JSON.
func Parse(b []byte) (report.Report, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(b, &probe); err != nil {
		return report.Report{}, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, ok := probe["schema_version"]; !ok {
		return report.Report{}, fmt.Errorf("not a fingerprint report: missing schema_version")
	}
	if _, ok := probe["stable"]; !ok {
		return report.Report{}, fmt.Errorf("not a fingerprint report: missing stable")
	}
	var r report.Report
	if err := json.Unmarshal(b, &r); err != nil {
		return report.Report{}, fmt.Errorf("invalid fingerprint report: %w", err)
	}
	return r, nil
}

// Compare returns the categorized diff of left and right.
func Compare(left, right report.Report, opts Options) Result {
	vol := includeVolatile(opts)
	var changes []Change
	if len(opts.Sections) == 0 || opts.Sections["meta"] {
		if left.SchemaVersion != right.SchemaVersion && len(opts.Sections) == 0 {
			changes = append(changes, Change{
				Section: "meta",
				Op:      "~",
				Field:   "schema_version",
				Left:    strconv.Itoa(left.SchemaVersion),
				Right:   strconv.Itoa(right.SchemaVersion),
			})
		}
	}
	if want(opts.Sections, "toolchain") {
		diffTools(&changes, left.Stable.Toolchain.Tools, right.Stable.Toolchain.Tools)
	}
	if want(opts.Sections, "environment") {
		diffEnv(&changes, left.Stable.Environment, right.Stable.Environment)
	}
	if want(opts.Sections, "locale") {
		diffLocale(&changes, left.Stable.Locale, right.Stable.Locale)
	}
	if want(opts.Sections, "certificates") {
		diffCerts(&changes, left.Stable.Certificates, right.Stable.Certificates)
	}
	if want(opts.Sections, "dns") {
		diffDNS(&changes, left.Stable.DNS, right.Stable.DNS)
	}
	if want(opts.Sections, "host") {
		diffHost(&changes, left.Stable.Host, right.Stable.Host)
	}
	if vol {
		diffVolatile(&changes, left.Volatile, right.Volatile)
	}
	sort.Slice(changes, func(i, j int) bool {
		ri, rj := sectionRank(changes[i].Section), sectionRank(changes[j].Section)
		if ri != rj {
			return ri < rj
		}
		if changes[i].Field != changes[j].Field {
			return changes[i].Field < changes[j].Field
		}
		return changes[i].Op < changes[j].Op
	})
	hints := likelyCauses(left.Stable, right.Stable, opts.Sections)
	stableN := 0
	for _, c := range changes {
		if c.Section != "volatile" && c.Section != "meta" {
			stableN++
		}
	}
	return Result{
		Changes:           changes,
		Differences:       len(changes),
		Hints:             hints,
		LeftFingerprint:   left.Fingerprint,
		RightFingerprint:  right.Fingerprint,
		StableDifferences: stableN,
		VolatileIgnored:   !vol,
	}
}

func includeVolatile(opts Options) bool {
	if len(opts.Sections) > 0 {
		return opts.Sections["volatile"]
	}
	return opts.IncludeVolatile
}

func want(sections map[string]bool, name string) bool {
	if len(sections) == 0 {
		return true
	}
	return sections[name]
}

func sectionRank(name string) int {
	switch name {
	case "meta":
		return 0
	case "toolchain":
		return 1
	case "environment":
		return 2
	case "locale":
		return 3
	case "certificates":
		return 4
	case "dns":
		return 5
	case "host":
		return 6
	case "volatile":
		return 7
	case "likely_causes":
		return 8
	default:
		return 9
	}
}

func addScalar(out *[]Change, section, field, left, right string) {
	if left == right {
		return
	}
	*out = append(*out, Change{
		Section: section,
		Op:      "~",
		Field:   field,
		Left:    redact.Display(field, left),
		Right:   redact.Display(field, right),
	})
}

func diffTools(out *[]Change, left, right []report.Tool) {
	lm := map[string]report.Tool{}
	rm := map[string]report.Tool{}
	for _, t := range left {
		lm[t.Name] = t
	}
	for _, t := range right {
		rm[t.Name] = t
	}
	names := unionKeys(lm, rm)
	for _, n := range names {
		a, aok := lm[n]
		b, bok := rm[n]
		field := "toolchain.tool[" + n + "]"
		switch {
		case aok && !bok:
			*out = append(*out, Change{Section: "toolchain", Op: "-", Field: field, Left: redact.Display(field, toolSummary(a))})
		case !aok && bok:
			*out = append(*out, Change{Section: "toolchain", Op: "+", Field: field, Right: redact.Display(field, toolSummary(b))})
		default:
			addScalar(out, "toolchain", field+".command", a.Command, b.Command)
			addScalar(out, "toolchain", field+".path", a.Path, b.Path)
			addScalar(out, "toolchain", field+".version", a.Version, b.Version)
		}
	}
}

func toolSummary(t report.Tool) string {
	return "path=" + t.Path + " version=" + t.Version
}

func diffEnv(out *[]Change, left, right report.Environment) {
	if !equalStrings(left.Path, right.Path) {
		*out = append(*out, Change{
			Section: "environment",
			Op:      "~",
			Field:   "environment.path",
			Left:    redact.Display("environment.path", showList(left.Path)),
			Right:   redact.Display("environment.path", showList(right.Path)),
		})
	}
	diffVars(out, "environment", "environment.var", left.Variables, right.Variables)
}

func diffVars(out *[]Change, section, prefix string, left, right []report.Variable) {
	lm := map[string]string{}
	rm := map[string]string{}
	for _, v := range left {
		lm[v.Name] = v.Value
	}
	for _, v := range right {
		rm[v.Name] = v.Value
	}
	names := unionStringMaps(lm, rm)
	for _, n := range names {
		lv, lok := lm[n]
		rv, rok := rm[n]
		field := prefix + "[" + n + "]"
		switch {
		case lok && !rok:
			*out = append(*out, Change{Section: section, Op: "-", Field: field, Left: redact.Display(field, lv)})
		case !lok && rok:
			*out = append(*out, Change{Section: section, Op: "+", Field: field, Right: redact.Display(field, rv)})
		default:
			addScalar(out, section, field, lv, rv)
		}
	}
}

func diffLocale(out *[]Change, left, right report.Locale) {
	addScalar(out, "locale", "locale.encoding", left.Encoding, right.Encoding)
	addScalar(out, "locale", "locale.lang", left.Lang, right.Lang)
	addScalar(out, "locale", "locale.localtime_target", left.LocaltimeTarget, right.LocaltimeTarget)
	addScalar(out, "locale", "locale.timezone", left.Timezone, right.Timezone)
	addScalar(out, "locale", "locale.umask", left.Umask, right.Umask)
	keys := map[string]struct{}{}
	for k := range left.LC {
		keys[k] = struct{}{}
	}
	for k := range right.LC {
		keys[k] = struct{}{}
	}
	ordered := make([]string, 0, len(keys))
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)
	for _, k := range ordered {
		addScalar(out, "locale", "locale.lc["+k+"]", left.LC[k], right.LC[k])
	}
}

func diffCerts(out *[]Change, left, right report.Certificates) {
	addScalar(out, "certificates", "certificates.kind", left.Kind, right.Kind)
	addScalar(out, "certificates", "certificates.store_path", left.StorePath, right.StorePath)
	addScalar(out, "certificates", "certificates.count", strconv.Itoa(left.Count), strconv.Itoa(right.Count))
	addScalar(out, "certificates", "certificates.skipped_private_keys", strconv.Itoa(left.SkippedPrivateKeys), strconv.Itoa(right.SkippedPrivateKeys))
	addScalar(out, "certificates", "certificates.unparsed", strconv.Itoa(left.Unparsed), strconv.Itoa(right.Unparsed))
	diffVars(out, "certificates", "certificates.custom", left.CustomEnv, right.CustomEnv)
	diffCertList(out, "certificates", "certificates.cert", left.Certs, right.Certs)
	diffExtra(out, left.Extra, right.Extra)
}

func diffCertList(out *[]Change, section, prefix string, left, right []report.Cert) {
	lm := map[string]report.Cert{}
	rm := map[string]report.Cert{}
	for _, c := range left {
		lm[c.Fingerprint] = c
	}
	for _, c := range right {
		rm[c.Fingerprint] = c
	}
	for _, fp := range unionCerts(lm, rm) {
		a, aok := lm[fp]
		b, bok := rm[fp]
		field := prefix + "[" + fp + "]"
		switch {
		case aok && !bok:
			*out = append(*out, Change{Section: section, Op: "-", Field: field, Left: a.Subject})
		case !aok && bok:
			*out = append(*out, Change{Section: section, Op: "+", Field: field, Right: b.Subject})
		default:
			addScalar(out, section, field+".subject", a.Subject, b.Subject)
		}
	}
}

func diffExtra(out *[]Change, left, right []report.ExtraStore) {
	lm := map[string]report.ExtraStore{}
	rm := map[string]report.ExtraStore{}
	for _, e := range left {
		lm[e.Source] = e
	}
	for _, e := range right {
		rm[e.Source] = e
	}
	names := make([]string, 0, len(lm)+len(rm))
	seen := map[string]bool{}
	for k := range lm {
		seen[k] = true
		names = append(names, k)
	}
	for k := range rm {
		if !seen[k] {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		a, aok := lm[n]
		b, bok := rm[n]
		field := "certificates.extra[" + n + "]"
		switch {
		case aok && !bok:
			*out = append(*out, Change{Section: "certificates", Op: "-", Field: field, Left: extraSummary(a)})
		case !aok && bok:
			*out = append(*out, Change{Section: "certificates", Op: "+", Field: field, Right: extraSummary(b)})
		default:
			addScalar(out, "certificates", field+".path", a.Path, b.Path)
			addScalar(out, "certificates", field+".kind", a.Kind, b.Kind)
			addScalar(out, "certificates", field+".error", a.Error, b.Error)
			addScalar(out, "certificates", field+".count", strconv.Itoa(a.Count), strconv.Itoa(b.Count))
			diffCertList(out, "certificates", field+".cert", a.Certs, b.Certs)
		}
	}
}

func extraSummary(e report.ExtraStore) string {
	s := "path=" + e.Path + " kind=" + e.Kind + " count=" + strconv.Itoa(e.Count)
	if e.Error != "" {
		s += " error=" + e.Error
	}
	return s
}

func diffDNS(out *[]Change, left, right report.DNS) {
	addJoined(out, "dns", "dns.nameservers", left.Nameservers, right.Nameservers)
	addJoined(out, "dns", "dns.search", left.Search, right.Search)
	addJoined(out, "dns", "dns.options", left.Options, right.Options)
	addScalar(out, "dns", "dns.nsswitch_hosts", left.NsswitchHosts, right.NsswitchHosts)
	lm := map[string]string{}
	rm := map[string]string{}
	for _, h := range left.Hosts {
		lm[h.IP] = strings.Join(h.Names, ",")
	}
	for _, h := range right.Hosts {
		rm[h.IP] = strings.Join(h.Names, ",")
	}
	for _, ip := range unionStringMaps(lm, rm) {
		lv, lok := lm[ip]
		rv, rok := rm[ip]
		field := "dns.host[" + ip + "]"
		switch {
		case lok && !rok:
			*out = append(*out, Change{Section: "dns", Op: "-", Field: field, Left: lv})
		case !lok && rok:
			*out = append(*out, Change{Section: "dns", Op: "+", Field: field, Right: rv})
		default:
			addScalar(out, "dns", field, lv, rv)
		}
	}
}

func diffHost(out *[]Change, left, right report.Host) {
	addScalar(out, "host", "host.arch", left.Arch, right.Arch)
	addScalar(out, "host", "host.machine", left.Machine, right.Machine)
	addScalar(out, "host", "host.kernel", left.Kernel, right.Kernel)
	addScalar(out, "host", "host.libc", left.Libc, right.Libc)
	addScalar(out, "host", "host.cwd", left.Cwd, right.Cwd)
	addScalar(out, "host", "host.user", left.User, right.User)
	addScalar(out, "host", "host.uid", left.UID, right.UID)
	addScalar(out, "host", "host.gid", left.GID, right.GID)
	addJoined(out, "host", "host.groups", left.Groups, right.Groups)
	addScalar(out, "host", "host.os.family", left.OS.Family, right.OS.Family)
	addScalar(out, "host", "host.os.id", left.OS.ID, right.OS.ID)
	addScalar(out, "host", "host.os.name", left.OS.Name, right.OS.Name)
	addScalar(out, "host", "host.os.pretty_name", left.OS.PrettyName, right.OS.PrettyName)
	addScalar(out, "host", "host.os.version", left.OS.Version, right.OS.Version)
	addScalar(out, "host", "host.ci.in_ci", strconv.FormatBool(left.CI.InCI), strconv.FormatBool(right.CI.InCI))
	addScalar(out, "host", "host.ci.provider", left.CI.Provider, right.CI.Provider)
	diffStringSet(out, "host", "host.ci.signal", left.CI.Signals, right.CI.Signals)
	addScalar(out, "host", "host.container.in_container", strconv.FormatBool(left.Container.InContainer), strconv.FormatBool(right.Container.InContainer))
	addScalar(out, "host", "host.container.devcontainer", strconv.FormatBool(left.Container.Devcontainer), strconv.FormatBool(right.Container.Devcontainer))
	addScalar(out, "host", "host.container.runtime", left.Container.Runtime, right.Container.Runtime)
	diffStringSet(out, "host", "host.container.signal", left.Container.Signals, right.Container.Signals)
	addScalar(out, "host", "host.mounts_truncated", strconv.FormatBool(left.MountsTruncated), strconv.FormatBool(right.MountsTruncated))
	diffMounts(out, left.Mounts, right.Mounts)
}

func diffMounts(out *[]Change, left, right []report.Mount) {
	lm := map[string]report.Mount{}
	rm := map[string]report.Mount{}
	for _, m := range left {
		lm[mountKey(m)] = m
	}
	for _, m := range right {
		rm[mountKey(m)] = m
	}
	keys := map[string]struct{}{}
	for k := range lm {
		keys[k] = struct{}{}
	}
	for k := range rm {
		keys[k] = struct{}{}
	}
	ordered := make([]string, 0, len(keys))
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)
	for _, k := range ordered {
		a, aok := lm[k]
		b, bok := rm[k]
		field := "host.mount[" + k + "]"
		switch {
		case aok && !bok:
			*out = append(*out, Change{Section: "host", Op: "-", Field: field, Left: a.Access})
		case !aok && bok:
			*out = append(*out, Change{Section: "host", Op: "+", Field: field, Right: b.Access})
		default:
			addScalar(out, "host", field+".access", a.Access, b.Access)
		}
	}
}

func mountKey(m report.Mount) string {
	return m.Target + "|" + m.Type + "|" + m.Source
}

func diffVolatile(out *[]Change, left, right report.Volatile) {
	addScalar(out, "volatile", "volatile.hostname", left.Hostname, right.Hostname)
	addScalar(out, "volatile", "volatile.captured_at", left.CapturedAt, right.CapturedAt)
	switch {
	case left.DNSProbe == nil && right.DNSProbe == nil:
	case left.DNSProbe == nil:
		*out = append(*out, Change{Section: "volatile", Op: "+", Field: "volatile.dns_probe", Right: right.DNSProbe.Name})
	case right.DNSProbe == nil:
		*out = append(*out, Change{Section: "volatile", Op: "-", Field: "volatile.dns_probe", Left: left.DNSProbe.Name})
	default:
		addScalar(out, "volatile", "volatile.dns_probe.name", left.DNSProbe.Name, right.DNSProbe.Name)
		addScalar(out, "volatile", "volatile.dns_probe.error", left.DNSProbe.Error, right.DNSProbe.Error)
		addJoined(out, "volatile", "volatile.dns_probe.results", left.DNSProbe.Results, right.DNSProbe.Results)
	}
}

func diffStringSet(out *[]Change, section, prefix string, left, right []string) {
	lm := map[string]bool{}
	rm := map[string]bool{}
	for _, s := range left {
		lm[s] = true
	}
	for _, s := range right {
		rm[s] = true
	}
	var keys []string
	seen := map[string]bool{}
	for k := range lm {
		keys = append(keys, k)
		seen[k] = true
	}
	for k := range rm {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		field := prefix + "[" + k + "]"
		switch {
		case lm[k] && !rm[k]:
			*out = append(*out, Change{Section: section, Op: "-", Field: field, Left: k})
		case rm[k] && !lm[k]:
			*out = append(*out, Change{Section: section, Op: "+", Field: field, Right: k})
		}
	}
}

func addJoined(out *[]Change, section, field string, left, right []string) {
	if equalStrings(left, right) {
		return
	}
	*out = append(*out, Change{
		Section: section,
		Op:      "~",
		Field:   field,
		Left:    showList(left),
		Right:   showList(right),
	})
}

func showList(parts []string) string {
	if len(parts) == 0 {
		return "<none>"
	}
	return strings.Join(parts, "|")
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func unionKeys(l, r map[string]report.Tool) []string {
	seen := map[string]bool{}
	var keys []string
	for k := range l {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range r {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func unionStringMaps(l, r map[string]string) []string {
	seen := map[string]bool{}
	var keys []string
	for k := range l {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range r {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func unionCerts(l, r map[string]report.Cert) []string {
	seen := map[string]bool{}
	var keys []string
	for k := range l {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range r {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// Text renders the diff as a line-oriented report.
func (r Result) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "left_fingerprint=%s\n", r.LeftFingerprint)
	fmt.Fprintf(&b, "right_fingerprint=%s\n", r.RightFingerprint)
	fmt.Fprintf(&b, "differences=%d\n", r.Differences)
	fmt.Fprintf(&b, "stable_differences=%d\n", r.StableDifferences)
	fmt.Fprintf(&b, "volatile_ignored=%t\n", r.VolatileIgnored)
	if r.StableDifferences == 0 {
		b.WriteString("no stable differences\n")
	}
	if r.Differences == 0 {
		return b.String()
	}
	current := ""
	for _, c := range r.Changes {
		if c.Section != current {
			current = c.Section
			fmt.Fprintf(&b, "\n# %s\n", current)
		}
		b.WriteString(formatChange(c))
		b.WriteByte('\n')
	}
	b.WriteString("\n# likely_causes\n")
	if len(r.Hints) == 0 {
		b.WriteString("- none\n")
		return b.String()
	}
	for _, h := range r.Hints {
		b.WriteString("- ")
		b.WriteString(escapeHint(h))
		b.WriteByte('\n')
	}
	return b.String()
}

// JSON returns the canonical JSON encoding of the diff.
func (r Result) JSON() ([]byte, error) {
	if r.Changes == nil {
		r.Changes = []Change{}
	}
	if r.Hints == nil {
		r.Hints = []string{}
	}
	return report.MarshalCanonical(r)
}

func formatChange(c Change) string {
	switch c.Op {
	case "~":
		return "~ " + c.Field + ": " + escapeHint(c.Left) + " -> " + escapeHint(c.Right)
	case "-":
		return "- " + c.Field + ": " + escapeHint(c.Left)
	case "+":
		return "+ " + c.Field + ": " + escapeHint(c.Right)
	default:
		return c.Op + " " + c.Field + ": " + escapeHint(c.Left) + " -> " + escapeHint(c.Right)
	}
}

func escapeHint(s string) string {
	s = strings.ReplaceAll(s, "\\", `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	return s
}
