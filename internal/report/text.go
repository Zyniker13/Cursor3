package report

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Text renders a line-oriented report. Sections follow SectionOrder. PATH
// entries keep their original order. Values are escaped so each record is
// one line.
func (r Report) Text(sections map[string]bool) string {
	var b strings.Builder
	b.WriteString("fingerprint=")
	b.WriteString(escape(r.Fingerprint))
	b.WriteByte('\n')
	b.WriteString("schema_version=")
	b.WriteString(strconv.Itoa(r.SchemaVersion))
	b.WriteByte('\n')

	if Selected(sections, "toolchain") {
		writeToolchain(&b, r.Stable.Toolchain)
	}
	if Selected(sections, "environment") {
		writeEnvironment(&b, r.Stable.Environment)
	}
	if Selected(sections, "locale") {
		writeLocale(&b, r.Stable.Locale)
	}
	if Selected(sections, "certificates") {
		writeCerts(&b, r.Stable.Certificates)
	}
	if Selected(sections, "dns") {
		writeDNS(&b, r.Stable.DNS)
	}
	if Selected(sections, "host") {
		writeHost(&b, r.Stable.Host)
	}
	if Selected(sections, "volatile") {
		writeVolatile(&b, r.Volatile)
	}
	return b.String()
}

func section(b *strings.Builder, name string) {
	b.WriteByte('\n')
	b.WriteString("# ")
	b.WriteString(name)
	b.WriteByte('\n')
}

func line(b *strings.Builder, key, value string) {
	b.WriteString(key)
	b.WriteByte('=')
	b.WriteString(escape(value))
	b.WriteByte('\n')
}

func writeToolchain(b *strings.Builder, t Toolchain) {
	section(b, "toolchain")
	line(b, "toolchain.count", strconv.Itoa(len(t.Tools)))
	for _, tool := range t.Tools {
		base := "toolchain.tool[" + tool.Name + "]"
		line(b, base+".command", tool.Command)
		line(b, base+".path", tool.Path)
		line(b, base+".version", tool.Version)
	}
}

func writeEnvironment(b *strings.Builder, e Environment) {
	section(b, "environment")
	line(b, "environment.path.count", strconv.Itoa(len(e.Path)))
	for i, p := range e.Path {
		line(b, fmt.Sprintf("environment.path[%d]", i), p)
	}
	line(b, "environment.var.count", strconv.Itoa(len(e.Variables)))
	for _, v := range e.Variables {
		line(b, "environment.var["+v.Name+"]", v.Value)
	}
}

func writeLocale(b *strings.Builder, l Locale) {
	section(b, "locale")
	line(b, "locale.encoding", l.Encoding)
	line(b, "locale.lang", l.Lang)
	keys := make([]string, 0, len(l.LC))
	for k := range l.LC {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		line(b, "locale.lc["+k+"]", l.LC[k])
	}
	line(b, "locale.localtime_target", l.LocaltimeTarget)
	line(b, "locale.timezone", l.Timezone)
	line(b, "locale.umask", l.Umask)
}

func writeCerts(b *strings.Builder, c Certificates) {
	section(b, "certificates")
	line(b, "certificates.count", strconv.Itoa(c.Count))
	line(b, "certificates.kind", c.Kind)
	line(b, "certificates.skipped_private_keys", strconv.Itoa(c.SkippedPrivateKeys))
	line(b, "certificates.store_path", c.StorePath)
	line(b, "certificates.unparsed", strconv.Itoa(c.Unparsed))
	for _, v := range c.CustomEnv {
		line(b, "certificates.custom["+v.Name+"]", v.Value)
	}
	for _, cert := range c.Certs {
		line(b, "certificates.cert["+cert.Fingerprint+"].subject", cert.Subject)
	}
	for _, extra := range c.Extra {
		base := "certificates.extra[" + extra.Source + "]"
		line(b, base+".count", strconv.Itoa(extra.Count))
		if extra.Error != "" {
			line(b, base+".error", extra.Error)
		}
		line(b, base+".kind", extra.Kind)
		line(b, base+".path", extra.Path)
		line(b, base+".skipped_private_keys", strconv.Itoa(extra.SkippedPrivateKeys))
		for _, cert := range extra.Certs {
			line(b, base+".cert["+cert.Fingerprint+"].subject", cert.Subject)
		}
	}
}

func writeDNS(b *strings.Builder, d DNS) {
	section(b, "dns")
	line(b, "dns.nameserver.count", strconv.Itoa(len(d.Nameservers)))
	for i, ns := range d.Nameservers {
		line(b, fmt.Sprintf("dns.nameserver[%d]", i), ns)
	}
	line(b, "dns.search.count", strconv.Itoa(len(d.Search)))
	for i, s := range d.Search {
		line(b, fmt.Sprintf("dns.search[%d]", i), s)
	}
	line(b, "dns.option.count", strconv.Itoa(len(d.Options)))
	for i, o := range d.Options {
		line(b, fmt.Sprintf("dns.option[%d]", i), o)
	}
	line(b, "dns.nsswitch_hosts", d.NsswitchHosts)
	line(b, "dns.host.count", strconv.Itoa(len(d.Hosts)))
	for _, h := range d.Hosts {
		line(b, "dns.host["+h.IP+"]", strings.Join(h.Names, ","))
	}
}

func writeHost(b *strings.Builder, h Host) {
	section(b, "host")
	line(b, "host.arch", h.Arch)
	line(b, "host.cwd", h.Cwd)
	line(b, "host.gid", h.GID)
	line(b, "host.kernel", h.Kernel)
	line(b, "host.libc", h.Libc)
	line(b, "host.machine", h.Machine)
	line(b, "host.os.family", h.OS.Family)
	line(b, "host.os.id", h.OS.ID)
	line(b, "host.os.name", h.OS.Name)
	line(b, "host.os.pretty_name", h.OS.PrettyName)
	line(b, "host.os.version", h.OS.Version)
	line(b, "host.uid", h.UID)
	line(b, "host.user", h.User)
	line(b, "host.group.count", strconv.Itoa(len(h.Groups)))
	for i, g := range h.Groups {
		line(b, fmt.Sprintf("host.group[%d]", i), g)
	}
	line(b, "host.ci.in_ci", strconv.FormatBool(h.CI.InCI))
	line(b, "host.ci.provider", h.CI.Provider)
	line(b, "host.ci.signal.count", strconv.Itoa(len(h.CI.Signals)))
	for i, s := range h.CI.Signals {
		line(b, fmt.Sprintf("host.ci.signal[%d]", i), s)
	}
	line(b, "host.container.devcontainer", strconv.FormatBool(h.Container.Devcontainer))
	line(b, "host.container.in_container", strconv.FormatBool(h.Container.InContainer))
	line(b, "host.container.runtime", h.Container.Runtime)
	line(b, "host.container.signal.count", strconv.Itoa(len(h.Container.Signals)))
	for i, s := range h.Container.Signals {
		line(b, fmt.Sprintf("host.container.signal[%d]", i), s)
	}
	line(b, "host.mount.count", strconv.Itoa(len(h.Mounts)))
	line(b, "host.mounts_truncated", strconv.FormatBool(h.MountsTruncated))
	for i, m := range h.Mounts {
		base := fmt.Sprintf("host.mount[%d]", i)
		line(b, base+".access", m.Access)
		line(b, base+".source", m.Source)
		line(b, base+".target", m.Target)
		line(b, base+".type", m.Type)
	}
}

func writeVolatile(b *strings.Builder, v Volatile) {
	section(b, "volatile")
	line(b, "volatile.captured_at", v.CapturedAt)
	line(b, "volatile.hostname", v.Hostname)
	if v.DNSProbe == nil {
		return
	}
	line(b, "volatile.dns_probe.name", v.DNSProbe.Name)
	if v.DNSProbe.Error != "" {
		line(b, "volatile.dns_probe.error", v.DNSProbe.Error)
	}
	line(b, "volatile.dns_probe.result.count", strconv.Itoa(len(v.DNSProbe.Results)))
	for i, r := range v.DNSProbe.Results {
		line(b, fmt.Sprintf("volatile.dns_probe.result[%d]", i), r)
	}
}

func escape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 || c == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}
