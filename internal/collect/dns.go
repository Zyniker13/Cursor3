package collect

import (
	"context"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/Zyniker13/Cursor3/internal/report"
)

func collectDNS(fs FS) report.DNS {
	var dns report.DNS
	if b, errStr := readLimited(fs, "/etc/resolv.conf", 1<<20); errStr == "" {
		dns.Nameservers, dns.Search, dns.Options = parseResolv(b)
	}
	if b, errStr := readLimited(fs, "/etc/nsswitch.conf", 1<<20); errStr == "" {
		dns.NsswitchHosts = parseNSS(b)
	}
	if b, errStr := readLimited(fs, "/etc/hosts", 1<<20); errStr == "" {
		dns.Hosts = parseHosts(b)
	}
	return dns
}

func parseResolv(data []byte) (ns, search, options []string) {
	var domain []string
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "nameserver":
			if len(fields) >= 2 {
				ns = append(ns, fields[1])
			}
		case "search":
			search = append(search, fields[1:]...)
		case "domain":
			if len(fields) >= 2 {
				domain = append(domain, fields[1])
			}
		case "options":
			options = append(options, fields[1:]...)
		}
	}
	if len(search) == 0 {
		search = domain
	}
	return ns, search, options
}

func parseNSS(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.TrimSpace(key) == "hosts" {
			return strings.Join(strings.Fields(rest), " ")
		}
	}
	return ""
}

func parseHosts(data []byte) []report.HostEntry {
	byIP := map[string][]string{}
	var order []string
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		if _, ok := byIP[ip]; !ok {
			order = append(order, ip)
		}
		byIP[ip] = append(byIP[ip], fields[1:]...)
	}
	sort.Strings(order)
	entries := make([]report.HostEntry, 0, len(order))
	for _, ip := range order {
		names := append([]string(nil), byIP[ip]...)
		sort.Strings(names)
		names = uniqStrings(names)
		entries = append(entries, report.HostEntry{IP: ip, Names: names})
	}
	return entries
}

func uniqStrings(s []string) []string {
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

func probeDNS(in Input) *report.DNSProbe {
	const name = "example.com"
	p := &report.DNSProbe{Name: name, Results: []string{}}
	ctx, cancel := context.WithTimeout(in.ctx(), 2*time.Second)
	defer cancel()
	var (
		results []string
		err     error
	)
	if in.Lookup != nil {
		results, err = in.Lookup(ctx, name)
	} else {
		results, err = net.DefaultResolver.LookupHost(ctx, name)
	}
	if err != nil {
		p.Error = "lookup_failed"
		return p
	}
	sort.Strings(results)
	p.Results = results
	return p
}
