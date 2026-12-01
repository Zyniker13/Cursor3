package collect

import (
	"fmt"
	"os"
	"strings"

	"github.com/Zyniker13/Cursor3/internal/redact"
	"github.com/Zyniker13/Cursor3/internal/report"
)

func collectLocale(fs FS, env map[string]string, umask int) report.Locale {
	loc := report.Locale{
		Lang:  redact.Apply("LANG", env["LANG"]),
		LC:    map[string]string{},
		Umask: fmt.Sprintf("%04o", umask),
	}
	for k, v := range env {
		if strings.HasPrefix(k, "LC_") {
			loc.LC[k] = redact.Apply(k, v)
		}
	}
	encSource := firstNonEmpty(env["LC_ALL"], env["LC_CTYPE"], env["LANG"])
	loc.Encoding = encodingOf(encSource)
	if loc.Encoding == "" {
		loc.Encoding = "unknown"
	}

	target := ""
	if st, err := fs.Lstat("/etc/localtime"); err == nil && st.Mode()&os.ModeSymlink != 0 {
		if link, err := fs.Readlink("/etc/localtime"); err == nil {
			target = link
		}
	}
	loc.LocaltimeTarget = target

	switch {
	case strings.TrimSpace(env["TZ"]) != "":
		loc.Timezone = redact.Apply("TZ", strings.TrimSpace(env["TZ"]))
	case zoneFromTarget(target) != "":
		loc.Timezone = zoneFromTarget(target)
	default:
		if b, errStr := readLimited(fs, "/etc/timezone", 4096); errStr == "" {
			if line := firstLine(string(b)); line != "" {
				loc.Timezone = line
			}
		}
	}
	if loc.Timezone == "" {
		loc.Timezone = "unknown"
	}
	return loc
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func encodingOf(locale string) string {
	locale = strings.TrimSpace(locale)
	if locale == "" {
		return ""
	}
	base := locale
	if i := strings.Index(base, "@"); i >= 0 {
		base = base[:i]
	}
	name := base
	codeset := ""
	if i := strings.Index(base, "."); i >= 0 {
		name = base[:i]
		codeset = base[i+1:]
	}
	if codeset != "" {
		return codeset
	}
	switch strings.ToUpper(name) {
	case "C", "POSIX":
		return "US-ASCII"
	default:
		if name == "" {
			return ""
		}
		return "unknown"
	}
}

func zoneFromTarget(target string) string {
	const marker = "zoneinfo/"
	i := strings.LastIndex(target, marker)
	if i < 0 {
		return ""
	}
	z := strings.TrimPrefix(target[i+len(marker):], "/")
	if z == "" || strings.Contains(z, "..") {
		return ""
	}
	return z
}
