package collect

import (
	"sort"
	"strings"

	"github.com/Zyniker13/Cursor3/internal/redact"
	"github.com/Zyniker13/Cursor3/internal/report"
)

func collectEnvironment(environ []string, goos string) report.Environment {
	seen := map[string]string{}
	keys := make([]string, 0, len(environ))
	for _, entry := range environ {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			continue
		}
		if _, exists := seen[k]; exists {
			continue
		}
		seen[k] = v
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	pathDisplay := ""
	hasPath := false
	if raw, ok := seen["PATH"]; ok {
		hasPath = true
		parts = splitPath(raw, goos)
		pathDisplay = displayPath(raw, parts)
	}

	vars := make([]report.Variable, 0, len(keys))
	for _, k := range keys {
		v := seen[k]
		if k == "PATH" && hasPath {
			v = pathDisplay
		} else {
			v = redact.Apply(k, v)
		}
		vars = append(vars, report.Variable{Name: k, Value: v})
	}
	if parts == nil {
		parts = []string{}
	}
	return report.Environment{Path: parts, Variables: vars}
}

func splitPath(raw, goos string) []string {
	sep := ":"
	if goos == "windows" {
		sep = ";"
	}
	parts := strings.Split(raw, sep)
	for i, p := range parts {
		if redact.ValueHasSecret(p) {
			parts[i] = redact.Placeholder(p)
			continue
		}
		if len(p) > 4096 {
			parts[i] = p[:4096] + "...(truncated)"
		}
	}
	return parts
}

func displayPath(raw string, parts []string) string {
	for _, p := range parts {
		if redact.IsRedactedPlaceholder(p) {
			return redact.Placeholder(raw)
		}
	}
	return redact.Apply("PATH", raw)
}
