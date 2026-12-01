package collect

import (
	"os"
	"strings"
)

func envMap(environ []string) map[string]string {
	m := make(map[string]string, len(environ))
	for _, e := range environ {
		k, v, ok := strings.Cut(e, "=")
		if !ok || k == "" {
			continue
		}
		if _, exists := m[k]; exists {
			continue
		}
		m[k] = v
	}
	return m
}

func firstLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		return strings.Join(strings.Fields(line), " ")
	}
	return ""
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "y", "on":
		return true
	default:
		return false
	}
}

func exists(fs FS, p string) bool {
	_, err := fs.Lstat(p)
	return err == nil
}

func readLimited(fs FS, name string, max int64) ([]byte, string) {
	st, err := fs.Stat(name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "missing"
		}
		return nil, "unreadable"
	}
	if st.IsDir() {
		return nil, "directory"
	}
	if max > 0 && st.Size() > max {
		return nil, "too_large"
	}
	b, err := fs.ReadFile(name)
	if err != nil {
		return nil, "unreadable"
	}
	if max > 0 && int64(len(b)) > max {
		return nil, "too_large"
	}
	return b, ""
}

func readSmall(fs FS, p string) string {
	b, errStr := readLimited(fs, p, 1<<20)
	if errStr != "" {
		return ""
	}
	return string(b)
}
