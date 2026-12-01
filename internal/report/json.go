package report

import (
	"bytes"
	"encoding/json"
	"strings"
)

// MarshalCanonical encodes v as pretty JSON with recursively sorted object
// keys and a single trailing newline. HTML characters are not escaped, so
// paths and subjects stay readable and stable.
func MarshalCanonical(v any) ([]byte, error) {
	g, err := toGeneric(v)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(g); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MarshalCompact encodes v as a single line of canonical JSON with sorted
// keys and no trailing newline. The stable fingerprint is the SHA-256 of
// this encoding.
func MarshalCompact(v any) ([]byte, error) {
	g, err := toGeneric(v)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(g); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func toGeneric(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var g any
	if err := dec.Decode(&g); err != nil {
		return nil, err
	}
	return g, nil
}

// View returns the document limited to sections. A nil or empty set means
// every section. The fingerprint is always the full stable hash, even when
// the view omits sections.
func (r Report) View(sections map[string]bool) any {
	stable := map[string]any{}
	if Selected(sections, "certificates") {
		stable["certificates"] = r.Stable.Certificates
	}
	if Selected(sections, "dns") {
		stable["dns"] = r.Stable.DNS
	}
	if Selected(sections, "environment") {
		stable["environment"] = r.Stable.Environment
	}
	if Selected(sections, "host") {
		stable["host"] = r.Stable.Host
	}
	if Selected(sections, "locale") {
		stable["locale"] = r.Stable.Locale
	}
	if Selected(sections, "toolchain") {
		stable["toolchain"] = r.Stable.Toolchain
	}
	out := map[string]any{
		"fingerprint":    r.Fingerprint,
		"schema_version": r.SchemaVersion,
	}
	if len(stable) > 0 {
		out["stable"] = stable
	}
	if Selected(sections, "volatile") {
		out["volatile"] = r.Volatile
	}
	return out
}

// JSON returns the canonical JSON encoding of the selected view.
func (r Report) JSON(sections map[string]bool) ([]byte, error) {
	return MarshalCanonical(r.View(sections))
}

// Selected reports whether name is included. An empty filter includes everything.
func Selected(sections map[string]bool, name string) bool {
	if len(sections) == 0 {
		return true
	}
	return sections[name]
}

// ParseSections parses comma-separated and repeated section names.
func ParseSections(values []string) (map[string]bool, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := map[string]bool{}
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			c, ok := CanonicalSection(part)
			if !ok {
				return nil, errUnknownSection(part)
			}
			out[c] = true
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// CanonicalSection maps aliases onto the section ids used in the report.
func CanonicalSection(name string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "toolchain", "tools":
		return "toolchain", true
	case "environment", "env":
		return "environment", true
	case "locale":
		return "locale", true
	case "certificates", "certificate", "certs", "cert":
		return "certificates", true
	case "dns":
		return "dns", true
	case "host", "platform":
		return "host", true
	case "volatile", "meta", "metadata":
		return "volatile", true
	default:
		return "", false
	}
}

type sectionError struct{ name string }

func (e sectionError) Error() string {
	return "unknown section " + e.name
}

func errUnknownSection(name string) error {
	return sectionError{name: name}
}
