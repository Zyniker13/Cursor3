// Package redact hides secret environment values before they are written
// into a fingerprint report. Redacted text records that a value was present,
// how long it was, and a short SHA-256 prefix. It never contains the secret.
package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// sensitiveSubstrings are matched case-insensitively anywhere in a name.
// Short tokens such as KEY are handled as underscore-separated components so
// names like KEYBOARD are left intact.
var sensitiveSubstrings = []string{
	"TOKEN",
	"SECRET",
	"PASSWORD",
	"PASSWD",
	"CREDENTIAL",
	"PRIVATE",
	"SESSION",
	"COOKIE",
	"DATABASE_URL",
	"DB_URL",
	"CONNECTION_STRING",
	"CONNECTIONSTRING",
	"MONGODB_URI",
	"REDIS_URL",
	"SERVICE_ACCOUNT",
	"API_KEY",
	"APIKEY",
	"ACCESS_KEY",
	"SECRET_KEY",
	"PGPASSWORD",
	"MYSQL_PWD",
	"AUTH_TOKEN",
	"AUTHORIZATION",
	"AUTH_CONFIG",
	"AUTHTOKEN",
}

var sensitiveComponents = map[string]bool{
	"KEY":  true,
	"KEYS": true,
	"PWD":  true,
	"PAT":  true,
	"PASS": true,
	"DSN":  true,
}

var valuePatterns = []*regexp.Regexp{
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`ASIA[0-9A-Z]{16}`),
	regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`gho_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`ghu_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`ghs_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`ghr_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
	regexp.MustCompile(`glpat-[A-Za-z0-9\-_]{20,}`),
	regexp.MustCompile(`npm_[A-Za-z0-9]{36}`),
	regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]+-----`),
	regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*`),
	regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`),
	regexp.MustCompile(`(?i)\bsk_(live|test)_[0-9A-Za-z]{10,}`),
	regexp.MustCompile(`(?i)\brk_(live|test)_[0-9A-Za-z]{10,}`),
	regexp.MustCompile(`(?i)(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^/\s]*:[^/\s]*@`),
	regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`),
}

const plainMax = 4096

// IsSensitiveName reports whether an environment variable name is treated as
// secret regardless of its value.
func IsSensitiveName(name string) bool {
	if name == "" {
		return false
	}
	upper := strings.ToUpper(name)
	for _, s := range sensitiveSubstrings {
		if strings.Contains(upper, s) {
			return true
		}
	}
	parts := strings.FieldsFunc(upper, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == '/'
	})
	for _, p := range parts {
		if sensitiveComponents[p] {
			return true
		}
	}
	switch upper {
	case "KUBECONFIG", "GOOGLE_APPLICATION_CREDENTIALS", "DOCKER_AUTH_CONFIG":
		return true
	default:
		return false
	}
}

// ValueHasSecret reports whether value matches a known secret pattern such as
// an AWS access key, a GitHub token, a JWT, a PEM private key, or a URL with
// embedded credentials.
func ValueHasSecret(value string) bool {
	if value == "" || IsRedactedPlaceholder(value) {
		return false
	}
	for _, re := range valuePatterns {
		if re.MatchString(value) {
			return true
		}
	}
	return false
}

// IsRedactedPlaceholder reports whether value is already a redaction marker.
func IsRedactedPlaceholder(value string) bool {
	return strings.HasPrefix(value, "<redacted len=") && strings.Contains(value, "sha256:")
}

// Placeholder returns the stable redaction marker for value. The marker records
// the original byte length and the first 8 hex characters of SHA-256(value).
func Placeholder(value string) string {
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("<redacted len=%d sha256:%s>", len(value), hex.EncodeToString(sum[:4]))
}

// Apply returns value unchanged, or a redaction placeholder when the name or
// the value is sensitive. Non-secret values longer than 4096 bytes are clipped
// so a report cannot grow without bound. Secrets are never clipped into the
// output; only the placeholder is returned.
func Apply(name, value string) string {
	if IsSensitiveName(name) || ValueHasSecret(value) {
		return Placeholder(value)
	}
	if len(value) > plainMax {
		return value[:plainMax] + "...(truncated)"
	}
	return value
}

// Display redacts value when field's trailing name is sensitive or the value
// itself matches a secret pattern. Placeholders are returned unchanged.
func Display(field, value string) string {
	if IsRedactedPlaceholder(value) {
		return value
	}
	if IsSensitiveName(fieldBase(field)) || ValueHasSecret(value) {
		return Placeholder(value)
	}
	return value
}

func fieldBase(field string) string {
	if i := strings.LastIndex(field, "."); i >= 0 {
		tail := field[i+1:]
		if !strings.Contains(tail, "[") {
			return tail
		}
	}
	if i := strings.LastIndex(field, "["); i >= 0 {
		base := field[i+1:]
		if j := strings.Index(base, "]"); j >= 0 {
			base = base[:j]
		}
		return base
	}
	return field
}
