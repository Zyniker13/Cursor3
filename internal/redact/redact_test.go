package redact

import (
	"strings"
	"testing"
)

func TestSensitiveNames(t *testing.T) {
	sensitive := []string{
		"TOKEN",
		"SECRET",
		"PASSWORD",
		"MY_PASSWORD",
		"PASSWD",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_ACCESS_KEY_ID",
		"AWS_SESSION_TOKEN",
		"GITHUB_TOKEN",
		"GH_TOKEN",
		"GH_PAT",
		"NPM_TOKEN",
		"NODE_AUTH_TOKEN",
		"DATABASE_URL",
		"CONNECTION_STRING",
		"PRIVATE_KEY",
		"SESSION",
		"COOKIE",
		"API_KEY",
		"KEY",
		"CREDENTIAL",
		"CREDENTIALS",
		"MYSQL_PWD",
		"PGPASSWORD",
		"STRIPE_KEY",
		"DOCKER_AUTH_CONFIG",
		"AUTHORIZATION",
		"KUBECONFIG",
	}
	for _, name := range sensitive {
		if !IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = false", name)
		}
	}
	plain := []string{"PATH", "HOME", "LANG", "USER", "GITHUB_SHA", "GITHUB_REPOSITORY", "CI", "KEYBOARD", "SHELL", "TERM"}
	for _, name := range plain {
		if IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = true", name)
		}
	}
}

func TestValuePatternsNeverLeak(t *testing.T) {
	pemBody := "NOTAREALPRIVATEKEYBODY"
	cases := map[string]string{
		"github": "ghp_" + strings.Repeat("A", 20),
		"aws":    "AKIA" + strings.Repeat("A", 16),
		"jwt":    strings.Join([]string{"eyJhbGciOiJub25lIn0", "eyJzdWIiOiJmYWtlIn0", "c2lnbmF0dXJl"}, "."),
		"pem":    "-----BEGIN PRIVATE KEY-----\nTk9UQVJFQUxQUklWQVRFS0VZQk9EWQ==\n-----END PRIVATE KEY-----\n",
		"db":     "postgres://app:" + "s3cret-value" + "@db.internal:5432/app",
		"bearer": "Bearer " + strings.Repeat("b", 24),
		"url":    "https://user:" + "s3cret-value" + "@example.com/x",
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			if !ValueHasSecret(value) {
				t.Fatalf("ValueHasSecret did not match")
			}
			out := Apply("NOT_SENSITIVE", value)
			if !IsRedactedPlaceholder(out) {
				t.Fatalf("output = %s", out)
			}
			if strings.Contains(out, value) || strings.Contains(out, "s3cret-value") || strings.Contains(out, pemBody) || strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "BEGIN ") {
				t.Fatalf("secret leaked: %s", out)
			}
			if !strings.Contains(out, "len=") || !strings.Contains(out, "sha256:") {
				t.Fatalf("placeholder missing length or hash: %s", out)
			}
			if Apply("NOT_SENSITIVE", value) != out {
				t.Fatal("placeholder not stable")
			}
		})
	}
}

func TestNameRedactsBenignValue(t *testing.T) {
	out := Apply("GITHUB_TOKEN", "plain-value")
	if strings.Contains(out, "plain-value") {
		t.Fatalf("leaked: %s", out)
	}
	if !strings.Contains(out, "len=11") {
		t.Fatalf("length not recorded: %s", out)
	}
}

func TestPlainValueUnchanged(t *testing.T) {
	if got := Apply("EDITOR", "vim"); got != "vim" {
		t.Fatalf("got %q", got)
	}
	if ValueHasSecret("Please enter your token at the prompt") {
		t.Fatal("plain sentence matched a secret pattern")
	}
}

func TestLongSecretIsNotClippedIntoOutput(t *testing.T) {
	secret := "ghp_" + strings.Repeat("B", 5000)
	out := Apply("NOTES", secret)
	if strings.Contains(out, "BBBBBBBBBB") || strings.Contains(out, secret[:40]) {
		t.Fatalf("leaked prefix: %s", out)
	}
	plain := strings.Repeat("x", 5000)
	clipped := Apply("NOTES", plain)
	if strings.Contains(clipped, plain) {
		t.Fatal("long plain value was not clipped")
	}
	if !strings.HasSuffix(clipped, "...(truncated)") {
		t.Fatalf("got %s", clipped[len(clipped)-20:])
	}
}

func TestDisplayUsesFieldName(t *testing.T) {
	secret := "plain-but-named"
	out := Display("environment.var[GITHUB_TOKEN]", secret)
	if strings.Contains(out, secret) {
		t.Fatal("leaked")
	}
	if Display("environment.var[HOME]", "/home/dev") != "/home/dev" {
		t.Fatal("home redacted")
	}
	if got := Display("environment.var[HOME]", "<redacted len=1 sha256:abcd1234>"); !IsRedactedPlaceholder(got) || got != "<redacted len=1 sha256:abcd1234>" {
		t.Fatalf("placeholder rewritten: %s", got)
	}
}
