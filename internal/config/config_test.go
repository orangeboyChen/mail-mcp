package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

const basic = `[{"id":"qq","address":"user@example.invalid","authorization_code":"synthetic","access":{"direct":{}}}]`

func reset(t *testing.T) {
	t.Helper()
	for _, name := range []string{"QQMAIL_ACCOUNTS_FILE", "QQMAIL_DATABASE_URL", "QQMAIL_LISTEN", "QQMAIL_BEARER_TOKEN", "QQMAIL_DIRECT_PRINCIPAL",
		"QQMAIL_GATEWAY_KEY", "QQMAIL_OAUTH_ISSUER", "QQMAIL_OAUTH_RESOURCE", "QQMAIL_EVENT_SOURCE", "QQMAIL_LOG_LEVEL", "QQMAIL_EVENTS",
		"QQMAIL_POLLING_FALLBACK", "QQMAIL_METRICS", "QQMAIL_TIMEOUT", "QQMAIL_HEARTBEAT", "QQMAIL_POLL_INTERVAL", "QQMAIL_CONNECTIONS",
		"QQMAIL_WATCHERS", "QQMAIL_DB_CONNECTIONS", "QQMAIL_EVENT_KEY", "MCP_EVENTS_ALLOWED_CIDRS"} {
		t.Setenv(name, "")
	}
	t.Setenv("QQMAIL_ACCOUNTS", basic)
}

func TestConfigDefaultsAndSecrets(t *testing.T) {
	reset(t)
	g := NewWithT(t)
	c, err := Load()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(c.Listen).To(Equal("127.0.0.1:8081"))
	g.Expect(c.Accounts[0].IMAP).To(Equal("imap.qq.com:993"))
	g.Expect(c.Accounts[0].SMTP).To(Equal("smtp.qq.com:465"))
	g.Expect(c.Timeout).To(Equal(15 * time.Second))
	g.Expect(c.Events).To(BeFalse())
	g.Expect(c.Accounts[0].Access["direct"].Send).To(BeFalse())
	file := filepath.Join(t.TempDir(), "accounts.json")
	g.Expect(os.WriteFile(file, []byte(`[{"id":"eas","address":"user@example.invalid","user":"mail-user","authorization_code":"synthetic","imap":"host.invalid:993","smtp":"host.invalid:465","drafts":"中文","access":{"local:admin":{"organize":true}},"eas_url":"https://eas.example.invalid/path","eas_user":"eas-test","eas_password":"synthetic","eas_version":"14.1"}]`), 0600)).To(Succeed())
	t.Setenv("QQMAIL_ACCOUNTS", "")
	t.Setenv("QQMAIL_ACCOUNTS_FILE", file)
	t.Setenv("QQMAIL_DATABASE_URL", "postgres://staged")
	t.Setenv("QQMAIL_GATEWAY_KEY", strings.Repeat("a", 32))
	t.Setenv("QQMAIL_OAUTH_ISSUER", "https://oauth.example.invalid")
	t.Setenv("QQMAIL_OAUTH_RESOURCE", "https://oauth.example.invalid/mcp")
	t.Setenv("QQMAIL_EVENT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("QQMAIL_EVENT_SOURCE", "eas")
	t.Setenv("QQMAIL_EVENTS", "true")
	t.Setenv("QQMAIL_POLLING_FALLBACK", "true")
	t.Setenv("QQMAIL_METRICS", "true")
	t.Setenv("QQMAIL_LOG_LEVEL", "debug")
	t.Setenv("MCP_EVENTS_ALLOWED_CIDRS", "198.18.0.0/15, 2001:db8::/32")
	c, err = Load()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(c.Accounts[0].EASVersion).To(Equal("14.1"))
	g.Expect(c.Accounts[0].User).To(Equal("mail-user"))
	g.Expect(c.CallbackPolicy).To(HaveLen(2))
	g.Expect(c.Events && c.Polling && c.Metrics).To(BeTrue())
	g.Expect(c.Key).To(HaveLen(32))
}

func TestConfigRejectsMalformedValues(t *testing.T) {
	for _, tt := range []struct{ key, value, reason string }{
		{"QQMAIL_LISTEN", "hostname:8081", "literal IP"}, {"QQMAIL_LISTEN", "0.0.0.0:8081", "requires direct bearer"},
		{"QQMAIL_BEARER_TOKEN", "short", "shorter than 32"}, {"QQMAIL_DIRECT_PRINCIPAL", "bad\n", "invalid direct principal"},
		{"QQMAIL_GATEWAY_KEY", strings.Repeat("a", 32), "gateway requires"}, {"QQMAIL_EVENT_SOURCE", "random", "QQMAIL_EVENT_SOURCE"},
		{"QQMAIL_LOG_LEVEL", "trace", "QQMAIL_LOG_LEVEL"}, {"QQMAIL_EVENTS", "maybe", "QQMAIL_EVENTS"},
		{"QQMAIL_TIMEOUT", "fast", "QQMAIL_TIMEOUT"}, {"QQMAIL_HEARTBEAT", "9s", "QQMAIL_HEARTBEAT"},
		{"QQMAIL_POLL_INTERVAL", "2h", "QQMAIL_POLL_INTERVAL"}, {"QQMAIL_CONNECTIONS", "0", "QQMAIL_CONNECTIONS"},
		{"QQMAIL_WATCHERS", "abc", "QQMAIL_WATCHERS"}, {"QQMAIL_DB_CONNECTIONS", "300", "QQMAIL_DB_CONNECTIONS"},
		{"MCP_EVENTS_ALLOWED_CIDRS", "invalid", "MCP_EVENTS_ALLOWED_CIDRS"}, {"QQMAIL_EVENTS", "true", "QQMAIL_DATABASE_URL"},
		{"QQMAIL_ACCOUNTS_FILE", "/missing", "choose one"}, {"QQMAIL_ACCOUNTS", "{}", "account configuration"},
		{"QQMAIL_ACCOUNTS", basic + "{}", "account configuration"}, {"QQMAIL_ACCOUNTS", "[]", "account configuration"},
		{"QQMAIL_ACCOUNTS", strings.Replace(basic, `"id":"qq"`, `"id":"invalid id"`, 1), "invalid account"},
		{"QQMAIL_ACCOUNTS", strings.Replace(basic, `"direct"`, `"bad\n"`, 1), "invalid account principal"},
		{"QQMAIL_ACCOUNTS", strings.Replace(basic, `"id":"qq"`, `"id":"qq","imap":"host:foo"`, 1), "mail endpoints"},
		{"QQMAIL_ACCOUNTS", strings.Replace(basic, `"id":"qq"`, `"id":"qq","eas_url":"https://a.example"`, 1), "EAS requires"},
		{"QQMAIL_ACCOUNTS", strings.Replace(basic, `"id":"qq"`, `"id":"qq","drafts":"bad\n"`, 1), "invalid configured folder"},
		{"QQMAIL_ACCOUNTS", strings.Replace(basic, `"direct":{}`, `"direct":{"send":true}`, 1), "QQMAIL_DATABASE_URL"},
	} {
		t.Run(tt.key+"/"+tt.reason, func(t *testing.T) {
			reset(t)
			t.Setenv(tt.key, tt.value)
			_, err := Load()
			NewWithT(t).Expect(strings.ToLower(err.Error())).To(ContainSubstring(strings.ToLower(tt.reason)))
		})
	}
	t.Run("event encryption and pool", func(t *testing.T) {
		reset(t)
		g := NewWithT(t)
		t.Setenv("QQMAIL_EVENTS", "true")
		t.Setenv("QQMAIL_DATABASE_URL", "postgres://test")
		t.Setenv("QQMAIL_DB_CONNECTIONS", "3")
		_, err := Load()
		g.Expect(err).To(MatchError(ContainSubstring("at least four")))
		t.Setenv("QQMAIL_DB_CONNECTIONS", "4")
		_, err = Load()
		g.Expect(err).To(MatchError(ContainSubstring("QQMAIL_EVENT_KEY")))
	})
	t.Run("missing secret", func(t *testing.T) {
		reset(t)
		t.Setenv("QQMAIL_ACCOUNTS", "")
		t.Setenv("QQMAIL_ACCOUNTS_FILE", filepath.Join(t.TempDir(), "missing"))
		_, err := Load()
		NewWithT(t).Expect(err).To(MatchError(ContainSubstring("cannot open")))
	})
}
