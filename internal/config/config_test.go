package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	domain "github.com/orangeboyChen/mail-mcp/internal/mail"
)

const basic = `[{"id":"qq","address":"user@example.invalid","authorization_code":"synthetic","access":{"direct":{}}}]`

func reset(t *testing.T) {
	t.Helper()
	for _, name := range []string{"MAIL_MCP_ACCOUNTS_FILE", "MAIL_MCP_DATABASE_URL", "MAIL_MCP_LISTEN", "MAIL_MCP_BEARER_TOKEN", "MAIL_MCP_DIRECT_PRINCIPAL",
		"MAIL_MCP_GATEWAY_KEY", "MAIL_MCP_OAUTH_ISSUER", "MAIL_MCP_OAUTH_RESOURCE", "MAIL_MCP_EVENT_SOURCE", "MAIL_MCP_LOG_LEVEL", "MAIL_MCP_EVENTS",
		"MAIL_MCP_POLLING_FALLBACK", "MAIL_MCP_METRICS", "MAIL_MCP_TIMEOUT", "MAIL_MCP_HEARTBEAT", "MAIL_MCP_POLL_INTERVAL", "MAIL_MCP_CONNECTIONS",
		"MAIL_MCP_WATCHERS", "MAIL_MCP_DB_CONNECTIONS", "MAIL_MCP_EVENT_KEY", "MAIL_MCP_PROVIDER_KEY", "MCP_EVENTS_ALLOWED_CIDRS"} {
		t.Setenv(name, "")
	}
	t.Setenv("MAIL_MCP_ACCOUNTS", basic)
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
	t.Setenv("MAIL_MCP_ACCOUNTS", "")
	t.Setenv("MAIL_MCP_ACCOUNTS_FILE", file)
	t.Setenv("MAIL_MCP_DATABASE_URL", "postgres://staged")
	t.Setenv("MAIL_MCP_GATEWAY_KEY", strings.Repeat("a", 32))
	t.Setenv("MAIL_MCP_OAUTH_ISSUER", "https://oauth.example.invalid")
	t.Setenv("MAIL_MCP_OAUTH_RESOURCE", "https://oauth.example.invalid/mcp")
	t.Setenv("MAIL_MCP_EVENT_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("MAIL_MCP_EVENT_SOURCE", "eas")
	t.Setenv("MAIL_MCP_EVENTS", "true")
	t.Setenv("MAIL_MCP_POLLING_FALLBACK", "true")
	t.Setenv("MAIL_MCP_METRICS", "true")
	t.Setenv("MAIL_MCP_LOG_LEVEL", "debug")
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
		{"MAIL_MCP_LISTEN", "hostname:8081", "literal IP"}, {"MAIL_MCP_LISTEN", "0.0.0.0:8081", "requires direct bearer"},
		{"MAIL_MCP_BEARER_TOKEN", "short", "shorter than 32"}, {"MAIL_MCP_DIRECT_PRINCIPAL", "bad\n", "invalid direct principal"},
		{"MAIL_MCP_GATEWAY_KEY", strings.Repeat("a", 32), "gateway requires"}, {"MAIL_MCP_EVENT_SOURCE", "random", "MAIL_MCP_EVENT_SOURCE"},
		{"MAIL_MCP_LOG_LEVEL", "trace", "MAIL_MCP_LOG_LEVEL"}, {"MAIL_MCP_EVENTS", "maybe", "MAIL_MCP_EVENTS"},
		{"MAIL_MCP_TIMEOUT", "fast", "MAIL_MCP_TIMEOUT"}, {"MAIL_MCP_HEARTBEAT", "9s", "MAIL_MCP_HEARTBEAT"},
		{"MAIL_MCP_POLL_INTERVAL", "2h", "MAIL_MCP_POLL_INTERVAL"}, {"MAIL_MCP_CONNECTIONS", "0", "MAIL_MCP_CONNECTIONS"},
		{"MAIL_MCP_WATCHERS", "abc", "MAIL_MCP_WATCHERS"}, {"MAIL_MCP_DB_CONNECTIONS", "300", "MAIL_MCP_DB_CONNECTIONS"},
		{"MCP_EVENTS_ALLOWED_CIDRS", "invalid", "MCP_EVENTS_ALLOWED_CIDRS"}, {"MAIL_MCP_EVENTS", "true", "MAIL_MCP_DATABASE_URL"},
		{"MAIL_MCP_ACCOUNTS_FILE", "/missing", "choose one"}, {"MAIL_MCP_ACCOUNTS", "{}", "account configuration"},
		{"MAIL_MCP_ACCOUNTS", basic + "{}", "account configuration"}, {"MAIL_MCP_ACCOUNTS", "[]", "account configuration"},
		{"MAIL_MCP_ACCOUNTS", strings.Replace(basic, `"id":"qq"`, `"id":"invalid id"`, 1), "invalid account"},
		{"MAIL_MCP_ACCOUNTS", strings.Replace(basic, `"direct"`, `"bad\n"`, 1), "invalid account principal"},
		{"MAIL_MCP_ACCOUNTS", strings.Replace(basic, `"id":"qq"`, `"id":"qq","imap":"host:foo"`, 1), "mail endpoints"},
		{"MAIL_MCP_ACCOUNTS", strings.Replace(basic, `"id":"qq"`, `"id":"qq","eas_url":"https://a.example"`, 1), "EAS requires"},
		{"MAIL_MCP_ACCOUNTS", strings.Replace(basic, `"id":"qq"`, `"id":"qq","drafts":"bad\n"`, 1), "invalid configured folder"},
		{"MAIL_MCP_ACCOUNTS", strings.Replace(basic, `"direct":{}`, `"direct":{"send":true}`, 1), "MAIL_MCP_DATABASE_URL"},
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
		t.Setenv("MAIL_MCP_EVENTS", "true")
		t.Setenv("MAIL_MCP_DATABASE_URL", "postgres://test")
		t.Setenv("MAIL_MCP_DB_CONNECTIONS", "3")
		_, err := Load()
		g.Expect(err).To(MatchError(ContainSubstring("at least four")))
		t.Setenv("MAIL_MCP_DB_CONNECTIONS", "4")
		_, err = Load()
		g.Expect(err).To(MatchError(ContainSubstring("MAIL_MCP_EVENT_KEY")))
	})
	t.Run("missing secret", func(t *testing.T) {
		reset(t)
		t.Setenv("MAIL_MCP_ACCOUNTS", "")
		t.Setenv("MAIL_MCP_ACCOUNTS_FILE", filepath.Join(t.TempDir(), "missing"))
		_, err := Load()
		NewWithT(t).Expect(err).To(MatchError(ContainSubstring("cannot open")))
	})
}

func TestMixedProviderConfiguration(t *testing.T) {
	g := NewWithT(t)
	reset(t)
	t.Setenv("MAIL_MCP_ACCOUNTS", `[
		{"id":"qq","address":"qq@example.invalid","authorization_code":"synthetic","access":{"direct":{}}},
		{"id":"g","address":"g@example.invalid","provider":"gmail","oauth":{"client_id":"google-client","client_secret":"synthetic"},"event_source":"imap-idle","access":{"direct":{}}},
		{"id":"ms","address":"ms@example.invalid","provider":"outlook","oauth":{"client_id":"ms-client"},"access":{"direct":{"send":true}}},
		{"id":"gpass","address":"gp@example.invalid","provider":"gmail","authorization_code":"synthetic","access":{"direct":{}}},
		{"id":"generic","address":"i@example.invalid","provider":"generic","imap":"imap.example.invalid:993","smtp":"smtp.example.invalid:587","smtp_tls":"starttls","authorization_code":"synthetic","access":{"direct":{}}}
	]`)
	_, err := Load()
	g.Expect(err).To(MatchError(ContainSubstring("required for mailbox OAuth")))
	t.Setenv("MAIL_MCP_DATABASE_URL", "postgres://fixture")
	_, err = Load()
	g.Expect(err).To(MatchError(ContainSubstring("MAIL_MCP_PROVIDER_KEY")))
	t.Setenv("MAIL_MCP_PROVIDER_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	cfg, err := Load()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(cfg.Accounts).To(HaveLen(5))
	g.Expect(cfg.Accounts[1].IMAP).To(Equal("imap.gmail.com:993"))
	g.Expect(cfg.Accounts[1].SMTP).To(Equal("smtp.gmail.com:465"))
	g.Expect(cfg.Accounts[1].EventSource).To(Equal("imap-idle"))
	g.Expect(cfg.Accounts[2].IMAP).To(Equal("outlook.office365.com:993"))
	g.Expect(cfg.Accounts[2].SMTP).To(Equal("smtp-mail.outlook.com:587"))
	g.Expect(cfg.Accounts[2].SMTPTLS).To(Equal("starttls"))
	g.Expect(cfg.Accounts[3].OAuth.ID).To(BeEmpty())
	g.Expect(cfg.Accounts[4].SMTP).To(Equal("smtp.example.invalid:587"))
	for _, tt := range []struct {
		config accountConfig
		reason string
	}{
		{accountConfig{Provider: "unknown"}, "unknown mail provider"},
		{accountConfig{EventSource: "unknown"}, "event_source"},
		{accountConfig{Provider: "outlook"}, "requires mailbox OAuth"},
		{accountConfig{Provider: "gmail", SMTPTLS: "disabled"}, "smtp_tls"},
		{accountConfig{Provider: "gmail", IMAP: "foreign.invalid:993", OAuth: domain.OAuthClient{ID: "client"}}, "provider mail hosts"},
		{accountConfig{Provider: "outlook", SMTPTLS: "implicit", OAuth: domain.OAuthClient{ID: "client"}}, "STARTTLS"},
		{accountConfig{Provider: "qq", OAuth: domain.OAuthClient{ID: "client"}}, "available for gmail and outlook"},
		{accountConfig{Provider: "gmail", AuthorizationCode: "code", OAuth: domain.OAuthClient{ID: "client"}}, "choose mailbox OAuth"},
		{accountConfig{Provider: "gmail"}, "authorization code is required"},
	} {
		g.Expect(applyProvider(&tt.config)).To(MatchError(ContainSubstring(tt.reason)))
	}
}
