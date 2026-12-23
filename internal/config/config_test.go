package config

import (
	"encoding/base64"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	domain "github.com/orangeboyChen/mail-mcp/internal/mail"
)

func reset(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"MAIL_MCP_LISTEN", "MAIL_MCP_BEARER_TOKEN", "MAIL_MCP_EVENT_SOURCE", "MAIL_MCP_LOG_LEVEL", "MAIL_MCP_EVENTS",
		"MAIL_MCP_POLLING_FALLBACK", "MAIL_MCP_METRICS", "MAIL_MCP_TIMEOUT", "MAIL_MCP_HEARTBEAT", "MAIL_MCP_POLL_INTERVAL",
		"MAIL_MCP_CONNECTIONS", "MAIL_MCP_WATCHERS", "MAIL_MCP_DB_CONNECTIONS", "MCP_EVENTS_ALLOWED_CIDRS",
	} {
		t.Setenv(name, "")
	}
	t.Setenv("MAIL_MCP_DATABASE_URL", "postgres://synthetic")
	t.Setenv("MAIL_MCP_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
}

func TestConfigDefaultsAndSeparateEncryptionKeys(t *testing.T) {
	reset(t)
	g := NewWithT(t)
	c, err := Load()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(c.Listen).To(Equal("127.0.0.1:8081"))
	g.Expect(c.Timeout).To(Equal(15 * time.Second))
	g.Expect(c.Events).To(BeTrue())
	g.Expect(c.EventKey).To(HaveLen(32))
	g.Expect(c.ProviderKey).To(HaveLen(32))
	g.Expect(c.ProviderKey).NotTo(Equal(c.EventKey))
	t.Setenv("MAIL_MCP_LISTEN", "0.0.0.0:8081")
	t.Setenv("MAIL_MCP_BEARER_TOKEN", strings.Repeat("a", 32))
	t.Setenv("MAIL_MCP_EVENT_SOURCE", "eas")
	t.Setenv("MAIL_MCP_POLLING_FALLBACK", "true")
	t.Setenv("MAIL_MCP_METRICS", "true")
	t.Setenv("MAIL_MCP_LOG_LEVEL", "debug")
	t.Setenv("MCP_EVENTS_ALLOWED_CIDRS", "198.18.0.0/15, 2001:db8::/32")
	updated, err := Load()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(updated.EventKey).To(Equal(c.EventKey))
	g.Expect(updated.ProviderKey).To(Equal(c.ProviderKey))
	g.Expect(updated.CallbackPolicy).To(HaveLen(2))
	g.Expect(updated.Events && updated.Polling && updated.Metrics).To(BeTrue())
}

func TestConfigRejectsMalformedValues(t *testing.T) {
	for _, tt := range []struct{ key, value, reason string }{
		{"MAIL_MCP_DATABASE_URL", "", "MAIL_MCP_DATABASE_URL"},
		{"MAIL_MCP_ENCRYPTION_KEY", "bad", "MAIL_MCP_ENCRYPTION_KEY"},
		{"MAIL_MCP_LISTEN", "hostname:8081", "literal IP"},
		{"MAIL_MCP_LISTEN", "0.0.0.0:8081", "requires MAIL_MCP_BEARER_TOKEN"},
		{"MAIL_MCP_BEARER_TOKEN", "short", "32 through 512"},
		{"MAIL_MCP_BEARER_TOKEN", strings.Repeat("a", 32) + " ", "without spaces"},
		{"MAIL_MCP_EVENT_SOURCE", "random", "MAIL_MCP_EVENT_SOURCE"},
		{"MAIL_MCP_LOG_LEVEL", "trace", "MAIL_MCP_LOG_LEVEL"},
		{"MAIL_MCP_EVENTS", "maybe", "MAIL_MCP_EVENTS"},
		{"MAIL_MCP_TIMEOUT", "fast", "MAIL_MCP_TIMEOUT"},
		{"MAIL_MCP_HEARTBEAT", "9s", "MAIL_MCP_HEARTBEAT"},
		{"MAIL_MCP_POLL_INTERVAL", "2h", "MAIL_MCP_POLL_INTERVAL"},
		{"MAIL_MCP_CONNECTIONS", "0", "MAIL_MCP_CONNECTIONS"},
		{"MAIL_MCP_WATCHERS", "abc", "MAIL_MCP_WATCHERS"},
		{"MAIL_MCP_DB_CONNECTIONS", "300", "MAIL_MCP_DB_CONNECTIONS"},
		{"MCP_EVENTS_ALLOWED_CIDRS", "invalid", "MCP_EVENTS_ALLOWED_CIDRS"},
	} {
		t.Run(tt.key+"/"+tt.reason, func(t *testing.T) {
			reset(t)
			t.Setenv(tt.key, tt.value)
			_, err := Load()
			NewWithT(t).Expect(err).To(MatchError(ContainSubstring(tt.reason)))
		})
	}
	reset(t)
	t.Setenv("MAIL_MCP_DB_CONNECTIONS", "3")
	t.Setenv("MAIL_MCP_BEARER_TOKEN", strings.Repeat("b", 32))
	_, err := Load()
	NewWithT(t).Expect(err).To(MatchError(ContainSubstring("at least four")))
}

func TestMailboxProviderConfiguration(t *testing.T) {
	g := NewWithT(t)
	base := AccountInput{ID: "test", Address: "mail@example.invalid", AuthorizationCode: "synthetic",
		Access: map[string]domain.Permissions{"direct": {}}}
	a, err := base.Account()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(a.IMAP).To(Equal("imap.qq.com:993"))
	g.Expect(a.SMTP).To(Equal("smtp.qq.com:465"))
	a, err = (AccountInput{ID: "live", Address: "live@example.invalid", Provider: "outlook",
		Access: base.Access, OAuth: domain.OAuthClient{ID: "client"}}).Account()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(a.SMTP).To(Equal("smtp-mail.outlook.com:587"))
	for _, tt := range []struct {
		edit  func(*AccountInput)
		error string
	}{
		{func(a *AccountInput) { a.ID = "bad id" }, "invalid account"},
		{func(a *AccountInput) { a.Access = map[string]domain.Permissions{"bad\n": {}} }, "invalid account principal"},
		{func(a *AccountInput) { a.IMAP = "host:bad" }, "mail endpoints"},
		{func(a *AccountInput) { a.EASURL = "https://mail.example.invalid" }, "EAS requires"},
		{func(a *AccountInput) { a.Drafts = "bad\nfolder" }, "invalid configured folder"},
	} {
		input := base
		tt.edit(&input)
		_, err := input.Account()
		g.Expect(err).To(MatchError(ContainSubstring(tt.error)))
	}
	for _, tt := range []struct {
		config AccountInput
		reason string
	}{
		{AccountInput{Provider: "unknown"}, "unknown mail provider"},
		{AccountInput{EventSource: "unknown"}, "event_source"},
		{AccountInput{Provider: "outlook"}, "requires mailbox OAuth"},
		{AccountInput{Provider: "gmail", SMTPTLS: "disabled"}, "smtp_tls"},
		{AccountInput{Provider: "gmail", IMAP: "foreign.invalid:993", OAuth: domain.OAuthClient{ID: "client"}}, "provider mail hosts"},
		{AccountInput{Provider: "outlook", SMTPTLS: "implicit", OAuth: domain.OAuthClient{ID: "client"}}, "STARTTLS"},
		{AccountInput{Provider: "qq", OAuth: domain.OAuthClient{ID: "client"}}, "available for gmail and outlook"},
		{AccountInput{Provider: "gmail", AuthorizationCode: "code", OAuth: domain.OAuthClient{ID: "client"}}, "choose mailbox OAuth"},
		{AccountInput{Provider: "gmail"}, "authorization code is required"},
	} {
		g.Expect(applyProvider(&tt.config)).To(MatchError(ContainSubstring(tt.reason)))
	}
}

func TestEnvironmentTemplateMatchesSupportedSettings(t *testing.T) {
	g := NewWithT(t)
	template, err := os.ReadFile("../../.env.example")
	g.Expect(err).NotTo(HaveOccurred())
	settings := map[string]bool{}
	names := regexp.MustCompile(`"((?:MAIL_MCP_|MCP_EVENTS_|TEST_DATABASE_)[A-Z_]+)"`)
	for _, path := range []string{"config.go", "../testdb/database.go"} {
		source, err := os.ReadFile(path)
		g.Expect(err).NotTo(HaveOccurred())
		for _, match := range names.FindAllSubmatch(source, -1) {
			settings[string(match[1])] = true
		}
	}
	for _, match := range regexp.MustCompile(`(?m)^([A-Z_]+)=`).FindAllSubmatch(template, -1) {
		key := string(match[1])
		g.Expect(settings).To(HaveKey(key), "unsupported environment setting %s", key)
		delete(settings, key)
	}
	g.Expect(settings).To(BeEmpty(), "environment settings missing from .env.example")
}
