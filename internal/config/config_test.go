package config

import (
	"encoding/base64"
	"os"
	"regexp"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	domain "github.com/orangeboyChen/mail-mcp/internal/mail"
)

func TestBootstrapConfiguration(t *testing.T) {
	g := NewWithT(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", "")
	t.Setenv("MAIL_MCP_BEARER_TOKEN", "")
	_, err := Load()
	g.Expect(err).To(MatchError(ContainSubstring("DATABASE_URL")))
	t.Setenv("MAIL_MCP_DATABASE_URL", "postgres://synthetic")
	t.Setenv("MAIL_MCP_ENCRYPTION_KEY", "bad")
	_, err = Load()
	g.Expect(err).To(MatchError(ContainSubstring("ENCRYPTION_KEY")))
	t.Setenv("MAIL_MCP_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	c, err := Load()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(c.EventKey).To(HaveLen(32))
	g.Expect(c.ProviderKey).To(HaveLen(32))
	g.Expect(c.ProviderKey).NotTo(Equal(c.EventKey))
}

func TestBearerTokenConfiguration(t *testing.T) {
	g := NewWithT(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", "postgres://synthetic")
	t.Setenv("MAIL_MCP_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	for _, token := range []string{"", strings.Repeat("a", 32)} {
		t.Setenv("MAIL_MCP_BEARER_TOKEN", token)
		cfg, err := Load()
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(cfg.BearerToken).To(Equal(token))
	}
	for _, token := range []string{"short", strings.Repeat("a", 513), strings.Repeat("a", 32) + " "} {
		t.Setenv("MAIL_MCP_BEARER_TOKEN", token)
		_, err := Load()
		g.Expect(err).To(MatchError(ContainSubstring("MAIL_MCP_BEARER_TOKEN")))
	}
}

func TestSettingsValidation(t *testing.T) {
	g := NewWithT(t)
	settings := DefaultSettings()
	g.Expect(settings.Validate()).To(Succeed())
	settings.CallbackCIDRs = "198.18.0.0/15, 2001:db8::/32"
	policy, err := settings.CallbackPolicy()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(policy).To(HaveLen(2))
	for _, tt := range []struct {
		edit   func(*Settings)
		detail string
	}{
		{func(s *Settings) { s.Source = "unsupported" }, "event source"},
		{func(s *Settings) { s.LogLevel = "trace" }, "log level"},
		{func(s *Settings) { s.HeartbeatSeconds = 9 }, "heartbeat"},
		{func(s *Settings) { s.TimeoutSeconds = 0 }, "timeout"},
		{func(s *Settings) { s.PollSeconds = 3601 }, "poll interval"},
		{func(s *Settings) { s.Connections = 65 }, "mail connections"},
		{func(s *Settings) { s.Watchers = 0 }, "folder watchers"},
		{func(s *Settings) { s.DBConnections = 3 }, "database connections"},
		{func(s *Settings) { s.CallbackCIDRs = "invalid" }, "CIDR"},
	} {
		settings := DefaultSettings()
		tt.edit(&settings)
		g.Expect(settings.Validate()).To(MatchError(ContainSubstring(tt.detail)))
	}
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
	source, err := os.ReadFile("config.go")
	g.Expect(err).NotTo(HaveOccurred())
	settings := map[string]bool{}
	names := regexp.MustCompile(`"((?:MAIL_MCP_|MCP_EVENTS_|OAUTH_|MCP_PUBLIC_)[A-Z_]+)"`)
	for _, match := range names.FindAllSubmatch(source, -1) {
		settings[string(match[1])] = true
	}
	for _, match := range regexp.MustCompile(`(?m)^([A-Z_]+)=`).FindAllSubmatch(template, -1) {
		key := string(match[1])
		g.Expect(settings).To(HaveKey(key), "unsupported environment setting %s", key)
		delete(settings, key)
	}
	g.Expect(settings).To(BeEmpty(), "environment settings missing from .env.example")
}

func TestNativeOAuthConfig(t *testing.T) {
	g := NewWithT(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", "postgres://synthetic")
	t.Setenv("MAIL_MCP_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("MAIL_MCP_ADMIN_ORIGIN", "https://admin.example")
	t.Setenv("MCP_PUBLIC_ORIGIN", "")
	t.Setenv("OAUTH_ISSUER", "https://id.example")
	t.Setenv("OAUTH_CLIENT_ID", "mail")
	t.Setenv("OAUTH_CLIENT_SECRET", "synthetic")
	t.Setenv("OAUTH_ALLOWED_EMAIL", "user@example.com")
	cfg, err := Load()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(cfg.MCPPublicOrigin).To(Equal("https://admin.example"))
	g.Expect(cfg.OAuth.Enabled()).To(BeTrue())
	t.Setenv("MCP_PUBLIC_ORIGIN", "https://mcp.example")
	cfg, err = Load()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(cfg.MCPPublicOrigin).To(Equal("https://mcp.example"))
	t.Setenv("MCP_PUBLIC_ORIGIN", "http://mcp.example")
	_, err = Load()
	g.Expect(err).To(HaveOccurred())
}
