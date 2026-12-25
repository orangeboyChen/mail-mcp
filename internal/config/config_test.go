package config

import (
	"encoding/base64"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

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

func TestStartupSettingsFromEnvironment(t *testing.T) {
	g := NewWithT(t)
	t.Setenv("MAIL_MCP_DATABASE_URL", "postgres://synthetic")
	t.Setenv("MAIL_MCP_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("MAIL_MCP_BEARER_TOKEN", "")
	values := map[string]string{
		"MAIL_MCP_EVENT_SOURCE": "eas", "MAIL_MCP_LOG_LEVEL": "warn", "MAIL_MCP_POLLING_FALLBACK": "true",
		"MAIL_MCP_METRICS": "true", "MAIL_MCP_TIMEOUT": "30s", "MAIL_MCP_HEARTBEAT": "3m",
		"MAIL_MCP_POLL_INTERVAL": "45s", "MAIL_MCP_CONNECTIONS": "5", "MAIL_MCP_WATCHERS": "6",
		"MAIL_MCP_DB_CONNECTIONS": "20", "MCP_EVENTS_ALLOWED_CIDRS": "198.18.0.0/15, 2001:db8::/32",
	}
	for name := range values {
		t.Setenv(name, "")
	}
	defaults, err := Load()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(defaults.Source).To(Equal("auto"))
	g.Expect(defaults.LogLevel).To(Equal(slog.LevelInfo))
	g.Expect(defaults.Polling).To(BeFalse())
	g.Expect(defaults.Metrics).To(BeFalse())
	g.Expect(defaults.Timeout).To(Equal(15 * time.Second))
	g.Expect(defaults.Heartbeat).To(Equal(4 * time.Minute))
	g.Expect(defaults.PollInterval).To(Equal(time.Minute))
	g.Expect(defaults.Connections).To(Equal(8))
	g.Expect(defaults.Watchers).To(Equal(8))
	g.Expect(defaults.DBConnections).To(Equal(12))
	g.Expect(defaults.CallbackPolicy).To(BeEmpty())
	fakeIP := netip.MustParseAddr("198.18.0.8")
	g.Expect(defaults.CallbackPolicy.Allowed(fakeIP)).To(BeFalse())

	for name, value := range values {
		t.Setenv(name, value)
	}
	cfg, err := Load()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(cfg.Source).To(Equal("eas"))
	g.Expect(cfg.LogLevel).To(Equal(slog.LevelWarn))
	g.Expect(cfg.Polling).To(BeTrue())
	g.Expect(cfg.Metrics).To(BeTrue())
	g.Expect(cfg.Timeout).To(Equal(30 * time.Second))
	g.Expect(cfg.Heartbeat).To(Equal(3 * time.Minute))
	g.Expect(cfg.PollInterval).To(Equal(45 * time.Second))
	g.Expect(cfg.Connections).To(Equal(5))
	g.Expect(cfg.Watchers).To(Equal(6))
	g.Expect(cfg.DBConnections).To(Equal(20))
	g.Expect(cfg.CallbackPolicy.Allowed(fakeIP)).To(BeTrue())
	g.Expect(cfg.CallbackPolicy.Allowed(netip.MustParseAddr("2001:db8::1"))).To(BeTrue())
	g.Expect(cfg.CallbackPolicy.Allowed(netip.MustParseAddr("192.168.1.1"))).To(BeFalse())

	for name, value := range map[string]string{
		"MAIL_MCP_EVENT_SOURCE": "unsupported", "MAIL_MCP_LOG_LEVEL": "trace", "MAIL_MCP_POLLING_FALLBACK": "maybe",
		"MAIL_MCP_METRICS": "invalid", "MAIL_MCP_TIMEOUT": "bad", "MAIL_MCP_HEARTBEAT": "9s",
		"MAIL_MCP_POLL_INTERVAL": "61m", "MAIL_MCP_CONNECTIONS": "0", "MAIL_MCP_WATCHERS": "65",
		"MAIL_MCP_DB_CONNECTIONS": "3", "MCP_EVENTS_ALLOWED_CIDRS": "invalid",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			_, err := Load()
			NewWithT(t).Expect(err).To(MatchError(ContainSubstring(name)))
		})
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
	for _, tc := range []struct {
		provider, host string
	}{
		{domain.ProviderQiye, "qiye.aliyun.com"},
		{domain.Provider163, "163.com"},
		{domain.Provider126, "126.com"},
	} {
		input := base
		input.Provider, input.EventSource = tc.provider, "polling"
		a, err := input.Account()
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(a.Provider).To(Equal(tc.provider))
		g.Expect(a.IMAP).To(Equal("imap." + tc.host + ":993"))
		g.Expect(a.SMTP).To(Equal("smtp." + tc.host + ":465"))
		g.Expect(a.SMTPTLS).To(Equal(domain.SMTPImplicitTLS))
		g.Expect(a.User).To(Equal(input.Address))
		g.Expect(a.Password).To(Equal(input.AuthorizationCode))
		g.Expect(a.EventSource).To(Equal("polling"))
	}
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
	names := regexp.MustCompile(`"((?:MAIL_MCP_|MCP_EVENTS_|OAUTH_|MCP_PUBLIC_|MCP_SIDECAR_)[A-Z_]+)"`)
	for _, file := range []string{"config.go", "settings.go", "../mcpsidecar/identity.go", "../mcpsidecar/status.go"} {
		source, err := os.ReadFile(file)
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
