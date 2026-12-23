package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	domain "github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/webhook"
)

type Config struct {
	AdminOrigin, AdminListen                                                             string
	Listen, DatabaseURL, Bearer, DirectPrincipal, GatewayKey, OAuthIssuer, OAuthResource string
	Source, LogLevel                                                                     string
	Events, Polling, Metrics                                                             bool
	Key, ProviderKey                                                                     []byte
	Accounts                                                                             []domain.Account
	Timeout, Heartbeat, PollInterval                                                     time.Duration
	Connections, Watchers, DBConnections                                                 int
	MaxMessage, MaxPart                                                                  int64
	CallbackPolicy                                                                       webhook.Policy
}

type AccountInput struct {
	DisplayName       string                        `json:"display_name"`
	Notifications     *domain.NotificationPolicy    `json:"notifications"`
	EventSource       string                        `json:"event_source"`
	Provider          string                        `json:"provider"`
	SMTPTLS           string                        `json:"smtp_tls"`
	OAuth             domain.OAuthClient            `json:"oauth"`
	ID                string                        `json:"id"`
	Address           string                        `json:"address"`
	User              string                        `json:"user"`
	AuthorizationCode string                        `json:"authorization_code"`
	IMAP              string                        `json:"imap"`
	SMTP              string                        `json:"smtp"`
	Drafts            string                        `json:"drafts"`
	Trash             string                        `json:"trash"`
	Access            map[string]domain.Permissions `json:"access"`
	EASURL            string                        `json:"eas_url"`
	EASUser           string                        `json:"eas_user"`
	EASPassword       string                        `json:"eas_password"`
	EASVersion        string                        `json:"eas_version"`
}

var accountID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func Load() (Config, error) {
	var c Config
	c.Listen = env("MAIL_MCP_LISTEN", "127.0.0.1:8081")
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil || net.ParseIP(host) == nil {
		return c, errors.New("MAIL_MCP_LISTEN must be a literal IP and port")
	}
	c.DatabaseURL = os.Getenv("MAIL_MCP_DATABASE_URL")
	c.AdminOrigin = os.Getenv("MAIL_MCP_ADMIN_ORIGIN")
	c.AdminListen = env("MAIL_MCP_ADMIN_LISTEN", "127.0.0.1:8082")
	if c.AdminOrigin != "" {
		host, _, err := net.SplitHostPort(c.AdminListen)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || (!ip.IsLoopback() && !strings.HasPrefix(c.AdminOrigin, "https://")) {
			return c, errors.New("MAIL_MCP_ADMIN_LISTEN requires a literal IP and an HTTPS admin origin for non-loopback binds")
		}
		if c.DatabaseURL == "" {
			return c, errors.New("MAIL_MCP_DATABASE_URL is required for mailbox administration")
		}
	}
	c.Bearer = os.Getenv("MAIL_MCP_BEARER_TOKEN")
	c.DirectPrincipal = env("MAIL_MCP_DIRECT_PRINCIPAL", "direct")
	c.GatewayKey = os.Getenv("MAIL_MCP_GATEWAY_KEY")
	c.OAuthIssuer = os.Getenv("MAIL_MCP_OAUTH_ISSUER")
	c.OAuthResource = os.Getenv("MAIL_MCP_OAUTH_RESOURCE")
	if !validPrincipal(c.DirectPrincipal) || (c.Bearer != "" && len(c.Bearer) < 32) || (c.GatewayKey != "" && len(c.GatewayKey) < 32) {
		return c, errors.New("invalid direct principal or authentication credential shorter than 32 bytes")
	}
	if !net.ParseIP(host).IsLoopback() && c.Bearer == "" {
		return c, errors.New("a non-loopback bind requires direct bearer authentication")
	}
	if c.GatewayKey != "" && (!validHTTPS(c.OAuthIssuer) || !validHTTPS(c.OAuthResource) || c.DatabaseURL == "" || !net.ParseIP(host).IsLoopback()) {
		return c, errors.New("gateway requires a loopback bind, HTTPS issuer and resource, and PostgreSQL")
	}
	c.Source = env("MAIL_MCP_EVENT_SOURCE", "auto")
	switch c.Source {
	case "auto", "imap-idle", "eas":
	default:
		return c, errors.New("MAIL_MCP_EVENT_SOURCE must be auto, imap-idle, or eas")
	}
	c.LogLevel = env("MAIL_MCP_LOG_LEVEL", "info")
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return c, errors.New("invalid MAIL_MCP_LOG_LEVEL")
	}
	for _, entry := range []struct {
		name   string
		target *bool
	}{
		{"MAIL_MCP_EVENTS", &c.Events}, {"MAIL_MCP_POLLING_FALLBACK", &c.Polling}, {"MAIL_MCP_METRICS", &c.Metrics},
	} {
		*entry.target, err = strconv.ParseBool(env(entry.name, "false"))
		if err != nil {
			return c, fmt.Errorf("invalid %s", entry.name)
		}
	}
	for _, entry := range []struct {
		name, value string
		target      *time.Duration
		min, max    time.Duration
	}{
		{"MAIL_MCP_TIMEOUT", "15s", &c.Timeout, time.Second, 2 * time.Minute},
		{"MAIL_MCP_HEARTBEAT", "4m", &c.Heartbeat, 10 * time.Second, 20 * time.Minute},
		{"MAIL_MCP_POLL_INTERVAL", "1m", &c.PollInterval, 10 * time.Second, time.Hour},
	} {
		*entry.target, err = time.ParseDuration(env(entry.name, entry.value))
		if err != nil || *entry.target < entry.min || *entry.target > entry.max {
			return c, fmt.Errorf("invalid %s", entry.name)
		}
	}
	for _, entry := range []struct {
		name          string
		fallback, max int
		target        *int
	}{
		{"MAIL_MCP_CONNECTIONS", 8, 64, &c.Connections}, {"MAIL_MCP_WATCHERS", 8, 64, &c.Watchers},
		{"MAIL_MCP_DB_CONNECTIONS", 12, 100, &c.DBConnections},
	} {
		*entry.target, err = strconv.Atoi(env(entry.name, strconv.Itoa(entry.fallback)))
		if err != nil || *entry.target < 1 || *entry.target > entry.max {
			return c, fmt.Errorf("invalid %s", entry.name)
		}
	}
	if c.Events && c.DBConnections < 4 {
		return c, errors.New("events require at least four PostgreSQL connections")
	}
	c.MaxMessage, c.MaxPart = 8<<20, 2<<20
	c.CallbackPolicy, err = webhook.ParsePolicy(os.Getenv("MCP_EVENTS_ALLOWED_CIDRS"))
	if err != nil {
		return c, err
	}
	c.Accounts, err = accounts(c.AdminOrigin != "")
	if err != nil {
		return c, err
	}
	durable := c.Events
	providerOAuth := c.AdminOrigin != ""
	for _, a := range c.Accounts {
		providerOAuth = providerOAuth || a.OAuth.ID != ""
		for _, grants := range a.Access {
			durable = durable || grants.Organize || grants.Send
		}
	}
	if providerOAuth {
		if c.DatabaseURL == "" {
			return c, errors.New("MAIL_MCP_DATABASE_URL is required for mailbox OAuth")
		}
		c.ProviderKey, err = base64.StdEncoding.Strict().DecodeString(os.Getenv("MAIL_MCP_PROVIDER_KEY"))
		if err != nil || len(c.ProviderKey) != 32 {
			return c, errors.New("MAIL_MCP_PROVIDER_KEY must be a base64-encoded 32 byte encryption key")
		}
	}
	if durable && c.DatabaseURL == "" {
		return c, errors.New("MAIL_MCP_DATABASE_URL is required for events and mail mutations")
	}
	if c.Events {
		c.Key, err = base64.StdEncoding.Strict().DecodeString(os.Getenv("MAIL_MCP_EVENT_KEY"))
		if err != nil || len(c.Key) != 32 {
			return c, errors.New("MAIL_MCP_EVENT_KEY must be a base64-encoded 32 byte encryption key")
		}
	}
	return c, nil
}

func env(name, fallback string) string {
	if val := os.Getenv(name); val != "" {
		return val
	}
	return fallback
}

func validPrincipal(s string) bool {
	return s != "" && len(s) <= 255 && !strings.ContainsFunc(s, unicode.IsControl)
}

func validHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && u.RawQuery == ""
}

func accounts(allowEmpty bool) ([]domain.Account, error) {
	raw := []byte(os.Getenv("MAIL_MCP_ACCOUNTS"))
	if file := os.Getenv("MAIL_MCP_ACCOUNTS_FILE"); file != "" {
		if len(raw) != 0 {
			return nil, errors.New("choose one account configuration source")
		}
		f, err := os.Open(file)
		if err != nil {
			return nil, errors.New("cannot open configured accounts Secret")
		}
		defer f.Close()
		raw, err = io.ReadAll(io.LimitReader(f, (128<<10)+1))
		if err != nil {
			return nil, errors.New("cannot read configured accounts Secret")
		}
	}
	if len(raw) == 0 && allowEmpty {
		return nil, nil
	}
	var cfg []AccountInput
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > 128<<10 || d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || (!allowEmpty && len(cfg) == 0) || len(cfg) > 32 {
		return nil, errors.New("account configuration must contain 1–32 valid account objects")
	}
	seen := map[string]bool{}
	out := make([]domain.Account, 0, len(cfg))
	for i, a := range cfg {
		account, err := a.Account()
		if err != nil {
			return nil, fmt.Errorf("account at position %d: %w", i+1, err)
		}
		if seen[account.ID] {
			return nil, fmt.Errorf("duplicate account ID at position %d", i+1)
		}
		seen[account.ID] = true
		out = append(out, account)
	}
	return out, nil
}

func (a AccountInput) Account() (domain.Account, error) {
	addr, err := mail.ParseAddress(a.Address)
	if !accountID.MatchString(a.ID) || err != nil || addr.Address != a.Address || len(a.Access) == 0 {
		return domain.Account{}, errors.New("invalid account ID, address, or principal permissions")
	}
	for principal := range a.Access {
		if !validPrincipal(principal) {
			return domain.Account{}, errors.New("invalid account principal")
		}
	}
	a.DisplayName = strings.TrimSpace(a.DisplayName)
	if !utf8.ValidString(a.DisplayName) || utf8.RuneCountInString(a.DisplayName) > 80 ||
		strings.ContainsFunc(a.DisplayName, unicode.IsControl) {
		return domain.Account{}, errors.New("display name must contain at most 80 printable characters")
	}
	if p := a.Notifications; p != nil {
		if len(p.Folders) > 32 || (p.Enabled && len(p.Folders) == 0) {
			return domain.Account{}, errors.New("select between 1 and 32 folders to enable notifications")
		}
		policy := domain.NotificationPolicy{Enabled: p.Enabled, Folders: make([]string, 0, len(p.Folders))}
		for _, folder := range p.Folders {
			if !domain.ValidFolder(folder) {
				return domain.Account{}, errors.New("invalid notification folder")
			}
			policy.Folders = append(policy.Folders, domain.Folder(folder))
		}
		slices.Sort(policy.Folders)
		policy.Folders = slices.Compact(policy.Folders)
		a.Notifications = &policy
	}
	if a.User == "" {
		a.User = a.Address
	}
	if strings.ContainsFunc(a.User, unicode.IsControl) {
		return domain.Account{}, errors.New("invalid mailbox username")
	}
	if err := applyProvider(&a); err != nil {
		return domain.Account{}, err
	}
	for _, endpoint := range []string{a.IMAP, a.SMTP} {
		host, port, err := net.SplitHostPort(endpoint)
		n, portErr := strconv.Atoi(port)
		if err != nil || host == "" || portErr != nil || n < 1 || n > 65535 {
			return domain.Account{}, errors.New("mail endpoints must use host:port")
		}
	}
	if a.EASURL != "" && (!validHTTPS(a.EASURL) || a.EASUser == "" || a.EASPassword == "") {
		return domain.Account{}, errors.New("EAS requires an explicit HTTPS endpoint and separate credentials")
	}
	for _, folder := range []string{a.Drafts, a.Trash} {
		if folder != "" && !domain.ValidFolder(folder) {
			return domain.Account{}, errors.New("invalid configured folder")
		}
	}
	return domain.Account{Provider: a.Provider, EventSource: a.EventSource, SMTPTLS: a.SMTPTLS, OAuth: a.OAuth, ID: a.ID,
		DisplayName: a.DisplayName, Notifications: a.Notifications, Address: a.Address, User: a.User, Password: a.AuthorizationCode, IMAP: a.IMAP, SMTP: a.SMTP, Drafts: a.Drafts, Trash: a.Trash,
		Access: a.Access, EASURL: a.EASURL, EASUser: a.EASUser, EASPassword: a.EASPassword, EASVersion: a.EASVersion}, nil
}

func applyProvider(a *AccountInput) error {
	switch a.EventSource {
	case "", "auto", "imap-idle", "eas":
	default:
		return errors.New("event_source must be auto, imap-idle, or eas")
	}
	imap, smtp, tlsMode := "", "", domain.SMTPImplicitTLS
	if a.Provider == "" {
		a.Provider = domain.ProviderQQ
	}
	switch a.Provider {
	case domain.ProviderQQ:
		imap, smtp = "imap.qq.com:993", "smtp.qq.com:465"
	case domain.ProviderGmail:
		imap, smtp = "imap.gmail.com:993", "smtp.gmail.com:465"
	case domain.ProviderOutlook:
		imap, smtp, tlsMode = "outlook.office365.com:993", "smtp-mail.outlook.com:587", domain.SMTPStartTLS
		if a.OAuth.ID == "" {
			return errors.New("outlook requires mailbox OAuth")
		}
	case domain.ProviderGeneric:
	default:
		return errors.New("unknown mail provider")
	}
	if a.IMAP == "" {
		a.IMAP = imap
	}
	if a.SMTP == "" {
		a.SMTP = smtp
	}
	if a.SMTPTLS == "" {
		a.SMTPTLS = tlsMode
	}
	if a.SMTPTLS != domain.SMTPImplicitTLS && a.SMTPTLS != domain.SMTPStartTLS {
		return errors.New("smtp_tls must be implicit or starttls")
	}
	if a.OAuth.ID != "" {
		if a.Provider != domain.ProviderGmail && a.Provider != domain.ProviderOutlook {
			return errors.New("mailbox OAuth is available for gmail and outlook")
		}
		// Bind provider-issued access tokens to the provider's own mail hosts.
		// The password-authenticated generic profile supports custom endpoints.
		imapHost, _, _ := net.SplitHostPort(a.IMAP)
		smtpHost, _, _ := net.SplitHostPort(a.SMTP)
		expectedIMAP, _, _ := net.SplitHostPort(imap)
		expectedSMTP, _, _ := net.SplitHostPort(smtp)
		if !strings.EqualFold(imapHost, expectedIMAP) || !strings.EqualFold(smtpHost, expectedSMTP) {
			return errors.New("mailbox OAuth requires the provider mail hosts")
		}
		if a.Provider == domain.ProviderOutlook && a.SMTPTLS != domain.SMTPStartTLS {
			return errors.New("outlook SMTP requires STARTTLS")
		}
		if a.AuthorizationCode != "" {
			return errors.New("choose mailbox OAuth or an authorization code")
		}
	} else if a.AuthorizationCode == "" || a.OAuth.Secret != "" {
		return errors.New("an authorization code is required")
	}
	return nil
}
