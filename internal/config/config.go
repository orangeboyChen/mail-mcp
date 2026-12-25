package config

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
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
	"github.com/orangeboyChen/mail-mcp/internal/mcpoauth"
	"github.com/orangeboyChen/mail-mcp/internal/mcpsidecar"
	"github.com/orangeboyChen/mail-mcp/internal/webhook"
)

type Config struct {
	DatabaseURL, AdminOrigin, BearerToken string
	OAuth                                 mcpoauth.Config
	Sidecar                               mcpsidecar.Config
	SidecarStatus                         mcpsidecar.Status
	MCPPublicOrigin                       string
	EventKey, ProviderKey                 []byte
	Source                                string
	LogLevel                              slog.Level
	Polling, Metrics                      bool
	Timeout, Heartbeat, PollInterval      time.Duration
	Connections, Watchers, DBConnections  int
	CallbackPolicy                        webhook.Policy
}

const (
	MaxMessage = 8 << 20
	MaxPart    = 2 << 20
)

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
var bearerTokenPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

func Load() (Config, error) {
	var c Config
	c.DatabaseURL = os.Getenv("MAIL_MCP_DATABASE_URL")
	c.AdminOrigin = os.Getenv("MAIL_MCP_ADMIN_ORIGIN")
	c.MCPPublicOrigin = os.Getenv("MCP_PUBLIC_ORIGIN")
	c.OAuth = mcpoauth.Config{Issuer: os.Getenv("OAUTH_ISSUER"), ClientID: os.Getenv("OAUTH_CLIENT_ID"),
		ClientSecret: os.Getenv("OAUTH_CLIENT_SECRET"), Email: os.Getenv("OAUTH_ALLOWED_EMAIL")}
	if c.MCPPublicOrigin == "" {
		c.MCPPublicOrigin = c.AdminOrigin
	}
	if err := c.OAuth.Validate(c.MCPPublicOrigin); err != nil {
		return c, err
	}
	if c.DatabaseURL == "" {
		return c, errors.New("MAIL_MCP_DATABASE_URL is required")
	}
	c.BearerToken = os.Getenv("MAIL_MCP_BEARER_TOKEN")
	if c.BearerToken != "" && (len(c.BearerToken) < 32 || len(c.BearerToken) > 512 || !bearerTokenPattern.MatchString(c.BearerToken)) {
		return c, errors.New("MAIL_MCP_BEARER_TOKEN must be a bearer token of 32 to 512 characters")
	}
	var err error
	c.Sidecar, err = mcpsidecar.FromEnv(os.Getenv)
	if err != nil {
		return c, err
	}
	if c.Sidecar.Enabled() {
		if c.OAuth.Enabled() {
			return c, errors.New("remove native OAUTH_* settings in sidecar mode")
		}
		if err := c.Sidecar.CheckKey(c.BearerToken); err != nil {
			return c, err
		}
		c.SidecarStatus, err = c.Sidecar.Status(os.Getenv)
		if err != nil {
			return c, err
		}
	}
	key, err := base64.StdEncoding.Strict().DecodeString(os.Getenv("MAIL_MCP_ENCRYPTION_KEY"))
	if err != nil || len(key) != 32 {
		return c, errors.New("MAIL_MCP_ENCRYPTION_KEY must be a base64-encoded 32-byte encryption key")
	}
	c.EventKey, err = hkdf.Key(sha256.New, key, nil, "mail-mcp event webhook key v1", 32)
	if err != nil {
		return c, err
	}
	c.ProviderKey, err = hkdf.Key(sha256.New, key, nil, "mail-mcp mailbox credentials v1", 32)
	if err != nil {
		return c, err
	}
	err = c.loadStartupSettings()
	return c, err
}

func validPrincipal(s string) bool {
	return s != "" && len(s) <= 255 && !strings.ContainsFunc(s, unicode.IsControl)
}

func validHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && u.RawQuery == ""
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
			if !domain.IsJunkFolder(folder) {
				policy.Folders = append(policy.Folders, domain.Folder(folder))
			}
		}
		if policy.Enabled && len(policy.Folders) == 0 {
			return domain.Account{}, errors.New("select a non-junk folder for notifications")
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
	case "", "auto", "imap-idle", "eas", "polling":
	default:
		return errors.New("event_source must be auto, imap-idle, eas, or polling")
	}
	imap, smtp, tlsMode := "", "", domain.SMTPImplicitTLS
	if a.Provider == "" {
		a.Provider = domain.ProviderQQ
	}
	switch a.Provider {
	case domain.ProviderQQ:
		imap, smtp = "imap.qq.com:993", "smtp.qq.com:465"
	case domain.ProviderQiye:
		imap, smtp = "imap.qiye.aliyun.com:993", "smtp.qiye.aliyun.com:465"
	case domain.Provider163:
		imap, smtp = "imap.163.com:993", "smtp.163.com:465"
	case domain.Provider126:
		imap, smtp = "imap.126.com:993", "smtp.126.com:465"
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
