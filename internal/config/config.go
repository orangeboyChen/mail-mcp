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
	"strconv"
	"strings"
	"time"
	"unicode"

	domain "github.com/orangeboyChen/qqmail-mcp/internal/mail"
	"github.com/orangeboyChen/qqmail-mcp/internal/webhook"
)

type Config struct {
	Listen, DatabaseURL, Bearer, DirectPrincipal, GatewayKey, OAuthIssuer, OAuthResource string
	Source, LogLevel                                                                     string
	Events, Polling, Metrics                                                             bool
	Key                                                                                  []byte
	Accounts                                                                             []domain.Account
	Timeout, Heartbeat, PollInterval                                                     time.Duration
	Connections, Watchers, DBConnections                                                 int
	MaxMessage, MaxPart                                                                  int64
	CallbackPolicy                                                                       webhook.Policy
}

type accountConfig struct {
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
	c.Listen = env("QQMAIL_LISTEN", "127.0.0.1:8081")
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil || net.ParseIP(host) == nil {
		return c, errors.New("QQMAIL_LISTEN must be a literal IP and port")
	}
	c.DatabaseURL = os.Getenv("QQMAIL_DATABASE_URL")
	c.Bearer = os.Getenv("QQMAIL_BEARER_TOKEN")
	c.DirectPrincipal = env("QQMAIL_DIRECT_PRINCIPAL", "direct")
	c.GatewayKey = os.Getenv("QQMAIL_GATEWAY_KEY")
	c.OAuthIssuer = os.Getenv("QQMAIL_OAUTH_ISSUER")
	c.OAuthResource = os.Getenv("QQMAIL_OAUTH_RESOURCE")
	if !validPrincipal(c.DirectPrincipal) || (c.Bearer != "" && len(c.Bearer) < 32) || (c.GatewayKey != "" && len(c.GatewayKey) < 32) {
		return c, errors.New("invalid direct principal or authentication credential shorter than 32 bytes")
	}
	if !net.ParseIP(host).IsLoopback() && c.Bearer == "" {
		return c, errors.New("a non-loopback bind requires direct bearer authentication")
	}
	if c.GatewayKey != "" && (!validHTTPS(c.OAuthIssuer) || !validHTTPS(c.OAuthResource) || c.DatabaseURL == "" || !net.ParseIP(host).IsLoopback()) {
		return c, errors.New("gateway requires a loopback bind, HTTPS issuer and resource, and PostgreSQL")
	}
	c.Source = env("QQMAIL_EVENT_SOURCE", "auto")
	switch c.Source {
	case "auto", "imap-idle", "eas":
	default:
		return c, errors.New("QQMAIL_EVENT_SOURCE must be auto, imap-idle, or eas")
	}
	c.LogLevel = env("QQMAIL_LOG_LEVEL", "info")
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return c, errors.New("invalid QQMAIL_LOG_LEVEL")
	}
	for _, entry := range []struct {
		name   string
		target *bool
	}{
		{"QQMAIL_EVENTS", &c.Events}, {"QQMAIL_POLLING_FALLBACK", &c.Polling}, {"QQMAIL_METRICS", &c.Metrics},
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
		{"QQMAIL_TIMEOUT", "15s", &c.Timeout, time.Second, 2 * time.Minute},
		{"QQMAIL_HEARTBEAT", "4m", &c.Heartbeat, 10 * time.Second, 20 * time.Minute},
		{"QQMAIL_POLL_INTERVAL", "1m", &c.PollInterval, 10 * time.Second, time.Hour},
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
		{"QQMAIL_CONNECTIONS", 8, 64, &c.Connections}, {"QQMAIL_WATCHERS", 8, 64, &c.Watchers},
		{"QQMAIL_DB_CONNECTIONS", 12, 100, &c.DBConnections},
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
	c.Accounts, err = accounts()
	if err != nil {
		return c, err
	}
	durable := c.Events
	for _, a := range c.Accounts {
		for _, grants := range a.Access {
			durable = durable || grants.Organize || grants.Send
		}
	}
	if durable && c.DatabaseURL == "" {
		return c, errors.New("QQMAIL_DATABASE_URL is required for events and mail mutations")
	}
	if c.Events {
		c.Key, err = base64.StdEncoding.Strict().DecodeString(os.Getenv("QQMAIL_EVENT_KEY"))
		if err != nil || len(c.Key) != 32 {
			return c, errors.New("QQMAIL_EVENT_KEY must be a base64-encoded 32 byte encryption key")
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

func accounts() ([]domain.Account, error) {
	raw := []byte(os.Getenv("QQMAIL_ACCOUNTS"))
	if file := os.Getenv("QQMAIL_ACCOUNTS_FILE"); file != "" {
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
	var cfg []accountConfig
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > 128<<10 || d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || len(cfg) == 0 || len(cfg) > 32 {
		return nil, errors.New("account configuration must contain 1–32 valid account objects")
	}
	seen := map[string]bool{}
	out := make([]domain.Account, 0, len(cfg))
	for i, a := range cfg {
		addr, err := mail.ParseAddress(a.Address)
		if !accountID.MatchString(a.ID) || seen[a.ID] || err != nil || addr.Address != a.Address || a.AuthorizationCode == "" || len(a.Access) == 0 {
			return nil, fmt.Errorf("invalid account at position %d", i+1)
		}
		seen[a.ID] = true
		for principal := range a.Access {
			if !validPrincipal(principal) {
				return nil, errors.New("invalid account principal")
			}
		}
		if a.User == "" {
			a.User = a.Address
		}
		if a.IMAP == "" {
			a.IMAP = "imap.qq.com:993"
		}
		if a.SMTP == "" {
			a.SMTP = "smtp.qq.com:465"
		}
		for _, endpoint := range []string{a.IMAP, a.SMTP} {
			host, port, err := net.SplitHostPort(endpoint)
			n, portErr := strconv.Atoi(port)
			if err != nil || host == "" || portErr != nil || n < 1 || n > 65535 {
				return nil, errors.New("mail endpoints must use host:port")
			}
		}
		if a.EASURL != "" && (!validHTTPS(a.EASURL) || a.EASUser == "" || a.EASPassword == "") {
			return nil, errors.New("EAS requires an explicit HTTPS endpoint and separate credentials")
		}
		for _, folder := range []string{a.Drafts, a.Trash} {
			if folder != "" && !domain.ValidFolder(folder) {
				return nil, errors.New("invalid configured folder")
			}
		}
		out = append(out, domain.Account{ID: a.ID, Address: a.Address, User: a.User, Password: a.AuthorizationCode, IMAP: a.IMAP, SMTP: a.SMTP,
			Drafts: a.Drafts, Trash: a.Trash, Access: a.Access, EASURL: a.EASURL, EASUser: a.EASUser, EASPassword: a.EASPassword, EASVersion: a.EASVersion})
	}
	return out, nil
}
