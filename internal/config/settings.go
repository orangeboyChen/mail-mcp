package config

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/callbackorigin"
	"github.com/orangeboyChen/mail-mcp/internal/webhook"
)

func (c *Config) loadStartupSettings() error {
	c.Source = envDefault("MAIL_MCP_EVENT_SOURCE", "auto")
	switch c.Source {
	case "auto", "imap-idle", "eas":
	default:
		return fmt.Errorf("MAIL_MCP_EVENT_SOURCE must be auto, imap-idle, or eas")
	}

	switch envDefault("MAIL_MCP_LOG_LEVEL", "info") {
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "info":
		c.LogLevel = slog.LevelInfo
	case "warn":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		return fmt.Errorf("MAIL_MCP_LOG_LEVEL must be debug, info, warn, or error")
	}

	for _, setting := range []struct {
		name   string
		target *bool
	}{
		{"MAIL_MCP_POLLING_FALLBACK", &c.Polling},
		{"MAIL_MCP_METRICS", &c.Metrics},
	} {
		value, err := strconv.ParseBool(envDefault(setting.name, "false"))
		if err != nil {
			return fmt.Errorf("%s must be a boolean", setting.name)
		}
		*setting.target = value
	}

	for _, setting := range []struct {
		name, fallback string
		min, max       time.Duration
		target         *time.Duration
	}{
		{"MAIL_MCP_TIMEOUT", "15s", time.Second, 2 * time.Minute, &c.Timeout},
		{"MAIL_MCP_HEARTBEAT", "4m", 10 * time.Second, 20 * time.Minute, &c.Heartbeat},
		{"MAIL_MCP_POLL_INTERVAL", "1m", 10 * time.Second, time.Hour, &c.PollInterval},
	} {
		value, err := time.ParseDuration(envDefault(setting.name, setting.fallback))
		if err != nil || value < setting.min || value > setting.max {
			return fmt.Errorf("%s must be a duration between %s and %s", setting.name, setting.min, setting.max)
		}
		*setting.target = value
	}

	for _, setting := range []struct {
		name               string
		fallback, min, max int
		target             *int
	}{
		{"MAIL_MCP_CONNECTIONS", 8, 1, 64, &c.Connections},
		{"MAIL_MCP_WATCHERS", 8, 1, 64, &c.Watchers},
		{"MAIL_MCP_DB_CONNECTIONS", 12, 4, 100, &c.DBConnections},
	} {
		value, err := strconv.Atoi(envDefault(setting.name, strconv.Itoa(setting.fallback)))
		if err != nil || value < setting.min || value > setting.max {
			return fmt.Errorf("%s must be an integer between %d and %d", setting.name, setting.min, setting.max)
		}
		*setting.target = value
	}

	policy, err := webhook.ParsePolicy(os.Getenv("MCP_EVENTS_ALLOWED_CIDRS"))
	if err != nil {
		return fmt.Errorf("MCP_EVENTS_ALLOWED_CIDRS: %w", err)
	}
	c.CallbackPolicy = policy
	c.CallbackOrigins, err = callbackorigin.Parse(os.Getenv("MCP_EVENTS_CALLBACK_ORIGINS"))
	return err
}

func envDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
