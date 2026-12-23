package config

import (
	"errors"
	"fmt"

	"github.com/orangeboyChen/mail-mcp/internal/webhook"
)

// Settings stores deployment controls that can be changed in the console.
type Settings struct {
	Events           bool   `json:"events"`
	Metrics          bool   `json:"metrics"`
	Polling          bool   `json:"polling"`
	Source           string `json:"source"`
	LogLevel         string `json:"log_level"`
	CallbackCIDRs    string `json:"callback_cidrs"`
	TimeoutSeconds   int    `json:"timeout_seconds"`
	HeartbeatSeconds int    `json:"heartbeat_seconds"`
	PollSeconds      int    `json:"poll_seconds"`
	Connections      int    `json:"connections"`
	Watchers         int    `json:"watchers"`
	DBConnections    int    `json:"db_connections"`
}

func DefaultSettings() Settings {
	return Settings{Events: true, Source: "auto", LogLevel: "info",
		TimeoutSeconds: 15, HeartbeatSeconds: 240, PollSeconds: 60,
		Connections: 8, Watchers: 8, DBConnections: 12}
}

func (s Settings) CallbackPolicy() (webhook.Policy, error) {
	return webhook.ParsePolicy(s.CallbackCIDRs)
}

func (s Settings) Validate() error {
	switch s.Source {
	case "auto", "imap-idle", "eas":
	default:
		return errors.New("event source must be auto, imap-idle, or eas")
	}
	switch s.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("log level must be debug, info, warn, or error")
	}
	for _, value := range []struct {
		name            string
		value, min, max int
	}{
		{"network timeout in seconds", s.TimeoutSeconds, 1, 120},
		{"push heartbeat in seconds", s.HeartbeatSeconds, 10, 1200},
		{"poll interval in seconds", s.PollSeconds, 10, 3600},
		{"mail connections", s.Connections, 1, 64},
		{"folder watchers", s.Watchers, 1, 64},
		{"database connections", s.DBConnections, 4, 100},
	} {
		if value.value < value.min || value.value > value.max {
			return fmt.Errorf("%s must be between %d and %d", value.name, value.min, value.max)
		}
	}
	_, err := s.CallbackPolicy()
	return err
}
