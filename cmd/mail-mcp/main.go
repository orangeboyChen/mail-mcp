package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/orangeboyChen/mail-mcp/internal/admin"
	"github.com/orangeboyChen/mail-mcp/internal/app"
	"github.com/orangeboyChen/mail-mcp/internal/config"
	"github.com/orangeboyChen/mail-mcp/internal/eas"
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/imapmail"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/smtpmail"
	"github.com/orangeboyChen/mail-mcp/internal/transport"
	"github.com/orangeboyChen/mail-mcp/internal/webhook"
)

func main() {
	stdio := flag.Bool("stdio", false, "Serve MCP tools over standard input and output")
	authorize := flag.String("authorize", "", "Authorize a configured Gmail or Outlook.com mailbox")
	container := flag.Bool("container", false, "Bind the HTTP listener to the container interface on port 8081")
	setup := flag.Bool("admin-setup", false, "Issue a one-time token for the first administrator Passkey")
	probe := flag.String("probe", "", "Check the loopback liveness or readiness endpoint")
	flag.Parse()
	if *probe != "" {
		if err := probeLoopback(*probe); err != nil {
			slog.Error("probe failed", "error", err)
			os.Exit(1)
		}
		return
	}
	address := "127.0.0.1:8081"
	if *container {
		address = "0.0.0.0:8081"
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, *stdio, *authorize, *setup, address); err != nil {
		slog.Error("service stopped", "error", err)
		os.Exit(1)
	}
}

func probeLoopback(path string) error {
	if path != "healthz" && path != "readyz" {
		return errors.New("invalid probe path")
	}
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:8081/" + path)
	if err != nil {
		return errors.New("loopback service unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("loopback service probe did not succeed")
	}
	return nil
}

func run(ctx context.Context, stdio bool, authorize string, setup bool, address string) error {
	if setup && (stdio || authorize != "") {
		return errors.New("choose a single command mode")
	}
	if stdio && authorize != "" {
		return errors.New("choose stdio or mailbox authorization")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	startup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	store, err := postgres.Open(startup, cfg.DatabaseURL, config.DefaultSettings().DBConnections, cfg.EventKey)
	if err != nil {
		return err
	}
	defer store.Close()
	revision, err := store.Settings(startup)
	if err != nil {
		return errors.New("could not load service settings")
	}
	settings := revision.Settings
	policy, err := settings.CallbackPolicy()
	if err != nil {
		return err
	}
	store.SetPoolLimit(settings.DBConnections)
	timeout := time.Duration(settings.TimeoutSeconds) * time.Second
	heartbeat := time.Duration(settings.HeartbeatSeconds) * time.Second
	interval := time.Duration(settings.PollSeconds) * time.Second
	var level slog.Level
	_ = level.UnmarshalText([]byte(settings.LogLevel))
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if setup {
		token, err := admin.SetupToken(ctx, store)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, token)
		return nil
	}
	directory, err := postgres.NewDirectory(store, cfg.ProviderKey)
	if err != nil {
		return err
	}
	imap := imapmail.New(timeout, heartbeat, config.MaxMessage, config.MaxPart, settings.Connections, settings.Watchers)
	defer imap.Close()
	smtp := smtpmail.New(timeout, settings.Connections)
	vault, err := postgres.NewProviderVault(store, cfg.ProviderKey)
	if err != nil {
		return err
	}
	vault.Managed = true
	mailOAuth := mailauth.New(vault, timeout)
	imap.Tokens, smtp.Tokens = mailOAuth, mailOAuth
	if authorize != "" {
		rec, err := directory.Get(ctx, store.DB, authorize, false)
		if err != nil {
			return err
		}
		account := rec.Account
		if account.OAuth.ID == "" {
			return errors.New("configured mailbox does not use OAuth")
		}
		err = mailOAuth.Authorize(ctx, account, os.Stderr, func(ctx context.Context, token mail.AccessToken) error {
			return imap.CheckOAuth(ctx, account, token)
		})
		if err == nil {
			fmt.Fprintln(os.Stderr, "Mailbox authorization saved.")
		}
		return err
	}
	service := &app.Service{Directory: directory, Mailbox: imap, Sender: smtp, Store: store, Events: true}
	mcpServer := transport.Server(service)
	if stdio {
		id := mcpauth.Identity{Principal: mcpauth.DirectPrincipal}
		return mcpServer.Run(mcpauth.WithIdentity(ctx, id), &mcp.StdioTransport{})
	}
	event := &events.Service{Store: store, Directory: directory, IMAP: imap, Idle: imap, EAS: eas.New(timeout, heartbeat),
		Strategy: settings.Source, Polling: settings.Polling, PollInterval: interval, MaxWatchers: settings.Watchers,
		Client: webhook.New(policy, min(timeout, 10*time.Second), nil), Log: log}
	grant := mcpauth.DirectGrant(cfg.BearerToken)
	auth := mcpauth.Auth(func(ctx context.Context, id mcpauth.Identity) (bool, error) {
		if grant == "" || !mcpauth.CredentialEqual(grant, id.Grant) {
			return false, nil
		}
		return store.Active(ctx, id)
	})
	mux := http.NewServeMux()
	var httpAuth transport.Authenticator = auth
	if cfg.OAuth.Enabled() {
		oauth := cfg.OAuth.New(cfg.MCPPublicOrigin, store.DB)
		store.OAuthGrant = oauth.Active
		oauth.Mount(mux)
		httpAuth = mcpauth.Native{Direct: auth, Verify: oauth.Verify, MetadataURL: oauth.ResourceMetadataURL()}
	}
	mux.Handle("/mcp", transport.HTTPWithAuthenticator(mcpServer, event, httpAuth, log))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		check, stop := context.WithTimeout(r.Context(), 2*time.Second)
		defer stop()
		if store.Ping(check) != nil {
			http.Error(w, "PostgreSQL unavailable", 503)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	if settings.Metrics {
		mux.Handle("GET /metrics", auth.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			check, stop := context.WithTimeout(r.Context(), 2*time.Second)
			defer stop()
			var data bytes.Buffer
			if transport.Metrics(check, &data, event) != nil {
				http.Error(w, "Metrics unavailable", 503)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = data.WriteTo(w)
		})))
	}
	consoleOrigin := cfg.AdminOrigin
	if consoleOrigin == "" {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		consoleOrigin = "http://localhost:" + port
	}
	console, err := admin.New(consoleOrigin, store, directory, imap, mailOAuth, vault)
	if err != nil {
		return fmt.Errorf("configure console (MAIL_MCP_ADMIN_ORIGIN): %w", err)
	}
	adminHandler := console.Handler()
	mux.Handle("/admin/", adminHandler)
	mux.Handle("GET /{$}", adminHandler)

	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := store.SetTokenGrant(startup, grant); err != nil {
		return errors.New("could not activate MAIL_MCP_BEARER_TOKEN")
	}
	cancel()
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	workers := make(chan struct{})
	go func() {
		defer close(workers)
		event.Run(runCtx)
	}()
	log.Info("MCP service started")
	err = serve(ctx, httpServer(mux), listener)
	stop()
	<-workers
	return err
}

func httpServer(handler http.Handler) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10}
}

func serve(ctx context.Context, server *http.Server, listener net.Listener) error {
	result := make(chan error, 1)
	go func() { result <- server.Serve(listener) }()
	select {
	case err := <-result:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}
	drain, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := server.Shutdown(drain); err != nil {
		_ = server.Close()
		return err
	}
	return nil
}
