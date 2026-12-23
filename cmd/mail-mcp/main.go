package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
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
	"github.com/orangeboyChen/mail-mcp/internal/gateway"
	"github.com/orangeboyChen/mail-mcp/internal/imapmail"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/smtpmail"
	"github.com/orangeboyChen/mail-mcp/internal/transport"
	"github.com/orangeboyChen/mail-mcp/internal/webhook"
)

func main() {
	stdio := flag.Bool("stdio", false, "Serve MCP tools over standard input and output")
	authorize := flag.String("authorize", "", "Authorize a configured Gmail or Outlook.com mailbox")
	grantView := flag.Bool("install-grant-view", false, "Install the sidecar revocation view using the database owner connection")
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
	if *grantView {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if url := os.Getenv("MAIL_MCP_DATABASE_URL"); url == "" || postgres.InstallGrantView(ctx, url) != nil {
			slog.Error("could not install the sidecar grant view; check the connection, search path, and permissions")
			os.Exit(1)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, *stdio, *authorize, *setup); err != nil {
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

func run(ctx context.Context, stdio bool, authorize string, setup bool) error {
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
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.LogLevel))
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	direct := gateway.Identity{Principal: cfg.DirectPrincipal, Grant: gateway.DirectGrant(cfg.Bearer)}
	var store *postgres.Store
	if cfg.DatabaseURL != "" {
		startup, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		store, err = postgres.Open(startup, cfg.DatabaseURL, cfg.DBConnections, cfg.Key, cfg.OAuthIssuer, cfg.OAuthResource, direct)
		if err != nil {
			return err
		}
		defer store.Close()
	}
	var directory *postgres.Directory
	if cfg.AdminOrigin != "" {
		directory, err = postgres.NewDirectory(store, cfg.ProviderKey)
		if err != nil {
			return err
		}
		importCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err = directory.Import(importCtx, cfg.Accounts)
		cancel()
		if err != nil {
			return err
		}
	}
	if setup {
		if directory == nil {
			return errors.New("set MAIL_MCP_ADMIN_ORIGIN before issuing a setup token")
		}
		token, err := admin.SetupToken(ctx, store)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, token)
		return nil
	}
	imap := imapmail.New(cfg.Timeout, cfg.Heartbeat, cfg.MaxMessage, cfg.MaxPart, cfg.Connections, cfg.Watchers)
	defer imap.Close()
	smtp := smtpmail.New(cfg.Timeout, cfg.Connections)
	var mailOAuth *mailauth.Manager
	var vault *postgres.ProviderVault
	if len(cfg.ProviderKey) != 0 {
		vault, err = postgres.NewProviderVault(store, cfg.ProviderKey)
		if err != nil {
			return err
		}
		vault.Managed = directory != nil
		mailOAuth = mailauth.New(vault, cfg.Timeout)
		imap.Tokens, smtp.Tokens = mailOAuth, mailOAuth
	}
	if authorize != "" {
		accounts := cfg.Accounts
		if directory != nil {
			rec, err := directory.Get(ctx, store.DB, authorize, false)
			if err != nil {
				return err
			}
			accounts = []mail.Account{rec.Account}
		}
		account, err := authorizationAccount(accounts, authorize)
		if err != nil {
			return err
		}
		err = mailOAuth.Authorize(ctx, account, os.Stderr, func(ctx context.Context, token mail.AccessToken) error {
			return imap.CheckOAuth(ctx, account, token)
		})
		if err == nil {
			fmt.Fprintln(os.Stderr, "Mailbox authorization saved.")
		}
		return err
	}
	service := &app.Service{Accounts: cfg.Accounts, Directory: directory, Mailbox: imap, Sender: smtp, Store: store, Events: cfg.Events}
	mcpServer := transport.Server(service)
	if stdio {
		if cfg.Events {
			return errors.New("native webhook subscriptions require Streamable HTTP")
		}
		return mcpServer.Run(gateway.WithIdentity(ctx, direct), &mcp.StdioTransport{})
	}
	var event *events.Service
	var rpc transport.RPCEvents
	if cfg.Events {
		if direct.Grant == "" && cfg.GatewayKey == "" {
			return errors.New("events require a gateway or direct bearer authentication")
		}
		event = &events.Service{Store: store, Accounts: cfg.Accounts, Directory: directory, IMAP: imap, Idle: imap, EAS: eas.New(cfg.Timeout, cfg.Heartbeat),
			Strategy: cfg.Source, Polling: cfg.Polling, PollInterval: cfg.PollInterval, MaxWatchers: cfg.Watchers, Client: webhook.New(cfg.CallbackPolicy, min(cfg.Timeout, 10*time.Second), nil), Log: log}
		rpc = event
	}
	auth := gateway.Auth{Bearer: cfg.Bearer, GatewayKey: cfg.GatewayKey, DirectPrincipal: cfg.DirectPrincipal}
	if store != nil {
		auth.Grants = store
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", transport.HTTP(mcpServer, rpc, auth, log))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if store != nil {
			check, stop := context.WithTimeout(r.Context(), 2*time.Second)
			defer stop()
			if store.Ping(check) != nil {
				http.Error(w, "PostgreSQL unavailable", 503)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	if event != nil && cfg.Metrics {
		mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
			check, stop := context.WithTimeout(r.Context(), 2*time.Second)
			defer stop()
			var data bytes.Buffer
			if transport.Metrics(check, &data, event) != nil {
				http.Error(w, "Metrics unavailable", 503)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = data.WriteTo(w)
		})
	}
	servers := []*http.Server{httpServer(cfg.Listen, mux)}
	if directory != nil {
		console, err := admin.New(cfg.AdminOrigin, store, directory, imap, mailOAuth, vault)
		if err != nil {
			return err
		}
		servers = append(servers, httpServer(cfg.AdminListen, console.Handler()))
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	workers := make(chan struct{})
	go func() {
		defer close(workers)
		if event != nil {
			event.Run(runCtx)
		}
	}()
	log.Info("MCP service started", "events", cfg.Events, "admin", directory != nil)
	err = serve(ctx, servers)
	stop()
	<-workers
	return err
}

func httpServer(address string, handler http.Handler) *http.Server {
	return &http.Server{Addr: address, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10}
}

func serve(ctx context.Context, servers []*http.Server) error {
	result := make(chan error, len(servers))
	for _, server := range servers {
		go func() { result <- server.ListenAndServe() }()
	}
	var err error
	select {
	case err = <-result:
	case <-ctx.Done():
	}
	drain, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, server := range servers {
		if failure := server.Shutdown(drain); failure != nil {
			_ = server.Close()
			if err == nil {
				err = failure
			}
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func authorizationAccount(accounts []mail.Account, id string) (mail.Account, error) {
	for _, a := range accounts {
		if a.ID == id {
			if a.OAuth.ID == "" {
				return mail.Account{}, errors.New("configured mailbox does not use OAuth")
			}
			return a, nil
		}
	}
	return mail.Account{}, errors.New("unknown mailbox account ID")
}
