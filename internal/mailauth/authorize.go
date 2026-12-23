package mailauth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/gateway"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"golang.org/x/oauth2"
)

type authorization struct {
	code string
	err  error
}

func (m *Manager) Authorize(ctx context.Context, a mail.Account, out io.Writer, check func(context.Context, mail.AccessToken) error) error {
	cfg, err := Settings(a)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:53682")
	if err != nil {
		return errors.New("cannot open the loopback mailbox authorization port")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	code, verifier, err := authorizeCode(ctx, listener, cfg, a, out)
	if err != nil {
		return err
	}
	return m.Exchange(ctx, a, code, verifier, check)
}

func authorizeCode(ctx context.Context, listener net.Listener, cfg oauth2.Config, a mail.Account, out io.Writer) (string, string, error) {
	defer listener.Close()
	state, verifier := rand.Text(), oauth2.GenerateVerifier()
	params := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("login_hint", a.User)}
	if a.Provider == mail.ProviderGmail {
		params = append(params, oauth2.AccessTypeOffline, oauth2.ApprovalForce)
	} else {
		params = append(params, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	target, _ := url.Parse(cfg.RedirectURL)
	results := make(chan authorization, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet || !strings.EqualFold(r.Host, target.Host) || r.URL.Path != target.Path {
			http.NotFound(w, r)
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q["state"]) != 1 || !gateway.CredentialEqual(q.Get("state"), state) {
			http.Error(w, "Invalid authorization state.", http.StatusBadRequest)
			return
		}
		var response authorization
		if q.Get("error") != "" || len(q["code"]) != 1 || q.Get("code") == "" {
			response.err = errors.New("the mailbox provider did not grant authorization")
			http.Error(w, "Mailbox authorization was declined. Return to the terminal.", http.StatusBadRequest)
		} else {
			response.code = q.Get("code")
			_, _ = io.WriteString(w, "Authorization response received. Return to the terminal for the result.")
		}
		select {
		case results <- response:
		default:
		}
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, MaxHeaderBytes: 8 << 10}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() {
		drain, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = server.Shutdown(drain)
	}()
	if _, err := fmt.Fprintln(out, "Open this URL in a browser and select the configured mailbox:", cfg.AuthCodeURL(state, params...)); err != nil {
		return "", "", errors.New("cannot display the mailbox authorization URL")
	}
	select {
	case r := <-results:
		return r.code, verifier, r.err
	case <-done:
		return "", "", errors.New("mailbox authorization listener stopped")
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
}
