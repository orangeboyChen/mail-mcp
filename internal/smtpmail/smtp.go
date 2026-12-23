package smtpmail

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/smtp"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
)

type Adapter struct {
	Timeout time.Duration
	TLS     *tls.Config
	Tokens  mail.TokenProvider
	slots   chan struct{}
}

func New(timeout time.Duration, connections int) *Adapter {
	return &Adapter{Timeout: timeout, slots: make(chan struct{}, connections)}
}

func (a *Adapter) Send(ctx context.Context, account mail.Account, msg mail.Prepared) error {
	select {
	case a.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-a.slots }()
	ctx, cancel := context.WithTimeout(ctx, a.Timeout)
	defer cancel()
	host, _, err := net.SplitHostPort(account.SMTP)
	if err != nil {
		return mail.ErrUnavailable
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if a.TLS != nil {
		config = a.TLS.Clone()
	}
	config.ServerName = host
	var conn net.Conn
	if account.SMTPTLS == mail.SMTPStartTLS {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", account.SMTP)
	} else {
		conn, err = (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", account.SMTP)
	}
	if err != nil {
		return mail.ErrUnavailable
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return mail.ErrUnavailable
	}
	defer client.Close()
	if account.SMTPTLS == mail.SMTPStartTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok || client.StartTLS(config) != nil {
			return mail.ErrUnavailable
		}
	}
	auth, err := a.authentication(ctx, client, account, host)
	if err != nil {
		return err
	}
	if client.Auth(auth) != nil || client.Mail(msg.From) != nil {
		return mail.ErrUnavailable
	}
	for _, recipient := range msg.Recipients {
		if client.Rcpt(recipient) != nil {
			return mail.ErrUnavailable
		}
	}
	data, err := client.Data()
	if err != nil {
		return mail.ErrUnavailable
	}
	if _, err := data.Write(msg.Raw); err != nil {
		return mail.ErrAmbiguous
	}
	if err := data.Close(); err != nil {
		var rejection *textproto.Error
		if errors.As(err, &rejection) && rejection.Code >= 400 && rejection.Code < 600 {
			return mail.ErrUnavailable
		}
		return mail.ErrAmbiguous
	}
	return nil
}

func (a *Adapter) authentication(ctx context.Context, client *smtp.Client, account mail.Account, host string) (smtp.Auth, error) {
	_, mechanisms := client.Extension("AUTH")
	methods := strings.Fields(strings.ToUpper(mechanisms))
	if account.OAuth.ID != "" {
		if a.Tokens == nil {
			return nil, mail.ErrOAuthRequired
		}
		if !slices.Contains(methods, mailauth.Mechanism) {
			return nil, mail.ErrUnavailable
		}
		token, err := a.Tokens.Token(ctx, account)
		if err != nil {
			return nil, err
		}
		return &oauthAuth{session: mailauth.SASL{User: account.User, Token: token.Value}, server: host}, nil
	}
	if !slices.Contains(methods, "PLAIN") && slices.Contains(methods, "LOGIN") {
		return &loginAuth{user: account.User, password: account.Password, server: host}, nil
	}
	return smtp.PlainAuth("", account.User, account.Password, host), nil
}

type oauthAuth struct {
	session mailauth.SASL
	server  string
}

func (a *oauthAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS || server.Name != a.server {
		return "", nil, mail.ErrUnavailable
	}
	return a.session.Start()
}

func (a *oauthAuth) Next(response []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	return a.session.Next(response)
}

// loginAuth supports providers that offer AUTH LOGIN without AUTH PLAIN.
type loginAuth struct{ user, password, server string }

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS || server.Name != a.server {
		return "", nil, mail.ErrUnavailable
	}
	return "LOGIN", nil, nil
}
func (a *loginAuth) Next(prompt []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(prompt))) {
	case "username:", "user name:":
		return []byte(a.user), nil
	case "password:":
		return []byte(a.password), nil
	default:
		return nil, mail.ErrUnavailable
	}
}
