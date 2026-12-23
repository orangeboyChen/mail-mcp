package imapmail

import (
	"context"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
)

type listener struct {
	client      *imapclient.Client
	closeClient func()
	changes     chan struct{}
	heartbeat   time.Duration
	timeout     time.Duration
	expires     time.Time
}

func (a *Adapter) Open(ctx context.Context, account mail.Account, folder string) (mail.Listener, error) {
	changes := make(chan struct{}, 1)
	select {
	case a.watchers <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	conn, err := a.dial(ctx, account, changes)
	if err != nil {
		<-a.watchers
		return nil, err
	}
	c := conn.client
	stop := context.AfterFunc(ctx, func() { _ = conn.network.Close() })
	closeClient := func() { stop(); conn.close(); <-a.watchers }
	timeout := time.AfterFunc(a.Timeout, func() { _ = c.Close() })
	defer timeout.Stop()
	// Some servers publish a smaller capability set in the greeting or
	// tagged authentication response. Query the authenticated server directly.
	caps, err := c.Capability().Wait()
	if err != nil {
		closeClient()
		return nil, mail.ErrUnavailable
	}
	if !caps.Has(imap.CapIdle) {
		closeClient()
		return nil, ErrNoIdle
	}
	if _, err := selected(c, folder, false); err != nil {
		closeClient()
		return nil, err
	}
	return &listener{client: c, closeClient: closeClient, changes: changes, heartbeat: a.Heartbeat, timeout: a.Timeout, expires: conn.expires}, nil
}

func (l *listener) Close() { l.closeClient() }

func (l *listener) Wait(ctx context.Context) error {
	cancel := context.AfterFunc(ctx, func() { _ = l.client.Close() })
	defer cancel()
	if !l.expires.IsZero() {
		refresh := time.AfterFunc(time.Until(l.expires.Add(-30*time.Second)), func() { _ = l.client.Close() })
		defer refresh.Stop()
	}
	handshake := time.AfterFunc(l.timeout, func() { _ = l.client.Close() })
	idle, err := l.client.Idle()
	handshake.Stop()
	if err != nil {
		return mail.ErrUnavailable
	}
	finished := make(chan error, 1)
	go func() { finished <- idle.Wait() }()
	timer := time.NewTimer(l.heartbeat)
	defer timer.Stop()
	heartbeat := false
	select {
	case <-ctx.Done():
		_ = l.client.Close()
	case <-l.changes:
	case <-timer.C:
		heartbeat = true
	case <-finished:
		return mail.ErrUnavailable
	}
	end := time.AfterFunc(l.timeout, func() { _ = l.client.Close() })
	defer end.Stop()
	if err := idle.Close(); err != nil {
		return mail.ErrUnavailable
	}
	if err := <-finished; err != nil {
		return mail.ErrUnavailable
	}
	if heartbeat && ctx.Err() == nil {
		return mail.ErrHeartbeat
	}
	return ctx.Err()
}
