package imapmail

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	stdmail "net/mail"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-message"
	"github.com/emersion/go-sasl"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
)

var ErrNoIdle = errors.New("IMAP server does not advertise IDLE")

type Adapter struct {
	Timeout, Heartbeat  time.Duration
	MaxMessage, MaxPart int64
	TLS                 *tls.Config
	Tokens              mail.TokenProvider
	tools, watchers     chan struct{}
	mu                  sync.Mutex
	idle                []pooled
}

func New(timeout, heartbeat time.Duration, maxMessage, maxPart int64, connections, watchers int) *Adapter {
	return &Adapter{Timeout: timeout, Heartbeat: heartbeat, MaxMessage: maxMessage, MaxPart: maxPart,
		tools: make(chan struct{}, connections), watchers: make(chan struct{}, watchers)}
}

type connection struct {
	client  *imapclient.Client
	network net.Conn
	expires time.Time
}

func (c connection) close() {
	_ = c.network.Close()
	_ = c.client.Close()
}

type login struct {
	account, server, user, password string
	oauth                           mail.OAuthClient
}

type pooled struct {
	connection
	login
	until time.Time
}

func (a *Adapter) dial(ctx context.Context, account mail.Account, changes chan<- struct{}) (connection, error) {
	var token mail.AccessToken
	if account.OAuth.ID != "" {
		if a.Tokens == nil {
			return connection{}, mail.ErrOAuthRequired
		}
		var err error
		token, err = a.Tokens.Token(ctx, account)
		if err != nil {
			return connection{}, err
		}
	}
	return a.login(ctx, account, token, changes)
}

func (a *Adapter) CheckOAuth(ctx context.Context, account mail.Account, token mail.AccessToken) error {
	session, err := a.login(ctx, account, token, nil)
	if err != nil {
		return err
	}
	session.close()
	return nil
}

func (a *Adapter) login(ctx context.Context, account mail.Account, token mail.AccessToken, changes chan<- struct{}) (connection, error) {
	host, _, err := net.SplitHostPort(account.IMAP)
	if err != nil {
		return connection{}, &Failure{Phase: "connect", Reason: "invalid_endpoint"}
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if a.TLS != nil {
		config = a.TLS.Clone()
	}
	config.ServerName = host
	setup, cancel := context.WithTimeout(ctx, a.Timeout)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(setup, "tcp", account.IMAP)
	if err != nil {
		return connection{}, failed(setup, "connect", err)
	}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(setup); err != nil {
		_ = conn.Close()
		return connection{}, failed(setup, "tls", err)
	}
	stopSetup := context.AfterFunc(setup, func() { _ = conn.Close() })
	defer stopSetup()
	var clientConn net.Conn = conn
	var identification *idResponseConn
	switch account.Provider {
	case mail.ProviderQQ, mail.ProviderQiye, mail.Provider163, mail.Provider126:
		identification = &idResponseConn{Conn: conn, reader: bufio.NewReader(conn)}
		clientConn = identification
	}
	client := imapclient.New(clientConn, &imapclient.Options{
		WordDecoder: &mime.WordDecoder{CharsetReader: message.CharsetReader},
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{Mailbox: func(data *imapclient.UnilateralDataMailbox) {
			if changes != nil && data.NumMessages != nil {
				select {
				case changes <- struct{}{}:
				default:
				}
			}
		}},
	})
	session := connection{client: client, network: conn, expires: token.Expiry}
	if err := client.WaitGreeting(); err != nil {
		session.close()
		return connection{}, failed(setup, "greeting", err)
	}
	var passwordCaps imap.CapSet
	if identification != nil {
		passwordCaps = client.Caps()
		if passwordCaps.Has(imap.CapID) {
			if _, err := client.ID(&imap.IDData{Name: "Mail MCP"}).Wait(); err != nil && !commandRejected(err) {
				session.close()
				return connection{}, failed(setup, "identify_client", err)
			}
		}
		identification.done.Store(true)
	}
	authMethod := "LOGIN"
	switch {
	case account.OAuth.ID != "":
		authMethod = "XOAUTH2"
		if token.Value == "" || !token.Expiry.After(time.Now()) {
			session.close()
			return connection{}, mail.ErrOAuthRequired
		}
		err = client.Authenticate(&mailauth.SASL{User: account.User, Token: token.Value})
	case passwordCaps.Has("AUTH=PLAIN"):
		authMethod = "AUTHENTICATE PLAIN"
		err = client.Authenticate(sasl.NewPlainClient("", account.User, account.Password))
	default:
		err = client.Login(account.User, account.Password).Wait()
	}
	if err != nil || setup.Err() != nil {
		session.close()
		failure := failed(setup, "authenticate", err)
		failure.AuthMethod = authMethod
		return connection{}, failure
	}
	return session, nil
}

func (a *Adapter) take(identity login) connection {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := len(a.idle) - 1; i >= 0; i-- {
		item := a.idle[i]
		if time.Now().After(item.until) || item.client.State() == imap.ConnStateLogout {
			a.idle = slices.Delete(a.idle, i, i+1)
			item.close()
			continue
		}
		if item.login == identity {
			a.idle = slices.Delete(a.idle, i, i+1)
			return item.connection
		}
	}
	// Each checkout reserves a semaphore slot. Evict an idle connection
	// when necessary before opening a connection for a different account.
	if len(a.idle)+len(a.tools) > cap(a.tools) {
		old := a.idle[0]
		a.idle = slices.Delete(a.idle, 0, 1)
		old.close()
	}
	return connection{}
}

func (a *Adapter) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, item := range a.idle {
		item.close()
	}
	a.idle = nil
}

func (a *Adapter) run(ctx context.Context, account mail.Account, f func(*imapclient.Client) error) error {
	ctx, cancel := context.WithTimeout(ctx, a.Timeout)
	defer cancel()
	select {
	case a.tools <- struct{}{}:
	case <-ctx.Done():
		return failed(ctx, "connection_pool", ctx.Err())
	}
	released := false
	defer func() {
		if !released {
			<-a.tools
		}
	}()
	identity := login{account.ID, account.IMAP, account.User, account.Password, account.OAuth}
	session := a.take(identity)
	if session.client == nil {
		var err error
		session, err = a.dial(ctx, account, nil)
		if err != nil {
			return err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = session.network.Close() })
	err := f(session.client)
	if stop() && err == nil && ctx.Err() == nil {
		a.mu.Lock()
		expiry := time.Now().Add(time.Minute)
		if !session.expires.IsZero() && expiry.After(session.expires) {
			expiry = session.expires
		}
		a.idle = append(a.idle, pooled{session, identity, expiry})
		<-a.tools
		released = true
		a.mu.Unlock()
		return nil
	}
	session.close()
	if ctx.Err() != nil {
		var detail *Failure
		if errors.As(err, &detail) {
			return failed(ctx, detail.Phase, err)
		}
		return ctx.Err()
	}
	return err
}

func (a *Adapter) Check(ctx context.Context, account mail.Account) error {
	return a.run(ctx, account, func(c *imapclient.Client) error {
		if err := c.Noop().Wait(); err != nil {
			return failed(ctx, "noop", err)
		}
		return nil
	})
}

func (a *Adapter) Folders(ctx context.Context, account mail.Account) ([]mail.FolderInfo, error) {
	return a.listFolders(ctx, account, "*", true)
}

func (a *Adapter) JunkFolder(ctx context.Context, account mail.Account, folder string) (bool, error) {
	if mail.IsJunkFolder(folder) {
		return true, nil
	}
	if folder == "INBOX" {
		return false, nil
	}
	folders, err := a.listFolders(ctx, account, folder, false)
	return slices.ContainsFunc(folders, func(info mail.FolderInfo) bool {
		return info.Name == folder && info.Junk()
	}), err
}

func (a *Adapter) listFolders(ctx context.Context, account mail.Account, pattern string, allowPlainFallback bool) (out []mail.FolderInfo, err error) {
	err = a.run(ctx, account, func(c *imapclient.Client) error {
		var options *imap.ListOptions
		if caps := c.Caps(); caps.Has(imap.CapSpecialUse) && (caps.Has(imap.CapIMAP4rev2) || caps.Has(imap.CapListExtended)) {
			options = &imap.ListOptions{ReturnSpecialUse: true}
		}
		var listErr error
		out, listErr = collectFolders(c.List("", pattern, options))
		if options != nil && allowPlainFallback && commandRejected(listErr) {
			out, listErr = collectFolders(c.List("", pattern, nil))
		}
		if listErr != nil {
			return failed(ctx, "list_folders", listErr)
		}
		return nil
	})
	return
}

func collectFolders(list *imapclient.ListCommand) ([]mail.FolderInfo, error) {
	out := []mail.FolderInfo{}
	for item := list.Next(); item != nil && len(out) < 1000; item = list.Next() {
		info := mail.FolderInfo{Name: item.Mailbox, Attributes: make([]string, 0, len(item.Attrs))}
		for _, attr := range item.Attrs {
			info.Attributes = append(info.Attributes, string(attr))
		}
		out = append(out, info)
	}
	return out, list.Close()
}

func selected(c *imapclient.Client, folder string, write bool) (mail.Snapshot, error) {
	if !mail.ValidFolder(folder) {
		return mail.Snapshot{}, errors.New("invalid folder")
	}
	sel, err := c.Select(folder, &imap.SelectOptions{ReadOnly: !write}).Wait()
	if err != nil || sel.UIDValidity == 0 || (write && sel.ReadOnly) {
		return mail.Snapshot{}, mail.ErrUnavailable
	}
	if sel.UIDNext == 0 {
		status, err := c.Status(folder, &imap.StatusOptions{UIDNext: true}).Wait()
		if err != nil || status.UIDNext == 0 {
			return mail.Snapshot{}, mail.ErrUnavailable
		}
		sel.UIDNext = status.UIDNext
	}
	return mail.Snapshot{Epoch: sel.UIDValidity, Next: uint32(sel.UIDNext)}, nil
}

func (a *Adapter) Snapshot(ctx context.Context, account mail.Account, folder string) (out mail.Snapshot, err error) {
	err = a.run(ctx, account, func(c *imapclient.Client) error {
		var err error
		out, err = selected(c, folder, false)
		return err
	})
	return
}

func (a *Adapter) Scan(ctx context.Context, account mail.Account, folder string, epoch, first, last uint32) (out []mail.Arrival, snapshot mail.Snapshot, err error) {
	err = a.run(ctx, account, func(c *imapclient.Client) error {
		var err error
		snapshot, err = selected(c, folder, false)
		if err != nil || snapshot.Epoch != epoch || first >= snapshot.Next || first > last {
			return err
		}
		var set imap.UIDSet
		set.AddRange(imap.UID(first), imap.UID(min(last, snapshot.Next-1)))
		rows, err := fetch(c, set)
		for _, row := range rows {
			out = append(out, mail.Arrival{UID: uint32(row.UID), Message: metadata(account.ID, folder, epoch, row)})
		}
		return err
	})
	return
}

func fetch(c *imapclient.Client, set imap.UIDSet) ([]*imapclient.FetchMessageBuffer, error) {
	rows, err := c.Fetch(set, &imap.FetchOptions{UID: true, Envelope: true, InternalDate: true, Flags: true}).Collect()
	if err != nil {
		return nil, mail.ErrUnavailable
	}
	return rows, nil
}

func metadata(account, folder string, epoch uint32, row *imapclient.FetchMessageBuffer) mail.Message {
	m := mail.Message{ID: mail.Location{Account: account, Folder: folder, Epoch: epoch, UID: uint32(row.UID)}.ID(), Received: row.InternalDate}
	for _, flag := range row.Flags {
		m.Flags = append(m.Flags, string(flag))
	}
	if env := row.Envelope; env != nil {
		m.Subject, m.MessageID = mail.DecodeText(env.Subject), strings.Trim(env.MessageID, "<>")
		m.From, m.To, m.Cc, m.ReplyTo = addresses(env.From), addresses(env.To), addresses(env.Cc), addresses(env.ReplyTo)
		m.InReplyTo = env.InReplyTo
	}
	return m
}

func addresses(addrs []imap.Address) []string {
	var out []string
	for _, a := range addrs {
		if addr := a.Addr(); addr != "" {
			out = append(out, addr)
		}
	}
	return out
}

func matchLocation(c *imapclient.Client, loc mail.Location, write bool) error {
	s, err := selected(c, loc.Folder, write)
	if err == nil && (s.Epoch != loc.Epoch || loc.UID >= s.Next) {
		return mail.ErrStale
	}
	return err
}

func (a *Adapter) Read(ctx context.Context, account mail.Account, loc mail.Location, part int) (out mail.Content, err error) {
	err = a.run(ctx, account, func(c *imapclient.Client) error {
		if err := matchLocation(c, loc, false); err != nil {
			return err
		}
		section := &imap.FetchItemBodySection{Peek: true, Partial: &imap.SectionPartial{Size: a.MaxMessage + 1}}
		rows, err := c.Fetch(imap.UIDSetNum(imap.UID(loc.UID)), &imap.FetchOptions{
			UID: true, Envelope: true, InternalDate: true, Flags: true, RFC822Size: true, BodySection: []*imap.FetchItemBodySection{section},
		}).Collect()
		if err != nil {
			return mail.ErrUnavailable
		}
		if len(rows) != 1 || uint32(rows[0].UID) != loc.UID {
			return mail.ErrStale
		}
		raw := rows[0].FindBodySection(section)
		if len(raw) == 0 {
			return mail.ErrUnavailable
		}
		reported, received := rows[0].RFC822Size, int64(len(raw))
		if reported > a.MaxMessage || received > a.MaxMessage {
			return mail.ErrTooLarge
		}
		// RFC 9051 section 2.3.4 says RFC822.SIZE SHOULD match BODY[].
		// Reject short reads even if the prefix happens to be valid MIME.
		mismatch := func() error {
			return fmt.Errorf("%w (fetch: size mismatch, received %d, expected %d)", mail.ErrUnavailable, received, reported)
		}
		if received < reported {
			// RFC 9051 specifies that RFC822.SIZE SHOULD match BODY[].
			// Outlook can report a larger value than its literal.
			// Do not accept a short MIME-looking prefix without checking
			// the actual end of the same message independently.
			if account.Provider != mail.ProviderOutlook || !verifiedBodyEnd(c, imap.UID(loc.UID), raw) {
				return mismatch()
			}
		}
		out, err = mail.ParseContent(raw, metadata(account.ID, loc.Folder, loc.Epoch, rows[0]), part, a.MaxPart)
		// A size estimate discrepancy is tolerable for a successful, bounded
		// FETCH only when the MIME structure ends correctly. Recovering a
		// missing delimiter still requires a matching size.
		if out.MIMEIncomplete && reported != received {
			out = mail.Content{}
			if reported == 0 {
				return fmt.Errorf("%w (fetch: size unavailable, received %d)", mail.ErrUnavailable, received)
			}
			return mismatch()
		}
		return err
	})
	return
}

// verifiedBodyEnd checks the end of a bounded, successfully completed FETCH.
// A short tail crossing the expected end and a second explicit empty range
// distinguish an overestimated RFC822.SIZE from an independently readable
// suffix. A missing range, NIL, wrong offset/UID or rejected command is not
// evidence of EOF. Both probes use PEEK and never request the full body again.
func verifiedBodyEnd(c *imapclient.Client, uid imap.UID, raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	tail := raw[len(raw)-min(len(raw), 256):]
	end := int64(len(raw))
	got, ok := fetchBodyRange(c, uid, end-int64(len(tail)), int64(len(tail))+1)
	if !ok || !bytes.Equal(got, tail) {
		return false
	}
	got, ok = fetchBodyRange(c, uid, end, 1)
	return ok && len(got) == 0
}

// fetchBodyRange verifies the literal itself, not the estimated RFC822.SIZE.
func fetchBodyRange(c *imapclient.Client, uid imap.UID, offset, size int64) ([]byte, bool) {
	if offset < 0 || size < 1 || size > 257 {
		return nil, false
	}
	section := &imap.FetchItemBodySection{Peek: true, Partial: &imap.SectionPartial{Offset: offset, Size: size}}
	cmd := c.Fetch(imap.UIDSetNum(uid), &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{section}})
	defer cmd.Close()
	msg := cmd.Next()
	if msg == nil {
		return nil, false
	}
	var body []byte
	var gotUID imap.UID
	var found bool
	for item := msg.Next(); item != nil; item = msg.Next() {
		switch item := item.(type) {
		case imapclient.FetchItemDataUID:
			gotUID = item.UID
		case imapclient.FetchItemDataBodySection:
			if found || !item.MatchCommand(section) || item.Literal == nil {
				return nil, false
			}
			found = true
			n := item.Literal.Size()
			if n < 0 || n > size {
				return nil, false
			}
			var err error
			body, err = io.ReadAll(io.LimitReader(item.Literal, n+1))
			if err != nil || int64(len(body)) != n {
				return nil, false
			}
		}
	}
	if cmd.Next() != nil || cmd.Close() != nil || gotUID != uid || !found {
		return nil, false
	}
	return body, true
}

func (a *Adapter) Flag(ctx context.Context, account mail.Account, loc mail.Location, flag string, enabled bool) error {
	if !slices.Contains([]string{string(imap.FlagSeen), string(imap.FlagFlagged)}, flag) {
		return errors.New("invalid flag")
	}
	return a.run(ctx, account, func(c *imapclient.Client) error {
		if err := matchLocation(c, loc, true); err != nil {
			return err
		}
		op := imap.StoreFlagsDel
		if enabled {
			op = imap.StoreFlagsAdd
		}
		rows, err := c.Store(imap.UIDSetNum(imap.UID(loc.UID)), &imap.StoreFlags{Op: op, Flags: []imap.Flag{imap.Flag(flag)}}, nil).Collect()
		if err != nil {
			return mail.ErrAmbiguous
		}
		if len(rows) == 0 {
			return mail.ErrStale
		}
		return nil
	})
}

func (a *Adapter) Move(ctx context.Context, account mail.Account, loc mail.Location, destination string) error {
	if !mail.ValidFolder(destination) || destination == loc.Folder {
		return errors.New("invalid destination")
	}
	return a.run(ctx, account, func(c *imapclient.Client) error {
		if err := matchLocation(c, loc, true); err != nil {
			return err
		}
		set := imap.UIDSetNum(imap.UID(loc.UID))
		rows, err := fetch(c, set)
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return mail.ErrStale
		}
		caps := c.Caps()
		if caps.Has(imap.CapMove) {
			if _, err := c.Move(set, destination).Wait(); err != nil {
				return mail.ErrAmbiguous
			}
			return nil
		}
		if !caps.Has(imap.CapUIDPlus) {
			return mail.ErrUnsafeMove
		}
		if _, err := c.Copy(set, destination).Wait(); err != nil {
			return mail.ErrAmbiguous
		}
		return removeUID(c, set)
	})
}

func removeUID(c *imapclient.Client, set imap.UIDSet) error {
	if err := c.Store(set, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		return mail.ErrAmbiguous
	}
	if err := c.UIDExpunge(set).Close(); err != nil {
		return mail.ErrAmbiguous
	}
	return nil
}

func (a *Adapter) Draft(ctx context.Context, account mail.Account, folder string, previous *mail.Location, raw []byte) (id string, err error) {
	err = a.run(ctx, account, func(c *imapclient.Client) error {
		if previous != nil {
			if previous.Folder != folder {
				return errors.New("draft ID belongs to another folder")
			}
			if !c.Caps().Has(imap.CapUIDPlus) {
				return errors.New("replacing a draft requires UIDPLUS")
			}
			if err := matchLocation(c, *previous, true); err != nil {
				return err
			}
		}
		var baseline mail.Snapshot
		var messageID string
		if !c.Caps().Has(imap.CapUIDPlus) {
			draft, err := stdmail.ReadMessage(bytes.NewReader(raw))
			if err != nil || draft.Header.Get("Message-Id") == "" {
				return errors.New("draft requires a Message-ID")
			}
			messageID = draft.Header.Get("Message-Id")
			baseline, err = selected(c, folder, false)
			if err != nil {
				return err
			}
		}
		appendCmd := c.Append(folder, int64(len(raw)), &imap.AppendOptions{Flags: []imap.Flag{imap.FlagDraft}})
		_, writeErr := appendCmd.Write(raw)
		endErr := appendCmd.Close()
		data, err := appendCmd.Wait()
		if writeErr != nil || endErr != nil || err != nil {
			return mail.ErrAmbiguous
		}
		if data.UID != 0 && data.UIDValidity != 0 {
			id = (mail.Location{Account: account.ID, Folder: folder, Epoch: data.UIDValidity, UID: uint32(data.UID)}).ID()
		}
		if previous != nil {
			return removeUID(c, imap.UIDSetNum(imap.UID(previous.UID)))
		}
		if id == "" {
			if baseline.Epoch == 0 {
				return mail.ErrAmbiguous
			}
			id, err = findAppended(c, account, folder, baseline, messageID)
			return err
		}
		return nil
	})
	return
}

func findAppended(c *imapclient.Client, account mail.Account, folder string, baseline mail.Snapshot, messageID string) (string, error) {
	current, err := selected(c, folder, false)
	if err != nil || current.Epoch != baseline.Epoch || current.Next <= baseline.Next || current.Next-baseline.Next > 512 {
		return "", mail.ErrAmbiguous
	}
	var set imap.UIDSet
	set.AddRange(imap.UID(baseline.Next), imap.UID(current.Next-1))
	found, err := c.UIDSearch(&imap.SearchCriteria{
		UID: []imap.UIDSet{set}, Header: []imap.SearchCriteriaHeaderField{{Key: "Message-ID", Value: messageID}},
	}, nil).Wait()
	if err != nil {
		return "", mail.ErrAmbiguous
	}
	uids := found.AllUIDs()
	if len(uids) != 1 {
		return "", mail.ErrAmbiguous
	}
	return (mail.Location{Account: account.ID, Folder: folder, Epoch: current.Epoch, UID: uint32(uids[0])}).ID(), nil
}
