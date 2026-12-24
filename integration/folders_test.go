package integration_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/app"
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/transport"
	"gorm.io/gorm"
)

type folderSyncLog struct {
	slog.Handler
	deferred chan struct{}
}

func (h folderSyncLog) Handle(ctx context.Context, record slog.Record) error {
	if record.Message == "mail notification folder activation deferred" {
		select {
		case h.deferred <- struct{}{}:
		default:
		}
	}
	return h.Handler.Handle(ctx, record)
}

func TestManagedFoldersChangeActiveSubscriptions(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	store := db(t)
	adapter, account, user := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	dir, err := postgres.NewDirectory(store, make([]byte, 32))
	g.Expect(err).NotTo(HaveOccurred())
	account.Notifications = &mail.NotificationPolicy{Enabled: true, Folders: []string{"INBOX"}}
	rec, err := dir.Create(ctx, account, true)
	g.Expect(err).NotTo(HaveOccurred())

	fake := &receiver{initial: bytes.Repeat([]byte{1}, 32)}
	hook := httptest.NewTLSServer(fake)
	defer hook.Close()
	deferred := make(chan struct{}, 1)
	log := slog.New(folderSyncLog{slog.NewTextHandler(io.Discard, nil), deferred})
	newEvents := func() *events.Service {
		return &events.Service{Store: store, Directory: dir, IMAP: adapter, Idle: adapter,
			Strategy: "imap-idle", MaxWatchers: 1, Client: hook.Client(), Log: log}
	}
	e := newEvents()
	svc := &app.Service{Directory: dir, Mailbox: adapter, Store: store, Events: true}
	gw := mcpEndpoint(t, transport.HTTP(transport.Server(svc), e, store.Active, log))
	call := func(method string, args map[string]string) map[string]json.RawMessage {
		return rpc(t, gw.Client(), gw.URL+"/mcp", method, map[string]any{
			"name": events.Name, "arguments": args, "delivery": map[string]string{"mode": "webhook", "url": hook.URL,
				"secret": "whsec_" + base64.StdEncoding.EncodeToString(fake.initial)},
		}, true)
	}
	for _, args := range []map[string]string{nil, {"folder": "Inbox"}} {
		reply := call("events/subscribe", args)
		g.Expect(reply["result"]).NotTo(BeNil(), string(reply["error"]))
	}
	denied := call("events/subscribe", map[string]string{"folder": "中文"})
	g.Expect(string(denied["error"])).To(ContainSubstring("notifications enabled"))
	inbox := postgres.Target{Account: account.ID, Folder: "INBOX"}
	localized := postgres.Target{Account: account.ID, Folder: "中文"}
	account.Notifications = &mail.NotificationPolicy{Enabled: true, Folders: []string{"INBOX", "中文"}}
	rec, err = dir.Update(ctx, account, rec.Version, true)
	g.Expect(err).NotTo(HaveOccurred())
	const interruptLease = "fixture:interrupt-lease-after-commit"
	var interrupted atomic.Bool
	g.Expect(store.DB.Callback().Create().After("gorm:commit_or_rollback_transaction").
		Register(interruptLease, func(tx *gorm.DB) {
			if tx.Statement.Table == "mail_mcp_checkpoints" && tx.Statement.Clauses["RETURNING"].Name != "" &&
				interrupted.CompareAndSwap(false, true) {
				tx.AddError(context.Canceled)
			}
		})).To(Succeed())
	fullCtx, stopFull := context.WithCancel(ctx)
	fullDone := make(chan struct{})
	go func() { defer close(fullDone); e.Run(fullCtx) }()
	func() {
		defer func() { stopFull(); <-fullDone }()
		g.Eventually(deferred).WithTimeout(5 * time.Second).Should(Receive())
		g.Eventually(interrupted.Load).WithTimeout(5 * time.Second).Should(BeTrue())
		targets, err := store.Targets(ctx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(targets).To(HaveLen(1))
		g.Expect(targets[0].Target).To(Equal(inbox))
	}()
	g.Expect(store.DB.Callback().Create().Remove(interruptLease)).To(Succeed())

	inbound(t, user, "INBOX", "queued", "Queued before exclusion")
	w, ok, err := store.Lease(ctx, inbox, "fixture", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	g.Expect(e.Reconcile(ctx, w, account)).To(Succeed())
	store.Release(ctx, w)
	_, queue, _, err := store.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(queue).To(Equal(2))

	inbound(t, user, "中文", "old", "Already in the folder")
	account.Notifications = &mail.NotificationPolicy{Enabled: true, Folders: []string{"中文"}}
	rec, err = dir.Update(ctx, account, rec.Version, true)
	g.Expect(err).NotTo(HaveOccurred())
	_, queue, _, err = store.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(queue).To(BeZero())
	owner := mcpauth.WithIdentity(ctx, mcpauth.Identity{Principal: principal, Grant: grant})
	list, err := svc.SearchAll(owner, app.AllMailSearch{Search: mail.Search{Unread: true}})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(list.Groups[0].Messages[0].Subject).To(Equal("Queued before exclusion"))

	runCtx, stop := context.WithCancel(ctx)
	var done []chan struct{}
	for _, replica := range []*events.Service{e, newEvents()} {
		finished := make(chan struct{})
		done = append(done, finished)
		go func() { defer close(finished); replica.Run(runCtx) }()
	}
	defer func() {
		stop()
		for _, finished := range done {
			<-finished
		}
	}()
	g.Eventually(func(g Gomega) {
		targets, err := store.Targets(ctx)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(targets).To(HaveLen(1))
		g.Expect(targets[0].Target).To(Equal(localized))
	}).WithTimeout(6 * time.Second).Should(Succeed())
	arrival := inbound(t, user, "中文", "fresh", "New after folder selection")
	g.Eventually(func(g Gomega) {
		_, received := fake.snapshot()
		g.Expect(received).To(HaveLen(1))
		id := mail.Location{Account: account.ID, Folder: localized.Folder, Epoch: arrival.UIDValidity, UID: uint32(arrival.UID)}.ID()
		g.Expect(string(received[0].Body)).To(ContainSubstring(id))
	}).WithTimeout(8 * time.Second).Should(Succeed())

	account.Notifications = &mail.NotificationPolicy{Folders: []string{"中文"}}
	rec, err = dir.Update(ctx, account, rec.Version, true)
	g.Expect(err).NotTo(HaveOccurred())
	targets, err := store.Targets(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(slices.ContainsFunc(targets, func(t postgres.AuthTarget) bool { return t.Account == account.ID })).To(BeFalse())
	search, err := svc.SearchAll(owner, app.AllMailSearch{Folder: "中文"})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(search.Groups[0].Messages).To(HaveLen(2))
	unsub := call("events/unsubscribe", nil)
	g.Expect(unsub["result"]).NotTo(BeNil(), string(unsub["error"]))
}

type junkFolderSession struct {
	imapserver.Session
	folder      string
	unavailable *atomic.Bool
}

func (s junkFolderSession) List(w *imapserver.ListWriter, ref string, patterns []string, options *imap.ListOptions) error {
	if options != nil && options.ReturnSpecialUse && slices.Equal(patterns, []string{s.folder}) {
		if s.unavailable.Load() {
			return &imap.Error{Type: imap.StatusResponseTypeNo, Text: "Temporary list failure"}
		}
		return w.WriteList(&imap.ListData{Mailbox: s.folder, Delim: '/', Attrs: []imap.MailboxAttr{imap.MailboxAttrJunk}})
	}
	return s.Session.List(w, ref, patterns, options)
}

func TestJunkFolderAndMessageNotificationsAreSuppressed(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	store := db(t)
	const markedFolder = "Quarantine"
	var unavailable atomic.Bool
	adapter, account, mailbox := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapListExtended: {}, imap.CapSpecialUse: {}}, func(session imapserver.Session) imapserver.Session {
		return junkFolderSession{Session: session, folder: markedFolder, unavailable: &unavailable}
	})
	g.Expect(mailbox.Create(markedFolder, nil)).To(Succeed())
	g.Expect(mailbox.Create("Spam", nil)).To(Succeed())
	account.Notifications = &mail.NotificationPolicy{Enabled: true, Folders: []string{"INBOX", "Spam", markedFolder}}

	fake := &receiver{initial: bytes.Repeat([]byte{1}, 32)}
	hook := httptest.NewTLSServer(fake)
	defer hook.Close()
	event := &events.Service{Store: store, Accounts: []mail.Account{account}, IMAP: adapter, Client: hook.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), MaxWatchers: 3}
	owner := mcpauth.Identity{Principal: principal, Grant: grant}
	subscribe := func(folder string) (any, *events.RPCError) {
		raw, err := json.Marshal(map[string]any{"name": events.Name, "arguments": map[string]string{"folder": folder},
			"delivery": map[string]string{"mode": "webhook", "url": hook.URL,
				"secret": "whsec_" + base64.StdEncoding.EncodeToString(fake.initial)}})
		g.Expect(err).NotTo(HaveOccurred())
		return event.Request(ctx, owner, "events/subscribe", raw)
	}
	for _, folder := range []string{"Spam", markedFolder} {
		_, problem := subscribe(folder)
		g.Expect(problem).NotTo(BeNil(), folder)
		g.Expect(problem.Message).To(ContainSubstring("notifications enabled"))
	}

	_, problem := subscribe("")
	g.Expect(problem).To(BeNil())
	targets, err := store.Targets(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(targets).To(HaveLen(1))
	g.Expect(targets[0].Target).To(Equal(postgres.Target{Account: account.ID, Folder: "INBOX"}))

	inbound(t, mailbox, "INBOX", "marked-junk", "Junk in Inbox", imap.FlagJunk)
	clean := inbound(t, mailbox, "INBOX", "regular", "Ordinary inbox mail")
	watch, ok, err := store.Lease(ctx, targets[0].Target, "fixture", time.Minute)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ok).To(BeTrue())
	g.Expect(event.Reconcile(ctx, watch, account)).To(Succeed())
	store.Release(ctx, watch)
	_, queue, _, err := store.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(queue).To(Equal(1))

	var sub postgres.Subscription
	g.Expect(store.DB.WithContext(ctx).Take(&sub).Error).To(Succeed())
	g.Expect(store.SubscriptionTx(ctx, sub.ID, func(tx *gorm.DB) error {
		return store.Enqueue(ctx, tx, sub.ID, account.ID, markedFolder, "old-junk-event",
			[]byte(`{"eventId":"old-junk-event","name":"email.received","data":{"folder":"Quarantine"}}`))
	})).To(Succeed())
	scheduleJunkNow := func() {
		g.Expect(store.DB.WithContext(ctx).Table("mail_mcp_outbox").Where(postgres.Eq("event_id", "old-junk-event")).
			Update("next_attempt", time.Now().Add(-time.Second)).Error).NotTo(HaveOccurred())
	}
	deliver := func() {
		g.Eventually(func(g Gomega) {
			worked, err := event.Deliver(ctx)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(worked).To(BeTrue())
		}).Should(Succeed())
	}
	scheduleJunkNow()
	unavailable.Store(true)
	deliver()
	g.Expect(event.Retried.Load()).To(Equal(uint64(1)))
	deliver()
	unavailable.Store(false)
	scheduleJunkNow()
	deliver()
	g.Expect(event.Dropped.Load()).To(Equal(uint64(1)))
	_, deliveries := fake.snapshot()
	g.Expect(deliveries).To(HaveLen(1))
	expected := mail.Location{Account: account.ID, Folder: "INBOX", Epoch: clean.UIDValidity, UID: uint32(clean.UID)}.ID()
	g.Expect(string(deliveries[0].Body)).To(ContainSubstring(expected))
}
