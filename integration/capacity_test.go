package integration_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/emersion/go-imap/v2"
	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/gateway"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
)

func TestWatcherCapacityAdmissionAcrossReplicas(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	store := db(t, true)
	adapter, first, _ := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev2: {}})
	second := first
	second.ID = "another-account"
	fake := &receiver{initial: bytes.Repeat([]byte{1}, 32)}
	hook := httptest.NewTLSServer(fake)
	defer hook.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	newReplica := func() *events.Service {
		return &events.Service{Store: store, Accounts: []mail.Account{first, second}, IMAP: adapter, MaxWatchers: 1,
			Client: hook.Client(), Log: log}
	}
	a, b := newReplica(), newReplica()
	oauth := gateway.Identity{Principal: principal, Grant: grant}
	direct := gateway.Identity{Principal: principal, Grant: gateway.DirectGrant(bearer)}
	request := func(s *events.Service, id gateway.Identity, method, account, subject string) *events.RPCError {
		raw, _ := json.Marshal(map[string]any{
			"name": events.Name, "arguments": map[string]string{"account": account, "subject": subject},
			"delivery": map[string]string{"mode": "webhook", "url": hook.URL, "secret": "whsec_" + base64.StdEncoding.EncodeToString(fake.initial)},
		})
		_, problem := s.Request(ctx, id, method, raw)
		return problem
	}
	overLimit := func(problem *events.RPCError) {
		g.Expect(problem).NotTo(BeNil())
		g.Expect(problem.Code).To(Equal(-32000))
		g.Expect(problem.Data).To(HaveKeyWithValue("reason", "watcher_capacity"))
		g.Expect(problem.Data).To(HaveKeyWithValue("limit", 1))
	}
	overLimit(request(a, oauth, "events/subscribe", "", ""))
	targets, err := store.Targets(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(targets).To(BeEmpty())
	subscriptions, _, _, err := store.QueueStats(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(subscriptions).To(BeZero())

	type result struct {
		account string
		problem *events.RPCError
	}
	starter := make(chan struct{})
	results := make(chan result, 2)
	for i, replica := range []*events.Service{a, b} {
		account := []string{first.ID, second.ID}[i]
		go func() {
			<-starter
			results <- result{account, request(replica, oauth, "events/subscribe", account, "")}
		}()
	}
	close(starter)
	winner, loser := <-results, <-results
	if winner.problem != nil {
		winner, loser = loser, winner
	}
	g.Expect(winner.problem).To(BeNil())
	overLimit(loser.problem)
	targets, err = store.Targets(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(targets).To(Equal([]postgres.AuthTarget{{
		Target: postgres.Target{Account: winner.account, Folder: "INBOX"}, Identity: oauth,
	}}))

	g.Expect(request(b, oauth, "events/subscribe", winner.account, "shared target")).To(BeNil())
	g.Expect(request(a, oauth, "events/subscribe", winner.account, "")).To(BeNil())
	g.Expect(request(a, oauth, "events/unsubscribe", winner.account, "")).To(BeNil())
	overLimit(request(b, direct, "events/subscribe", loser.account, ""))
	err = store.DB.WithContext(ctx).Model(&fixtureGrant{}).Where(postgres.Eq("id", grant)).Update("revoked", true).Error
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(request(b, direct, "events/subscribe", loser.account, "")).To(BeNil())
}
