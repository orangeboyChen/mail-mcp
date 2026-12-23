package integration_test

import (
	"bytes"
	"sync"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/gateway"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"github.com/orangeboyChen/mail-mcp/internal/testdb"
)

func TestConcurrentGORMStartupAndSharedMailboxStorage(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	dsn := testdb.New(t)
	key := bytes.Repeat([]byte{3}, 32)
	var stores [3]*postgres.Store
	var errors [3]error
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range stores {
		wg.Go(func() {
			<-start
			stores[i], errors[i] = postgres.Open(ctx, dsn, 4, key, "", "", gateway.Identity{})
		})
	}
	close(start)
	wg.Wait()
	for i, store := range stores {
		g.Expect(errors[i]).NotTo(HaveOccurred())
		t.Cleanup(func() { _ = store.Close() })
	}
	dir, err := postgres.NewDirectory(stores[0], key)
	g.Expect(err).NotTo(HaveOccurred())
	a := mail.Account{ID: "fixture", DisplayName: "Shared mailbox", Password: "synthetic-credential"}
	created, err := dir.Create(ctx, a, true)
	g.Expect(err).NotTo(HaveOccurred())
	dir, err = postgres.NewDirectory(stores[1], key)
	g.Expect(err).NotTo(HaveOccurred())
	saved, err := dir.Get(ctx, stores[2].DB, a.ID, true)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(saved).To(Equal(created))

	g.Expect(stores[2].Close()).To(Succeed())
	_, _, err = stores[2].Lease(ctx, postgres.Target{Account: a.ID, Folder: "INBOX"}, "closed", 0)
	g.Expect(err).To(HaveOccurred())
	_, err = stores[2].MissingTargets(ctx, a.ID, []string{"INBOX"})
	g.Expect(err).To(HaveOccurred())
	_, err = dir.Active(ctx, stores[2].DB)
	g.Expect(err).To(MatchError(postgres.ErrMailboxStorage))

	_, err = postgres.Open(ctx, dsn, 4, []byte("invalid-aes-key"), "", "", gateway.Identity{})
	g.Expect(err).To(HaveOccurred())
	g.Expect(postgres.InstallGrantView(ctx, "postgres://[invalid")).To(MatchError("invalid PostgreSQL configuration"))
}
