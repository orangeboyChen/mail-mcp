package app

import (
	"context"
	"fmt"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/gateway"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"go.uber.org/mock/gomock"
)

func TestAllMailFolderPaginationAndPartialDiscovery(t *testing.T) {
	g := NewWithT(t)
	ctx := gateway.WithIdentity(t.Context(), gateway.Identity{Principal: "alex"})
	mock := NewMockMailbox(gomock.NewController(t))
	a := mail.Account{ID: "a", DisplayName: "Work", Access: map[string]mail.Permissions{"alex": {}}}
	b := mail.Account{ID: "b", Address: "personal@example.invalid", Access: a.Access}
	s := &Service{Accounts: []mail.Account{b, a}, Mailbox: mock}
	names := []mail.FolderInfo{{Name: "Parent", Attributes: []string{"\\Noselect"}}}
	for i := range 33 {
		names = append(names, mail.FolderInfo{Name: fmt.Sprintf("folder-%02d", i)})
	}
	names = append(names, names[1])
	mock.EXPECT().Folders(ctx, a).Return(names, nil).Times(2)
	mock.EXPECT().Folders(ctx, b).Return(nil, mail.ErrUnavailable).Times(2)
	query := mail.Search{Unread: true}
	for i := range 33 {
		mock.EXPECT().List(ctx, a, fmt.Sprintf("folder-%02d", i), query, 5, "").
			Return([]mail.Message{{Subject: "Match"}}, "message-page", nil)
	}
	first, err := s.SearchAll(ctx, AllMailSearch{Search: query, AllFolders: true})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(first.Groups).To(HaveLen(32))
	g.Expect(first.Groups[0].Name).To(Equal("Work"))
	g.Expect(first.Groups[0].Cursor).To(Equal("message-page"))
	g.Expect(first.Errors).To(HaveLen(1))
	g.Expect(first.Errors[0].Name).To(Equal(b.Address))
	g.Expect(first.Next).To(Equal(&SearchTarget{Account: "a", Folder: "folder-31"}))
	last, err := s.SearchAll(ctx, AllMailSearch{Search: query, AllFolders: true, After: first.Next})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(last.Groups).To(HaveLen(1))
	g.Expect(last.Groups[0].Folder).To(Equal("folder-32"))
	g.Expect(last.Next).To(BeNil())

	for _, invalid := range []AllMailSearch{
		{Folder: "INBOX", AllFolders: true}, {Folder: "\n"}, {Limit: 21},
		{After: &SearchTarget{Folder: "INBOX"}},
	} {
		_, err := s.SearchAll(ctx, invalid)
		g.Expect(err).To(HaveOccurred())
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = s.SearchAll(cancelled, AllMailSearch{})
	g.Expect(err).To(MatchError(context.Canceled))
}
