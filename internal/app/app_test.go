package app

import (
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
	"github.com/orangeboyChen/mail-mcp/internal/postgres"
	"go.uber.org/mock/gomock"
)

func TestMockPermissionAndReadOnlyServices(t *testing.T) {
	g := NewWithT(t)
	ctx := mcpauth.WithIdentity(t.Context(), mcpauth.Identity{Principal: "local:owner"})
	ctrl := gomock.NewController(t)
	adapter := NewMockMailbox(ctrl)
	a := mail.Account{ID: "qq", Access: map[string]mail.Permissions{"local:owner": {}}}
	s := Service{Accounts: []mail.Account{a, {ID: "other", Access: map[string]mail.Permissions{"other": {}}}}, Mailbox: adapter}
	listed, listErr := s.List(ctx)
	g.Expect(listErr).NotTo(HaveOccurred())
	g.Expect(listed).To(HaveLen(1))
	loc := mail.Location{Account: "qq", Folder: "INBOX", Epoch: 2, UID: 4}
	account, actual, err := s.Location(ctx, loc.ID())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(account.ID).To(Equal("qq"))
	g.Expect(actual).To(Equal(loc))
	g.Expect(s.Flag(ctx, loc.ID(), "\\Seen", true)).To(MatchError(ContainSubstring("disabled")))
	_, err = s.Preview(ctx, Mutation{Account: "qq", Action: "send"}, "")
	g.Expect(err).To(MatchError(ContainSubstring("send permission")))
}

func TestMutationPreflightRejectsUnsafeRequests(t *testing.T) {
	g := NewWithT(t)
	ctx := mcpauth.WithIdentity(t.Context(), mcpauth.Identity{Principal: "owner", Grant: "grant"})
	ctrl := gomock.NewController(t)
	adapter := NewMockMailbox(ctrl)
	a := mail.Account{ID: "qq", Address: "owner@example.invalid", Drafts: "Drafts", Trash: "Deleted",
		Access: map[string]mail.Permissions{"owner": {Send: true, Organize: true}}}
	loc := mail.Location{Account: "qq", Folder: "INBOX", Epoch: 1, UID: 2}
	foreign := mail.Location{Account: "other", Folder: "INBOX", Epoch: 1, UID: 2}
	s := Service{Accounts: []mail.Account{a}, Mailbox: adapter, Store: &postgres.Store{}, Events: true}
	for _, tt := range []struct {
		m      Mutation
		reason string
	}{
		{Mutation{Action: "send", Account: "other"}, "account is unavailable"},
		{Mutation{Action: "wipe", Account: "qq"}, "unknown mutation"},
		{Mutation{Action: "send", Account: "qq", Message: loc.ID()}, "does not accept"},
		{Mutation{Action: "reply", Account: "qq"}, "source message is required"},
		{Mutation{Action: "reply", Account: "qq", Message: foreign.ID()}, "invalid for the account"},
		{Mutation{Action: "draft", Account: "qq", Message: loc.ID()}, "does not belong"},
		{Mutation{Action: "move", Account: "qq", Message: loc.ID(), Folder: "INBOX"}, "different destination"},
		{Mutation{Action: "trash", Account: "qq"}, "different destination"},
	} {
		_, err := s.Preview(ctx, tt.m, "id")
		g.Expect(err).To(MatchError(ContainSubstring(tt.reason)))
	}
	_, err := s.Preview(ctx, Mutation{Action: "send", Account: "qq"}, strings.Repeat("a", 129))
	g.Expect(err).To(MatchError(ContainSubstring("128 bytes")))
	_, err = s.Preview(ctx, Mutation{Action: "send", Account: "qq"}, "id")
	g.Expect(err).To(MatchError(ContainSubstring("at least one recipient")))
	_, err = s.Preview(ctx, Mutation{Action: "send", Account: "qq", MessageData: mail.Compose{To: []string{"invalid"}}}, "id")
	g.Expect(err).To(MatchError(ContainSubstring("invalid recipient")))
	_, err = s.Preview(mcpauth.WithIdentity(ctx, mcpauth.Identity{Principal: "owner"}), Mutation{Action: "send", Account: "qq"}, "id")
	g.Expect(err).To(MatchError(ContainSubstring("durable state")))
	adapter.EXPECT().Read(ctx, a, loc, 0).Return(mail.Content{}, mail.ErrStale)
	_, err = s.Preview(ctx, Mutation{Action: "move", Account: "qq", Message: loc.ID(), Folder: "Other"}, "id")
	g.Expect(err).To(MatchError(mail.ErrStale))
	adapter.EXPECT().Read(ctx, a, loc, 0).Return(mail.Content{}, nil)
	_, err = s.Preview(ctx, Mutation{Action: "move", Account: "qq", Message: loc.ID(), Folder: "Other"}, "id")
	g.Expect(err).To(MatchError(ContainSubstring("no Internet Message-ID")))
	adapter.EXPECT().Read(ctx, a, loc, 0).Return(mail.Content{}, mail.ErrStale)
	_, err = s.Preview(ctx, Mutation{Action: "reply", Account: "qq", Message: loc.ID()}, "id")
	g.Expect(err).To(MatchError(mail.ErrStale))
	adapter.EXPECT().Read(ctx, a, loc, 0).Return(mail.Content{MIMEIncomplete: true}, nil)
	_, err = s.plan(ctx, Mutation{Action: "forward", Account: "qq", Message: loc.ID()})
	g.Expect(err).To(MatchError("cannot forward an incomplete MIME message"))
	adapter.EXPECT().Read(ctx, a, loc, 0).Return(mail.Content{Message: mail.Message{
		Subject: "Re: subject", ReplyTo: []string{"reply@example.invalid"}, From: []string{"ignored@example.invalid"},
	}}, nil)
	p, err := s.plan(ctx, Mutation{Action: "reply", Account: "qq", Message: loc.ID()})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(p.data.Subject).To(Equal("Re: subject"))
	g.Expect(p.data.To).To(Equal([]string{"reply@example.invalid"}))
	s.Accounts[0].Drafts = ""
	_, err = s.Preview(ctx, Mutation{Action: "draft", Account: "qq"}, "id")
	g.Expect(err).To(MatchError(ContainSubstring("configure the account drafts")))
	g.Expect(s.Flag(ctx, "invalid", "\\Seen", true)).To(MatchError(mail.ErrStale))
}
