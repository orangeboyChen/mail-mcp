package smtpmail

import (
	"net/smtp"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
	"github.com/orangeboyChen/mail-mcp/internal/mailauth"
)

func TestLoginRefusesPlaintextAndUnexpectedPrompts(t *testing.T) {
	g := NewWithT(t)
	a := loginAuth{user: "fixture", password: "synthetic", server: "mail.example.invalid"}
	_, _, err := a.Start(&smtp.ServerInfo{Name: a.server})
	g.Expect(err).To(MatchError(mail.ErrUnavailable))
	_, _, err = a.Start(&smtp.ServerInfo{TLS: true, Name: "other.example.invalid"})
	g.Expect(err).To(MatchError(mail.ErrUnavailable))
	_, err = a.Next([]byte("unexpected"), true)
	g.Expect(err).To(MatchError(mail.ErrUnavailable))
	response, err := a.Next(nil, false)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(response).To(BeNil())
}

func TestXOAUTH2RequiresVerifiedTLSAndEndsRejectedChallenge(t *testing.T) {
	g := NewWithT(t)
	auth := &oauthAuth{session: mailauth.SASL{User: "mail@example.invalid", Token: "synthetic-token"}, server: "smtp.example.invalid"}
	for _, server := range []smtp.ServerInfo{{Name: auth.server}, {Name: "other.example.invalid", TLS: true}} {
		_, _, err := auth.Start(&server)
		g.Expect(err).To(MatchError(mail.ErrUnavailable))
	}
	mechanism, _, err := auth.Start(&smtp.ServerInfo{Name: auth.server, TLS: true})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(mechanism).To(Equal("XOAUTH2"))
	reply, err := auth.Next([]byte("synthetic rejection"), true)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(reply).To(HaveLen(0))
	_, err = auth.Next(nil, true)
	g.Expect(err).To(MatchError(mailauth.ErrInvalidToken))
}
