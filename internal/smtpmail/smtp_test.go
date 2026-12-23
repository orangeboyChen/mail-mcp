package smtpmail

import (
	"net/smtp"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/qqmail-mcp/internal/mail"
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
