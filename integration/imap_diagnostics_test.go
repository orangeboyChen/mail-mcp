package integration_test

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/imapmail"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
)

func TestQQFolderListingIdentifiesClientAndClassifiesLoginRejection(t *testing.T) {
	t.Run("legacy login", func(t *testing.T) {
		testPasswordAuthentication(t, mail.ProviderQQ, "IMAP4rev1 ID", "LOGIN")
	})
	t.Run("plain authentication", func(t *testing.T) {
		testPasswordAuthentication(t, mail.ProviderQQ, "IMAP4rev1 ID AUTH=PLAIN AUTH=LOGIN", "AUTHENTICATE PLAIN")
	})
	t.Run("plain authentication with initial response", func(t *testing.T) {
		testPasswordAuthentication(t, mail.ProviderQQ, "IMAP4rev1 ID AUTH=PLAIN SASL-IR", "AUTHENTICATE PLAIN")
	})
}

func TestAliyunAndNetEaseIMAPAuthentication(t *testing.T) {
	t.Run(mail.ProviderQiye, func(t *testing.T) {
		testPasswordAuthentication(t, mail.ProviderQiye, "IMAP4rev1 ID IDLE SASL-IR AUTH=XOAUTH2", "LOGIN")
	})
	for _, provider := range []string{mail.Provider163, mail.Provider126} {
		t.Run(provider, func(t *testing.T) {
			testPasswordAuthentication(t, provider, "IMAP4rev1 ID SASL-IR AUTH=XOAUTH2", "LOGIN")
		})
	}
}

func testPasswordAuthentication(t *testing.T, provider, caps, method string) {
	t.Helper()
	g := NewWithT(t)
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	cert := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	g.Expect(err).NotTo(HaveOccurred())
	var identified atomic.Int64
	var sessions, attempts atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			sessions.Add(1)
			runPasswordFixture(conn, provider, caps, &identified, &attempts)
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-done })

	adapter := imapmail.New(3*time.Second, time.Second, 1<<20, 1<<16, 1, 1)
	adapter.TLS = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	defer adapter.Close()
	account := mail.Account{ID: "fixture", Provider: provider, IMAP: listener.Addr().String(),
		User: "fixture", Password: "synthetic-authorization-code"}
	folders, err := adapter.Folders(t.Context(), account)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(folders).To(ContainElement(HaveField("Name", "INBOX")))

	account.Password = "synthetic-rejected-code"
	_, err = adapter.Folders(t.Context(), account)
	var failure *imapmail.Failure
	g.Expect(err).To(MatchError(ContainSubstring("authentication_rejected")))
	g.Expect(err).To(BeAssignableToTypeOf(failure))
	failure = err.(*imapmail.Failure)
	g.Expect(failure.Phase).To(Equal("authenticate"))
	g.Expect(failure.AuthMethod).To(Equal(method))
	g.Expect(failure.Code).To(Equal(imap.ResponseCodeAuthenticationFailed))
	g.Expect(err.Error()).NotTo(ContainSubstring("provider echoed raw text"))
	g.Expect(identified.Load()).To(Equal(int64(2)))
	g.Expect(attempts.Load()).To(Equal(int64(2)))
	g.Expect(sessions.Load()).To(Equal(int64(2)))
}

func runPasswordFixture(conn net.Conn, provider, caps string, identified, attempts *atomic.Int64) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	if provider == mail.ProviderQQ {
		_, _ = fmt.Fprintf(conn, "* OK [CAPABILITY %s] fixture ready\r\n", caps)
	} else {
		_, _ = fmt.Fprint(conn, "* OK fixture ready\r\n")
	}
	identifiedSession := false
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			return
		}
		tag := fields[0]
		switch fields[1] {
		case "CAPABILITY":
			_, _ = fmt.Fprintf(conn, "* CAPABILITY %s\r\n%s OK CAPABILITY\r\n", caps, tag)
		case "ID":
			identifiedSession = strings.Join(fields[2:], " ") == `("name" "Mail MCP")`
			if identifiedSession {
				identified.Add(1)
			}
			switch provider {
			case mail.ProviderQiye:
				_, _ = fmt.Fprint(conn, `* ID ("name" "AliyunImap" "vendor" "Aliyun, Inc." "url" "http://www.aliyun.com")`+"\r\n")
			case mail.Provider163, mail.Provider126:
				_, _ = fmt.Fprint(conn, `* ID ("name" "Coremail Imap" "vendor" "Mailtech" "TransID" "synthetic")`+"\r\n")
			default:
				_, _ = fmt.Fprint(conn, "* ID NIL\r\n")
			}
			_, _ = fmt.Fprintf(conn, "%s OK ID\r\n", tag)
		case "LOGIN", "AUTHENTICATE":
			attempts.Add(1)
			if identifiedSession && passwordFixtureCredentials(conn, scanner, caps, fields) {
				_, _ = fmt.Fprintf(conn, "%s OK authenticated\r\n", tag)
			} else {
				_, _ = fmt.Fprintf(conn, "%s NO [AUTHENTICATIONFAILED] provider echoed raw text\r\n", tag)
			}
		case "LIST":
			_, _ = fmt.Fprintf(conn, "* LIST () \"/\" INBOX\r\n%s OK LIST\r\n", tag)
		default:
			_, _ = fmt.Fprintf(conn, "%s BAD unexpected command\r\n", tag)
		}
	}
}

func passwordFixtureCredentials(conn net.Conn, scanner *bufio.Scanner, caps string, fields []string) bool {
	if !strings.Contains(caps, "AUTH=PLAIN") {
		return len(fields) == 4 && fields[1] == "LOGIN" &&
			fields[2] == `"fixture"` && fields[3] == `"synthetic-authorization-code"`
	}
	if len(fields) < 3 || fields[1] != "AUTHENTICATE" || fields[2] != "PLAIN" {
		return false
	}
	expected := base64.StdEncoding.EncodeToString([]byte("\x00fixture\x00synthetic-authorization-code"))
	if strings.Contains(caps, "SASL-IR") {
		return len(fields) == 4 && fields[3] == expected
	}
	_, _ = fmt.Fprint(conn, "+ \r\n")
	return len(fields) == 3 && scanner.Scan() && scanner.Text() == expected
}

type legacyFolderList struct {
	imapserver.Session
	extendedAttempts *atomic.Int64
}

func (s legacyFolderList) List(w *imapserver.ListWriter, ref string, patterns []string, options *imap.ListOptions) error {
	if options != nil && options.ReturnSpecialUse {
		s.extendedAttempts.Add(1)
		return &imap.Error{Type: imap.StatusResponseTypeBad, Text: "extended LIST rejected by fixture"}
	}
	return s.Session.List(w, ref, patterns, options)
}

func TestFolderSyncFallsBackToPlainList(t *testing.T) {
	g := NewWithT(t)
	var extendedAttempts atomic.Int64
	adapter, account, _ := mockIMAP(t, imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapListExtended: {}, imap.CapSpecialUse: {}}, func(session imapserver.Session) imapserver.Session {
		return legacyFolderList{Session: session, extendedAttempts: &extendedAttempts}
	})
	folders, err := adapter.Folders(t.Context(), account)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(folders).To(ContainElement(HaveField("Name", "中文")))
	g.Expect(extendedAttempts.Load()).To(Equal(int64(1)))
	_, err = adapter.JunkFolder(t.Context(), account, "中文")
	g.Expect(err).To(MatchError(ContainSubstring("server_rejected")))
}
