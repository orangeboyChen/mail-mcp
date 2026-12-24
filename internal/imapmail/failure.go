package imapmail

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"

	"github.com/emersion/go-imap/v2"
	"github.com/orangeboyChen/mail-mcp/internal/mail"
)

// Failure exposes protocol stages and safe error categories without retaining server text.
type Failure struct {
	Phase, Reason string
	AuthMethod    string
	Status        imap.StatusResponseType
	Code          imap.ResponseCode
}

func (f *Failure) Error() string { return "IMAP " + f.Phase + " failed (" + f.Reason + ")" }
func (f *Failure) Unwrap() error { return mail.ErrUnavailable }

func failed(ctx context.Context, phase string, err error) *Failure {
	failure := &Failure{Phase: phase, Reason: "connection_error"}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	var dns *net.DNSError
	var certificate *tls.CertificateVerificationError
	var network net.Error
	var rejected *imap.Error
	switch {
	case errors.Is(err, context.Canceled):
		failure.Reason = "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network) && network.Timeout():
		failure.Reason = "timeout"
	case errors.As(err, &dns):
		failure.Reason = "dns_lookup_failed"
	case errors.As(err, &certificate):
		failure.Reason = "certificate_verification_failed"
	case errors.As(err, &rejected):
		failure.Reason = "server_rejected"
		switch rejected.Type {
		case imap.StatusResponseTypeNo, imap.StatusResponseTypeBad, imap.StatusResponseTypeBye:
			failure.Status = rejected.Type
		}
		switch rejected.Code {
		case imap.ResponseCodeAuthenticationFailed, imap.ResponseCodeAuthorizationFailed, imap.ResponseCodeNoPerm,
			imap.ResponseCodeUnavailable, imap.ResponseCodePrivacyRequired, imap.ResponseCodeLimit, imap.ResponseCodeServerBug:
			failure.Code = rejected.Code
		}
		if phase == "authenticate" || failure.Code == imap.ResponseCodeAuthenticationFailed ||
			failure.Code == imap.ResponseCodeAuthorizationFailed {
			failure.Reason = "authentication_rejected"
		}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed):
		failure.Reason = "connection_closed"
	}
	return failure
}

func commandRejected(err error) bool {
	var rejected *imap.Error
	return errors.As(err, &rejected) && (rejected.Type == imap.StatusResponseTypeNo || rejected.Type == imap.StatusResponseTypeBad)
}
