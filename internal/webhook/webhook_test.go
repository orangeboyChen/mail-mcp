package webhook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

func TestPinnedPolicy(t *testing.T) {
	g := NewWithT(t)
	policy, err := ParsePolicy(" 198.18.0.0/15 , 2001:db8::/32, ::ffff:10.25.0.0/112 ")
	g.Expect(err).NotTo(HaveOccurred())
	for _, test := range []struct {
		ip          string
		dflt, extra bool
	}{
		{"198.18.2.5", false, true}, {"10.25.2.1", false, true}, {"::ffff:10.25.2.1", false, true}, {"2001:db8::1", false, true},
		{"10.1.2.3", false, false}, {"127.0.0.1", false, false}, {"169.254.169.254", false, false}, {"100.64.0.1", false, false},
		{"::1", false, false}, {"fc00::1", false, false}, {"2002::1", false, false}, {"2001:4860::8888", true, true}, {"8.8.8.8", true, true},
	} {
		ip := netip.MustParseAddr(test.ip)
		g.Expect(Policy(nil).Allowed(ip)).To(Equal(test.dflt), test.ip)
		g.Expect(policy.Allowed(ip)).To(Equal(test.extra), test.ip)
	}
	for _, bad := range []string{"banana", "10.0.0.0/8,", "2001:db8::/129", "::ffff:10.0.0.0/80"} {
		_, err = ParsePolicy(bad)
		g.Expect(err).To(HaveOccurred())
	}
	ips := []netip.Addr{netip.MustParseAddr("198.18.2.5")}
	var called string
	lookup := func(context.Context, string, string) ([]netip.Addr, error) { return ips, nil }
	dial := func(_ context.Context, _, address string) (net.Conn, error) {
		called = address
		return nil, errors.New("synthetic refusal")
	}
	_, err = Policy(nil).Dialer(lookup, dial)(t.Context(), "tcp", "callback.invalid:443")
	g.Expect(err).To(MatchError(ContainSubstring("address_blocked")))
	g.Expect(called).To(BeEmpty())
	_, err = policy.Dialer(lookup, dial)(t.Context(), "tcp", "callback.invalid:443")
	g.Expect(err).To(MatchError(ContainSubstring("connect_error")))
	g.Expect(called).To(Equal("198.18.2.5:443"))
	ips = append(ips, netip.MustParseAddr("192.168.2.1"))
	called = ""
	_, err = policy.Dialer(lookup, dial)(t.Context(), "tcp", "callback.invalid:443")
	g.Expect(err).To(MatchError(ContainSubstring("address_blocked")))
	g.Expect(called).To(BeEmpty())
	ips = nil
	_, err = policy.Dialer(lookup, dial)(t.Context(), "tcp", "callback.invalid:443")
	g.Expect(err).To(MatchError(ContainSubstring("dns_empty")))
	_, err = policy.Dialer(func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "fail", Name: "private.invalid"}
	}, dial)(t.Context(), "tcp", "callback.invalid:443")
	g.Expect(err).To(MatchError(ContainSubstring("dns_error")))
	g.Expect(err.Error()).NotTo(ContainSubstring("private.invalid"))
	_, err = policy.Dialer(lookup, dial)(t.Context(), "tcp", "invalid")
	g.Expect(err).To(MatchError(ContainSubstring("invalid_address")))
}

func TestCallbackTLSVerificationAndTerminalResponses(t *testing.T) {
	g := NewWithT(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/none", 302)
		case "/challenge":
			_, _ = io.WriteString(w, `{"challenge":"correct"}`)
		case "/empty":
			_, _ = io.WriteString(w, `{}`)
		case "/wrong":
			_, _ = io.WriteString(w, `{"challenge":"wrong"}`)
		case "/oversize":
			_, _ = io.WriteString(w, strings.Repeat("a", 4097))
		case "/invalid":
			_, _ = io.WriteString(w, "hello")
		case "/gone":
			w.WriteHeader(410)
		case "/slow":
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	policy, _ := ParsePolicy("127.0.0.1/32")
	client := New(policy, 100*time.Millisecond, &tls.Config{RootCAs: roots})
	secret := sha256.Sum256([]byte("test"))
	keys := [][]byte{secret[:]}
	for _, test := range []struct {
		path, challenge, reason string
		status                  int
	}{
		{"/challenge", "correct", "success", 200}, {"/empty", "correct", "challenge_failed", 200},
		{"/wrong", "correct", "challenge_failed", 200}, {"/oversize", "correct", "challenge_failed", 200},
		{"/invalid", "correct", "challenge_failed", 200}, {"/redirect", "", "redirect", 302},
		{"/gone", "", "http_error", 410}, {"/slow", "", "timeout", 0},
	} {
		out := Post(t.Context(), client, server.URL+test.path, "sub_x", "msg_y", keys, []byte("{}"), test.challenge)
		g.Expect(out.Reason).To(Equal(test.reason), test.path)
		g.Expect(out.Status).To(Equal(test.status), test.path)
	}
	out := Post(t.Context(), New(policy, time.Second, nil), server.URL, "sub_x", "msg_y", keys, nil, "")
	g.Expect(out.Reason).To(Equal("tls_error"))
	g.Expect(Post(t.Context(), client, server.URL, "sub_x", "msg_y", keys, bytes.Repeat([]byte{'x'}, Limit+1), "").Status).To(Equal(413))
	g.Expect(Post(t.Context(), client, ":", "sub_x", "msg_y", keys, nil, "").Reason).To(Equal("invalid_url"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	g.Expect(Post(ctx, client, server.URL, "sub_x", "msg_y", keys, nil, "").Reason).To(Equal("canceled"))
}

func TestURLAndSecret(t *testing.T) {
	g := NewWithT(t)
	for _, bad := range []string{"http://host/", "//host/", "https://user:pass@host/", "https://host/#", "https://", "https://[fe80::1%25lo0]/", "https://%", "https:" + strings.Repeat("a", 2048)} {
		_, err := URL(bad)
		g.Expect(err).To(HaveOccurred(), bad)
	}
	for _, pair := range [][2]string{{"https://HOST:443", "https://host/"}, {"https://HOST:9443/p?k=v", "https://host:9443/p?k=v"}, {"https://[2001:db8::1]", "https://[2001:db8::1]/"}} {
		actual, err := URL(pair[0])
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(actual).To(Equal(pair[1]))
	}
	for _, n := range []int{0, 23, 24, 64, 65} {
		token := "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, n))
		key, err := Secret(token)
		if n >= 24 && n <= 64 {
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(key).To(HaveLen(n))
		} else {
			g.Expect(err).To(HaveOccurred(), fmt.Sprint(n))
		}
	}
	_, err := Secret(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	g.Expect(err).To(HaveOccurred())
}

func TestBoundedTransportDiagnostics(t *testing.T) {
	g := NewWithT(t)
	for _, tt := range []struct {
		err    error
		reason string
	}{
		{x509.HostnameError{Host: "private.callback.invalid", Certificate: &x509.Certificate{}}, "tls_error"},
		{tls.RecordHeaderError{Msg: "HTTP response"}, "tls_error"},
		{context.Canceled, "canceled"}, {errors.New("opaque network failure"), "network_error"},
	} {
		o := classify(tt.err)
		g.Expect(o.Reason).To(Equal(tt.reason))
		g.Expect(o.Detail).NotTo(ContainSubstring("private.callback.invalid"))
	}
	for _, style := range []string{"lookup", "connect"} {
		address := netip.MustParseAddr("8.8.8.8")
		lookup := func(context.Context, string, string) ([]netip.Addr, error) {
			if style == "lookup" {
				return nil, context.DeadlineExceeded
			}
			return []netip.Addr{address}, nil
		}
		_, err := Policy(nil).Dialer(lookup, func(context.Context, string, string) (net.Conn, error) {
			return nil, context.DeadlineExceeded
		})(t.Context(), "tcp", "callback.invalid:443")
		g.Expect(err).To(MatchError(ContainSubstring("timeout")))
	}
	g.Expect(&Failure{Reason: "dns_error", Detail: "sanitized"}).To(MatchError("dns_error: sanitized"))
}
