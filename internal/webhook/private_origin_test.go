package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/callbackorigin"
)

func TestTrustedLANCallbackDial(t *testing.T) {
	g := NewWithT(t)
	origins, err := callbackorigin.Parse("https://agent.example:54443")
	g.Expect(err).NotTo(HaveOccurred())
	var answers []netip.Addr
	var targets []string
	lookup := func(context.Context, string, string) ([]netip.Addr, error) { return answers, nil }
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		targets = append(targets, addr)
		return nil, nil
	}
	for _, raw := range []string{"10.23.45.67", "172.16.5.4", "192.168.5.4", "fd00::42"} {
		answers = []netip.Addr{netip.MustParseAddr(raw)}
		targets = nil
		_, err = Policy(nil).DialerForOrigins(lookup, dial, origins)(t.Context(), "tcp", "agent.example:54443")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(targets).To(Equal([]string{net.JoinHostPort(raw, "54443")}))
		targets = nil
		_, err = Policy(nil).Dialer(lookup, dial)(t.Context(), "tcp", "agent.example:443")
		g.Expect(err).To(MatchError(ContainSubstring("address_blocked")))
		g.Expect(targets).To(BeEmpty())
	}
	for _, raw := range []string{"127.0.0.1", "::1", "169.254.169.254", "100.100.100.200", "fe80::1", "192.0.2.1", "::ffff:127.0.0.1"} {
		answers = []netip.Addr{netip.MustParseAddr(raw)}
		_, err = Policy(nil).DialerForOrigins(lookup, dial, origins)(t.Context(), "tcp", "agent.example:54443")
		g.Expect(err).To(MatchError(ContainSubstring("address_blocked")))
		g.Expect(targets).To(BeEmpty())
	}
	answers = []netip.Addr{netip.MustParseAddr("10.23.45.67")}
	for _, address := range []string{"other.example:54443", "agent.example:443"} {
		_, err = Policy(nil).DialerForOrigins(lookup, dial, origins)(t.Context(), "tcp", address)
		g.Expect(err).To(MatchError(ContainSubstring("origin_blocked")))
		g.Expect(targets).To(BeEmpty())
	}
}

func TestTrustedLANSignedChallenge(t *testing.T) {
	g := NewWithT(t)

	secret := []byte("synthetic-private-receiver-secret")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, secret)
		_, _ = io.WriteString(mac, r.Header.Get("Webhook-Id")+"."+r.Header.Get("Webhook-Timestamp")+".")
		_, _ = mac.Write(raw)
		if r.TLS.ServerName != "example.com" || r.Header.Get("Webhook-Signature") != "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct{ Challenge string }
		_ = json.Unmarshal(raw, &body)
		_ = json.NewEncoder(w).Encode(map[string]string{"challenge": body.Challenge})
	}))
	defer srv.Close()
	origins, err := callbackorigin.Parse("https://example.com:54443")
	g.Expect(err).NotTo(HaveOccurred())
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.23.45.67")}, nil
	}
	connect := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "10.23.45.67:54443" {
			t.Errorf("unexpected dial target %s", address)
		}
		return new(net.Dialer).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	client := NewForOrigins(nil, time.Second, srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone(), origins)
	client.Transport.(*http.Transport).DialContext = Policy(nil).DialerForOrigins(lookup, connect, origins)
	out := Post(t.Context(), client, "https://example.com:54443/inbound", "synthetic-sub", "message", [][]byte{secret}, []byte(`{"type":"verification","challenge":"synthetic-challenge"}`), "synthetic-challenge")
	g.Expect(out.Reason).To(Equal("success"))
}
