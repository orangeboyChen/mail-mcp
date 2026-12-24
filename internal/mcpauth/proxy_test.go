package mcpauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

func TestOAuthProxyAuthentication(t *testing.T) {
	g := NewWithT(t)
	const token = "synthetic-grant-status-token-000001"
	const bearer = "synthetic-static-bearer-token-000001"
	const user = "oidc%3Aowner%2F123"
	var status atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			return
		}
		var q map[string]string
		if json.NewDecoder(r.Body).Decode(&q) != nil || q["grant_id"] != "grant_1" {
			w.WriteHeader(400)
			return
		}
		switch status.Load() {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{"active": false})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{"active": true, "principal": "other", "expires_at": time.Now().Add(time.Hour)})
		case 3:
			http.Error(w, "unavailable", 503)
		case 4:
			http.Redirect(w, r, "/elsewhere", 307)
		case 5:
			_ = json.NewEncoder(w).Encode(map[string]any{"active": true, "principal": user, "expires_at": time.Now().Add(-time.Hour)})
		case 6:
			_, _ = w.Write([]byte(strings.Repeat("a", 4098)))
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"active": true, "principal": user, "expires_at": time.Now().Add(time.Hour)})
		}
	}))
	defer server.Close()
	direct := Auth(func(_ context.Context, id Identity) (bool, error) { return id.Grant == DirectGrant(bearer), nil })
	proxy := NewProxy(server.URL+"/_sidecar/grant-status", token, direct, DirectGrant(bearer))
	var identity Identity
	h := proxy.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity = From(r.Context())
		g.Expect(r.Header.Get(PrincipalHeader)).To(BeEmpty())
		g.Expect(r.Header.Get(GrantHeader)).To(BeEmpty())
		w.WriteHeader(204)
	}))
	for _, tc := range []struct {
		name, remote, principal, grant, authorization string
		mode                                          int32
		want                                          int
	}{
		{"valid", "127.0.0.1:123", user, "grant_1", "", 0, 204},
		{"revoked", "127.0.0.1:123", user, "grant_1", "", 1, 401},
		{"mismatched principal", "127.0.0.1:123", user, "grant_1", "", 2, 401},
		{"gateway outage", "127.0.0.1:123", user, "grant_1", "", 3, 503},
		{"redirect", "127.0.0.1:123", user, "grant_1", "", 4, 503},
		{"expired", "127.0.0.1:123", user, "grant_1", "", 5, 401},
		{"huge response", "127.0.0.1:123", user, "grant_1", "", 6, 503},
		{"remote spoof", "10.42.1.1:123", user, "grant_1", "", 0, 401},
		{"malformed grant", "127.0.0.1:123", user, "bad grant", "", 0, 401},
		{"no principal", "127.0.0.1:123", "", "grant_1", "", 0, 401},
		{"bad principal", "127.0.0.1:123", "two users", "grant_1", "", 0, 401},
		{"mixed credentials", "127.0.0.1:123", user, "grant_1", "Bearer " + bearer, 0, 401},
		{"static", "127.0.0.1:123", "static", "", "", 0, 204},
		{"direct", "10.0.0.1:123", "", "", "Bearer " + bearer, 0, 204},
		{"anonymous", "127.0.0.1:123", "", "", "", 0, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := NewWithT(t)
			status.Store(tc.mode)
			r := httptest.NewRequest("POST", "/mcp", nil)
			r.RemoteAddr = tc.remote
			for k, v := range map[string]string{PrincipalHeader: tc.principal, GrantHeader: tc.grant, "Authorization": tc.authorization} {
				if v != "" {
					r.Header.Set(k, v)
				}
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			g.Expect(w.Code).To(Equal(tc.want))
			if tc.name == "valid" {
				g.Expect(identity).To(Equal(Identity{proxyPrefix + user, proxyPrefix + "grant_1"}))
				g.Expect(AccessPrincipal(identity.Principal)).To(Equal(DirectPrincipal))
				g.Expect(IsProxyGrant(identity)).To(BeTrue())
			} else if tc.want == 204 {
				g.Expect(identity).To(Equal(Identity{DirectPrincipal, DirectGrant(bearer)}))
			}
		})
	}
	active, err := proxy.Active(t.Context(), Identity{DirectPrincipal, DirectGrant(bearer)})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(active).To(BeFalse())
	g.Expect(AccessPrincipal("other")).To(Equal("other"))
	server.Close()
	active, err = proxy.Active(t.Context(), Identity{proxyPrefix + user, proxyPrefix + "grant_1"})
	g.Expect(err).To(HaveOccurred())
	g.Expect(active).To(BeFalse())
}
