package gateway

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
)

type grantsFunc func(context.Context, Identity) (bool, error)

func (f grantsFunc) Active(ctx context.Context, id Identity) (bool, error) { return f(ctx, id) }

func TestAuthenticatorBoundary(t *testing.T) {
	g := NewWithT(t)
	bearer, key := strings.Repeat("d", 32), strings.Repeat("g", 32)
	auth := Auth{Bearer: bearer, GatewayKey: key, DirectPrincipal: "direct", Grants: grantsFunc(func(_ context.Context, id Identity) (bool, error) {
		switch id.Grant {
		case "live":
			return id.Principal == "local:owner", nil
		case "dbdown":
			return false, errors.New("private storage error")
		default:
			return false, nil
		}
	})}
	for _, tt := range []struct {
		name, remote, key, principal, grant, bearer string
		code                                        int
		result                                      string
	}{
		{"trusted gateway", "127.0.0.1:1", key, "local:owner", "live", "", 200, "local:owner"},
		{"spoofed gateway", "10.0.0.2:1", key, "local:owner", "live", "", 401, ""},
		{"spoofed secret", "127.0.0.1:1", "wrong", "local:owner", "live", "", 401, ""},
		{"bad identity", "127.0.0.1:1", key, "local:owner", "direct:spoof", "", 401, ""},
		{"missing grant", "127.0.0.1:1", key, "local:owner", "", "", 401, ""},
		{"wrong identity", "127.0.0.1:1", key, "local:other", "live", "", 401, ""},
		{"revoked grant", "127.0.0.1:1", key, "local:owner", "revoked", "", 401, ""},
		{"database down", "127.0.0.1:1", key, "local:owner", "dbdown", "", 503, ""},
		{"direct token", "10.0.0.2:1", "", "spoof", "spoof", "bearer " + bearer, 200, "direct"},
		{"wrong direct token", "127.0.0.1:1", "", "", "", "Bearer " + key, 401, ""},
		{"no token", "127.0.0.1:3", "", "", "", "", 401, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/mcp", nil)
			r.RemoteAddr = tt.remote
			if tt.key != "" {
				r.Header.Set(KeyHeader, tt.key)
			}
			if tt.grant != "" {
				r.Header.Set(GrantHeader, tt.grant)
			}
			if tt.principal != "" {
				r.Header.Set(PrincipalHeader, tt.principal)
			}
			if tt.bearer != "" {
				r.Header.Set("Authorization", tt.bearer)
			}
			rec := httptest.NewRecorder()
			auth.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, h := range []string{KeyHeader, PrincipalHeader, GrantHeader, "Authorization"} {
					g.Expect(r.Header.Get(h)).To(BeEmpty())
				}
				_, _ = w.Write([]byte(From(r.Context()).Principal))
			})).ServeHTTP(rec, r)
			g.Expect(rec.Code).To(Equal(tt.code))
			if tt.result != "" {
				g.Expect(rec.Body.String()).To(Equal(tt.result))
			}
			g.Expect(rec.Body.String()).NotTo(ContainSubstring("private storage error"))
		})
	}
	for _, remote := range []string{"127.0.0.1:80", "[::1]:80"} {
		t.Run("empty credentials "+remote, func(t *testing.T) {
			g := NewWithT(t)
			handler := (Auth{DirectPrincipal: "direct"}).Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("an unauthenticated request reached the MCP handler")
			}))
			r := httptest.NewRequest("POST", "/mcp", nil)
			r.RemoteAddr = remote
			r.Header.Set("Authorization", "Bearer ")
			r.Header.Set(PrincipalHeader, "local:admin")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			g.Expect(w.Code).To(Equal(http.StatusUnauthorized))
			g.Expect(w.Header().Get("WWW-Authenticate")).To(Equal("Bearer"))
		})
	}
	g.Expect(DirectGrant("")).To(BeEmpty())
	g.Expect(From(context.Background())).To(Equal(Identity{}))
}
