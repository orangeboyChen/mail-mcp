package mcpauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
)

func TestNativeAuthenticator(t *testing.T) {
	g := NewWithT(t)
	n := Native{
		Direct: func(_ context.Context, id Identity) (bool, error) {
			if id.Grant == DirectGrant("db-error") {
				return false, errors.New("unavailable")
			}
			return id.Grant == DirectGrant("valid-static"), nil
		},
		Verify: func(_ context.Context, token string) (Identity, error) {
			switch token {
			case "valid-oauth":
				return Identity{"oauth:principal", "oauth:grant"}, nil
			case "oauth-error":
				return Identity{}, errors.New("unavailable")
			default:
				return Identity{}, nil
			}
		},
		MetadataURL: "https://mail.example/.well-known/oauth-protected-resource/mcp",
	}
	h := n.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.Expect(r.Header.Get("Authorization")).To(BeEmpty())
		g.Expect(AccessPrincipal(From(r.Context()).Principal)).To(Equal(DirectPrincipal))
		w.WriteHeader(204)
	}))
	for _, tc := range []struct {
		auth []string
		want int
	}{
		{nil, 401}, {[]string{"Bearer wrong"}, 401}, {[]string{"Basic valid-static"}, 401},
		{[]string{"Bearer " + strings.Repeat("a", 513)}, 401}, {[]string{"Bearer valid-static", "Bearer valid-oauth"}, 401},
		{[]string{"Bearer valid-static"}, 204}, {[]string{"Bearer valid-oauth"}, 204},
		{[]string{"Bearer db-error"}, 503}, {[]string{"Bearer oauth-error"}, 503},
	} {
		r := httptest.NewRequest("POST", "/mcp", nil)
		for _, v := range tc.auth {
			r.Header.Add("Authorization", v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		g.Expect(w.Code).To(Equal(tc.want))
		if tc.want == 401 {
			g.Expect(w.Header().Get("WWW-Authenticate")).To(ContainSubstring(n.MetadataURL))
		}
	}
	n.Verify = nil
	n.MetadataURL = ""
	w := httptest.NewRecorder()
	n.Wrap(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest("GET", "/mcp", nil))
	g.Expect(w.Header().Get("WWW-Authenticate")).To(Equal("Bearer"))
}
