package mcpauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
)

func TestBearerAuthentication(t *testing.T) {
	token := strings.Repeat("secret", 8)
	for _, tt := range []struct {
		title, remote, configured string
		header                    []string
		status                    int
	}{
		{"remote bearer", "10.0.0.2:1", token, []string{"bearer " + token}, 200},
		{"IPv4 loopback", "127.0.0.1:80", "", nil, 401},
		{"IPv6 loopback", "[::1]:80", "", []string{"Bearer "}, 401},
		{"missing", "127.0.0.1:80", token, nil, 401},
		{"wrong", "127.0.0.1:80", token, []string{"Bearer other"}, 401},
		{"ambiguous", "127.0.0.1:80", token, []string{"Bearer " + token, "Bearer other"}, 401},
	} {
		t.Run(tt.title, func(t *testing.T) {
			g := NewWithT(t)
			handler := (Auth(func(_ context.Context, id Identity) (bool, error) {
				return id.Grant == DirectGrant(tt.configured), nil
			})).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				g.Expect(r.Header.Get("Authorization")).To(BeEmpty())
				g.Expect(From(r.Context())).To(Equal(Identity{DirectPrincipal, DirectGrant(token)}))
				w.WriteHeader(200)
			}))
			r := httptest.NewRequest("POST", "/mcp", nil)
			r.RemoteAddr = tt.remote
			for _, value := range tt.header {
				r.Header.Add("Authorization", value)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			g.Expect(w.Code).To(Equal(tt.status))
			if tt.status == 401 {
				g.Expect(w.Header().Get("WWW-Authenticate")).To(Equal("Bearer"))
			}
		})
	}
	g := NewWithT(t)
	g.Expect(DirectGrant("")).To(BeEmpty())
	g.Expect(From(context.Background())).To(Equal(Identity{}))
}
