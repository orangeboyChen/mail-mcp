package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"unicode"
)

const (
	KeyHeader       = "X-Mail-Mcp-Gateway"
	PrincipalHeader = "X-Mail-Mcp-Principal"
	GrantHeader     = "X-Mail-Mcp-Grant"
)

type Identity struct{ Principal, Grant string }
type contextKey struct{}
type requestKey struct{}

func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, contextKey{}, id)
}
func From(ctx context.Context) Identity {
	id, _ := ctx.Value(contextKey{}).(Identity)
	return id
}

func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestKey{}, id)
}

func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestKey{}).(string)
	return id
}

type Grants interface {
	Active(context.Context, Identity) (bool, error)
}

type Auth struct {
	Bearer, GatewayKey, DirectPrincipal string
	Grants                              Grants
}

func CredentialEqual(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

func (a Auth) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := a.authenticate(r)
		if err != nil {
			http.Error(w, "Authentication service unavailable", http.StatusServiceUnavailable)
			return
		}
		if id.Principal == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		for _, header := range []string{KeyHeader, PrincipalHeader, GrantHeader, "Authorization"} {
			r.Header.Del(header)
		}
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
}

func (a Auth) authenticate(r *http.Request) (Identity, error) {
	if keys := r.Header.Values(KeyHeader); len(keys) > 0 {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if len(keys) != 1 || a.GatewayKey == "" || !net.ParseIP(host).IsLoopback() || !CredentialEqual(keys[0], a.GatewayKey) {
			return Identity{}, nil
		}
		p, g := r.Header.Values(PrincipalHeader), r.Header.Values(GrantHeader)
		if len(p) != 1 || len(g) != 1 || !safe(p[0]) || !safe(g[0]) || strings.HasPrefix(g[0], "direct:") {
			return Identity{}, nil
		}
		id := Identity{p[0], g[0]}
		if a.Grants == nil {
			return Identity{}, errors.New("missing OAuth grant store")
		}
		ok, err := a.Grants.Active(r.Context(), id)
		if !ok {
			return Identity{}, err
		}
		return id, err
	}
	auth := r.Header.Values("Authorization")
	if a.Bearer != "" && len(auth) == 1 {
		scheme, value, _ := strings.Cut(auth[0], " ")
		if strings.EqualFold(scheme, "Bearer") && len(value) <= 512 && CredentialEqual(value, a.Bearer) {
			return Identity{a.DirectPrincipal, DirectGrant(a.Bearer)}, nil
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if a.GatewayKey == "" && a.Bearer == "" && net.ParseIP(host).IsLoopback() {
		return Identity{a.DirectPrincipal, ""}, nil
	}
	return Identity{}, nil
}

func DirectGrant(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return "direct:" + hex.EncodeToString(sum[:])
}

func safe(s string) bool {
	return s != "" && len(s) <= 255 && !strings.ContainsFunc(s, unicode.IsControl)
}
