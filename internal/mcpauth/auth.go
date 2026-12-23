package mcpauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"
)

const DirectPrincipal = "direct"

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

type Auth func(context.Context, Identity) (bool, error)

func CredentialEqual(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

func (a Auth) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Values("Authorization")
		if len(auth) == 1 {
			scheme, value, _ := strings.Cut(auth[0], " ")
			if strings.EqualFold(scheme, "Bearer") && value != "" && len(value) <= 512 {
				id := Identity{DirectPrincipal, DirectGrant(value)}
				active, err := a(r.Context(), id)
				if err != nil {
					http.Error(w, "Authentication unavailable", http.StatusServiceUnavailable)
					return
				}
				if active {
					r.Header.Del("Authorization")
					next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
					return
				}
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "Authentication required", http.StatusUnauthorized)
	})
}

func DirectGrant(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return "direct:" + hex.EncodeToString(sum[:])
}
