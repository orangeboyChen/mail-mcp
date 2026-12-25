package mcpauth

import (
	"context"
	"net/http"
	"strings"
)

func AccessPrincipal(principal string) string {
	if strings.HasPrefix(principal, "oauth:") || strings.HasPrefix(principal, "sidecar:") {
		return DirectPrincipal
	}
	return principal
}

func IsOAuthGrant(id Identity) bool {
	return strings.HasPrefix(id.Grant, "oauth:") || IsSidecarGrant(id)
}

func IsSidecarGrant(id Identity) bool { return strings.HasPrefix(id.Grant, "sidecar:") }

type Native struct {
	Direct      Auth
	Verify      func(context.Context, string) (Identity, error)
	MetadataURL string
}

func (n Native) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var id Identity
		var err error
		if values := r.Header.Values("Authorization"); len(values) == 1 {
			scheme, token, _ := strings.Cut(values[0], " ")
			if strings.EqualFold(scheme, "Bearer") && token != "" && len(token) <= 512 {
				direct := Identity{DirectPrincipal, DirectGrant(token)}
				var active bool
				active, err = n.Direct(r.Context(), direct)
				if err == nil && active {
					id = direct
				} else if err == nil && n.Verify != nil {
					id, err = n.Verify(r.Context(), token)
				}
			}
		}
		if err != nil {
			http.Error(w, "Authentication unavailable", http.StatusServiceUnavailable)
			return
		}
		if id.Principal == "" || id.Grant == "" {
			challenge := "Bearer"
			if n.MetadataURL != "" {
				challenge += ` resource_metadata="` + n.MetadataURL + `"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}
		r.Header.Del("Authorization")
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
}
