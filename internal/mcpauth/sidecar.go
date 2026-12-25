package mcpauth

import (
	"context"
	"net/http"
	"strings"

	"github.com/orangeboyChen/mail-mcp/internal/mcpsidecar"
)

type Sidecar struct {
	Config mcpsidecar.Config
	Status mcpsidecar.Status
	Direct Auth
}

func (s Sidecar) Wrap(next http.Handler) http.Handler {
	direct := s.Direct.Wrap(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		grant := s.Config.Grant(r)
		for name := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "mcp-auth-") {
				r.Header.Del(name)
			}
		}
		if grant == "" {
			direct.ServeHTTP(w, r)
			return
		}
		id := Identity{Principal: s.Status.Owner(), Grant: "sidecar:" + grant}
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
}

func (s Sidecar) Active(ctx context.Context, id Identity) (bool, error) {
	grant, ok := strings.CutPrefix(id.Grant, "sidecar:")
	if !ok || id.Principal != s.Status.Owner() {
		return false, nil
	}
	return s.Status.Active(ctx, grant)
}
