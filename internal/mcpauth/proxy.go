package mcpauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	PrincipalHeader = "Mcp-Auth-Principal"
	GrantHeader     = "Mcp-Auth-Grant-Id"
	proxyPrefix     = "oauth:"
)

var opaqueGrant = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

// AccessPrincipal maps OAuth identities to the permissions configured by the
// single-instance administrator. Keep their actual principals and grants for
// subscription ownership, confirmation binding and revocation.
func AccessPrincipal(principal string) string {
	if strings.HasPrefix(principal, proxyPrefix) {
		return DirectPrincipal
	}
	return principal
}

func IsProxyGrant(id Identity) bool {
	return strings.HasPrefix(id.Grant, proxyPrefix)
}

type Proxy struct {
	StatusURL, StatusToken string
	Client                 *http.Client
	Direct                 Auth
	DirectGrant            string
}

func validPrincipal(value string) bool {
	if value == "" || len(value) > 1024 {
		return false
	}
	for _, r := range value {
		if r < 33 || r > 126 {
			return false
		}
	}
	return true
}

// Active checks the authoritative OAuth grant, without caching successful
// responses. A failed check suspends delivery rather than treating an outage
// as revocation. The returned principal is the exact encoded header value.
func (p Proxy) Active(ctx context.Context, id Identity) (bool, error) {
	principal, ok := strings.CutPrefix(id.Principal, proxyPrefix)
	grant, granted := strings.CutPrefix(id.Grant, proxyPrefix)
	if !ok || !granted || !validPrincipal(principal) || !opaqueGrant.MatchString(grant) {
		return false, nil
	}
	payload, _ := json.Marshal(map[string]string{"grant_id": grant})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.StatusURL, bytes.NewReader(payload))
	if err != nil {
		return false, errors.New("grant status unavailable")
	}
	req.Header.Set("Authorization", "Bearer "+p.StatusToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.Client.Do(req)
	if err != nil {
		return false, errors.New("grant status unavailable")
	}
	defer resp.Body.Close()
	var status struct {
		Active    bool      `json:"active"`
		Principal string    `json:"principal"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(body) > 4096 || resp.StatusCode != http.StatusOK || json.Unmarshal(body, &status) != nil {
		return false, errors.New("grant status unavailable")
	}
	return status.Active && CredentialEqual(status.Principal, principal) && status.ExpiresAt.After(time.Now()), nil
}

// Wrap accepts sidecar identities only over the actual Pod loopback
// connection. Direct requests, including traffic from an ingress or another
// Pod, must still authenticate with their own Bearer token.
func (p Proxy) Wrap(next http.Handler) http.Handler {
	direct := p.Direct.Wrap(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principals, grants := r.Header.Values(PrincipalHeader), r.Header.Values(GrantHeader)
		if len(principals) == 0 && len(grants) == 0 {
			direct.ServeHTTP(w, r)
			return
		}
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() || len(principals) != 1 || len(r.Header.Values("Authorization")) != 0 {
			unauthorized(w)
			return
		}
		var id Identity
		var active bool
		var err error
		switch {
		case principals[0] == "static" && len(grants) == 0 && p.DirectGrant != "":
			// The sidecar's optional static credential must equal the instance
			// token. Reuse the direct grant lifecycle for these clients.
			id = Identity{DirectPrincipal, p.DirectGrant}
			active, err = p.Direct(r.Context(), id)
		case len(grants) == 1 && validPrincipal(principals[0]) && opaqueGrant.MatchString(grants[0]):
			id = Identity{proxyPrefix + principals[0], proxyPrefix + grants[0]}
			active, err = p.Active(r.Context(), id)
		}
		if err != nil {
			http.Error(w, "Authentication unavailable", http.StatusServiceUnavailable)
			return
		}
		if !active {
			unauthorized(w)
			return
		}
		r.Header.Del(PrincipalHeader)
		r.Header.Del(GrantHeader)
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "Authentication required", http.StatusUnauthorized)
}

func NewProxy(statusURL, token string, direct Auth, grant string) Proxy {
	return Proxy{
		StatusURL: statusURL, StatusToken: token, Direct: direct, DirectGrant: grant,
		Client: &http.Client{
			Timeout:       3 * time.Second,
			Transport:     &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}
