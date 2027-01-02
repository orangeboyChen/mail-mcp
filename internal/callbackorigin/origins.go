// Package callbackorigin parses operator-configured exact HTTPS callback origins.
package callbackorigin

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type List map[string]struct{}

var hostname = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// Parse accepts comma-separated origins. The default HTTPS port is canonicalized.
func Parse(raw string) (List, error) {
	if raw == "" {
		return nil, nil
	}
	out := make(List)
	for item := range strings.SplitSeq(raw, ",") {
		item = strings.TrimSpace(item)
		u, err := url.Parse(item)
		if err != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(item, "#\\") {
			return nil, errors.New("MCP_EVENTS_CALLBACK_ORIGINS requires exact HTTPS origins without paths or queries")
		}
		origin, ok := key(u)
		if !ok {
			return nil, errors.New("MCP_EVENTS_CALLBACK_ORIGINS contains an invalid HTTPS origin")
		}
		if _, exists := out[origin]; exists {
			return nil, errors.New("MCP_EVENTS_CALLBACK_ORIGINS contains a duplicate origin")
		}
		out[origin] = struct{}{}
	}
	return out, nil
}

func (l List) Matches(u *url.URL) bool {
	origin, ok := key(u)
	return ok && l.MatchesAddress(origin)
}

func (l List) MatchesAddress(hostPort string) bool {
	_, ok := l[strings.ToLower(hostPort)]
	return ok
}

func key(u *url.URL) (string, bool) {
	host := strings.ToLower(u.Hostname())
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" || len(host) > 253 || !hostname.MatchString(host) {
		return "", false
	}
	if strings.EqualFold(u.Host, host) {
		return net.JoinHostPort(host, "443"), true
	}
	port := u.Port()
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || port != strconv.Itoa(n) || !strings.EqualFold(u.Host, net.JoinHostPort(host, port)) {
		return "", false
	}
	return net.JoinHostPort(host, port), true
}

// AllowsLAN grants ordinary private-address resolution only to an explicitly
// configured exact HTTPS origin. No legacy or unconfigured address opts in.
func (l List) AllowsLAN(hostPort string, address netip.Addr) bool {
	ip := address.Unmap()
	return l.MatchesAddress(hostPort) && ip.Zone() == "" && ip.IsPrivate() && ip.IsGlobalUnicast()
}
