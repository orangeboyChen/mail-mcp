package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/orangeboyChen/mail-mcp/internal/callbackorigin"
)

const Limit = 256 << 10

type Policy []netip.Prefix

func ParsePolicy(raw string) (Policy, error) {
	var out Policy
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	for _, s := range strings.Split(raw, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, errors.New("trusted callback CIDRs contain an invalid prefix")
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, errors.New("invalid mapped IPv4 prefix")
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

var blocked = mustPrefixes("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 2001::/23 2001:db8::/32 2002::/16 3fff::/20")
var globalV6 = netip.MustParsePrefix("2000::/3")

func mustPrefixes(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range strings.Fields(s) {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func (p Policy) Allowed(addr netip.Addr) bool {
	ip := addr.Unmap()
	for _, cidr := range p {
		if cidr.Contains(ip) {
			return true
		}
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (!ip.Is4() && !globalV6.Contains(ip)) {
		return false
	}
	for _, cidr := range blocked {
		if cidr.Contains(ip) {
			return false
		}
	}
	return true
}

type Lookup func(context.Context, string, string) ([]netip.Addr, error)
type Dial func(context.Context, string, string) (net.Conn, error)

type Failure struct{ Reason, Detail string }

func (f *Failure) Error() string { return f.Reason + ": " + f.Detail }

func (p Policy) Dialer(lookup Lookup, dial Dial) Dial {
	return p.DialerForOrigins(lookup, dial, nil)
}

func (p Policy) DialerForOrigins(lookup Lookup, dial Dial, origins callbackorigin.List) Dial {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, &Failure{"invalid_address", "callback address is malformed"}
		}
		if len(origins) != 0 && !origins.MatchesAddress(address) {
			return nil, &Failure{"origin_blocked", "callback origin is not configured"}
		}
		ips, err := lookup(ctx, "ip", host)
		if err != nil {
			if isTimeout(err) {
				return nil, &Failure{"timeout", "DNS resolution timed out"}
			}
			return nil, &Failure{"dns_error", "callback hostname resolution failed"}
		}
		if len(ips) == 0 {
			return nil, &Failure{"dns_empty", "no addresses were returned"}
		}
		for _, ip := range ips {
			if !p.Allowed(ip) && !origins.AllowsLAN(address, ip) {
				return nil, &Failure{"address_blocked", "DNS result is outside callback network policy"}
			}
		}
		var conn net.Conn
		for _, ip := range ips {
			conn, err = dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil {
				return conn, nil
			}
		}
		if isTimeout(err) {
			return nil, &Failure{"timeout", "callback TCP connection timed out"}
		}
		return nil, &Failure{"connect_error", "TCP connection to validated address failed"}
	}
}

func New(p Policy, timeout time.Duration, tlsConfig *tls.Config) *http.Client {
	return NewForOrigins(p, timeout, tlsConfig, nil)
}

func NewForOrigins(p Policy, timeout time.Duration, tlsConfig *tls.Config, origins callbackorigin.List) *http.Client {
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport: &http.Transport{DialContext: p.DialerForOrigins(net.DefaultResolver.LookupNetIP, (&net.Dialer{Timeout: timeout}).DialContext, origins),
			TLSClientConfig: tlsConfig, TLSHandshakeTimeout: timeout, MaxResponseHeaderBytes: 16 << 10, DisableKeepAlives: true},
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func URL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || strings.Contains(raw, "#") || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return "", errors.New("callback must be an absolute HTTPS URL without credentials or fragments")
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, "%") {
		return "", errors.New("callback must not use a scoped address")
	}
	port := u.Port()
	if port == "443" {
		port = ""
	}
	if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

func Secret(s string) ([]byte, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(s, "whsec_"))
	if !strings.HasPrefix(s, "whsec_") || err != nil || len(key) < 24 || len(key) > 64 {
		return nil, errors.New("invalid whsec_ signing key")
	}
	return key, nil
}

type Outcome struct {
	Status         int
	Reason, Detail string
}

func signature(secret []byte, id, ts string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "%s.%s.", id, ts)
	_, _ = mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func Post(ctx context.Context, c *http.Client, target, sub, id string, keys [][]byte, body []byte, challenge string) Outcome {
	if len(body) > Limit {
		return Outcome{413, "payload_too_large", "body exceeds 256 KiB"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return Outcome{0, "invalid_url", "could not construct HTTPS request"}
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	var sigs []string
	for _, key := range keys {
		sigs = append(sigs, signature(key, id, ts, body))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("webhook-id", id)
	req.Header.Set("webhook-timestamp", ts)
	req.Header.Set("webhook-signature", strings.Join(sigs, " "))
	req.Header.Set("X-MCP-Subscription-Id", sub)
	resp, err := c.Do(req)
	if err != nil {
		return classify(err)
	}
	defer resp.Body.Close()
	code := resp.StatusCode
	if code < 200 || code >= 300 {
		if code >= 300 && code < 400 {
			return Outcome{code, "redirect", "callback returned a redirect"}
		}
		return Outcome{code, "http_error", "callback returned HTTP " + strconv.Itoa(code)}
	}
	if challenge != "" {
		var reply struct{ Challenge string }
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
		switch {
		case err != nil && isTimeout(err):
			return Outcome{code, "timeout", "challenge response timed out"}
		case err != nil:
			return Outcome{code, "challenge_failed", "could not read challenge response"}
		case len(raw) > 4096:
			return Outcome{code, "challenge_failed", "challenge response exceeded 4096 bytes"}
		case json.Unmarshal(raw, &reply) != nil:
			return Outcome{code, "challenge_failed", "expected a JSON challenge response"}
		case subtle.ConstantTimeCompare([]byte(reply.Challenge), []byte(challenge)) != 1:
			return Outcome{code, "challenge_failed", "challenge response did not echo the server value"}
		}
	}
	return Outcome{code, "success", ""}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

func classify(err error) Outcome {
	var f *Failure
	var verify *tls.CertificateVerificationError
	var hostname x509.HostnameError
	var record tls.RecordHeaderError
	switch {
	case errors.As(err, &f):
		return Outcome{0, f.Reason, f.Detail}
	case isTimeout(err):
		return Outcome{0, "timeout", "HTTPS request timed out"}
	case errors.As(err, &hostname):
		return Outcome{0, "tls_error", "certificate hostname verification failed"}
	case errors.As(err, &verify):
		return Outcome{0, "tls_error", "certificate chain verification failed"}
	case errors.As(err, &record):
		return Outcome{0, "tls_error", "the endpoint did not negotiate TLS"}
	case errors.Is(err, context.Canceled):
		return Outcome{0, "canceled", "callback request canceled"}
	default:
		return Outcome{0, "network_error", "HTTPS transport failed"}
	}
}
