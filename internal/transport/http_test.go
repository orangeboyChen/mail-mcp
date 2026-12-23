package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/mail-mcp/internal/app"
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
)

type eventError struct{}

func (eventError) Available(context.Context, mcpauth.Identity) bool { return false }
func (eventError) Request(context.Context, mcpauth.Identity, string, json.RawMessage) (any, *events.RPCError) {
	return nil, &events.RPCError{Code: -32015, Message: "Verification failed", Data: map[string]any{"reason": "dns_error"}}
}
func TestMCPTransportValidationAndLogs(t *testing.T) {
	g := NewWithT(t)
	var b bytes.Buffer
	log := slog.New(slog.NewTextHandler(&b, nil))
	bearer := strings.Repeat("test", 8)
	base := mcpauth.Auth(func(_ context.Context, id mcpauth.Identity) (bool, error) {
		return id.Grant == mcpauth.DirectGrant(bearer), nil
	})
	server := Server(&app.Service{})
	handler := HTTP(server, nil, base, log)
	for _, tt := range []struct {
		name, method, body, content, origin, mcpMethod string
		status                                         int
		fragment                                       string
	}{
		{"get", "GET", "", "", "", "", 405, ""},
		{"bad JSON", "POST", "not json", "application/json", "", "", 400, ""},
		{"bad origin", "POST", `{}`, "application/json", "https://other.invalid", "", 403, "Origin"},
		{"too big", "POST", strings.Repeat("a", (1<<20)+1), "application/json", "", "", 400, "oversized"},
		{"bad content", "POST", `{"jsonrpc":"2.0","id":1,"method":"events/list"}`, "text/plain", "", "", 415, "application/json"},
		{"wrong method header", "POST", `{"jsonrpc":"2.0","id":1,"method":"events/list"}`, "application/json", "", "tools/list", 400, "does not match"},
		{"disabled catalog", "POST", `{"jsonrpc":"2.0","id":1,"method":"events/list"}`, "application/json", "", "", 200, "Events are disabled"},
		{"invalid initialize", "POST", `{"jsonrpc":"2.0","id":"a","method":"initialize","params":[]}`, "application/json", "", "", 200, "error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(tt.method, "/mcp", strings.NewReader(tt.body))
			r.RemoteAddr = "127.0.0.1:1"
			r.Header.Set("Authorization", "Bearer "+bearer)
			r.Header.Set("Accept", "application/json, text/event-stream")
			if tt.content != "" {
				r.Header.Set("Content-Type", tt.content)
			}
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.mcpMethod != "" {
				r.Header.Set("Mcp-Method", tt.mcpMethod)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			g.Expect(w.Code).To(Equal(tt.status), w.Body.String())
			g.Expect(w.Body.String()).To(ContainSubstring(tt.fragment))
		})
	}
	handler = HTTP(server, eventError{}, base, log)
	data := `{"jsonrpc":"2.0","id":1,"method":"events/subscribe","params":{"delivery":{"url":"https://private.example/a","secret":"whsec_fixture"}}}`
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(data))
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Authorization", "Bearer "+bearer)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	g.Expect(w.Body.String()).To(ContainSubstring("dns_error"))
	g.Expect(b.String()).To(ContainSubstring("rpc_code=-32015"))
	g.Expect(b.String()).To(ContainSubstring("request_id="))
	g.Expect(b.String()).NotTo(ContainSubstring("whsec_fixture"))
	g.Expect(b.String()).NotTo(ContainSubstring("private.example"))
	g.Expect(mcpauth.RequestID(context.Background())).To(BeEmpty())
}
