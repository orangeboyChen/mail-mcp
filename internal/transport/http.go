package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/orangeboyChen/mail-mcp/internal/events"
	"github.com/orangeboyChen/mail-mcp/internal/mcpauth"
)

type RPCEvents interface {
	Available(context.Context, mcpauth.Identity) bool
	Request(context.Context, mcpauth.Identity, string, json.RawMessage) (any, *events.RPCError)
}

type Authenticator interface {
	Wrap(http.Handler) http.Handler
}

func HTTP(server *mcp.Server, event RPCEvents, auth mcpauth.Auth, log *slog.Logger) http.Handler {
	return HTTPWithAuthenticator(server, event, auth, log)
}

func HTTPWithAuthenticator(server *mcp.Server, event RPCEvents, auth Authenticator, log *slog.Logger) http.Handler {
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	return auth.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		r = r.WithContext(mcpauth.WithRequestID(r.Context(), rand.Text()))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Request-Id", mcpauth.RequestID(r.Context()))
		if r.Method != http.MethodPost {
			sdk.ServeHTTP(w, r)
			return
		}
		if len(r.Header.Values("Origin")) != 0 {
			http.Error(w, "Origin is not allowed", http.StatusForbidden)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, "Invalid or oversized MCP request", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var call struct {
			Version    string `json:"jsonrpc"`
			Method     string `json:"method"`
			ID, Params json.RawMessage
		}
		if json.Unmarshal(raw, &call) != nil || call.Version != "2.0" || !validID(call.ID) {
			sdk.ServeHTTP(w, r)
			return
		}
		id := mcpauth.From(r.Context())
		switch call.Method {
		case "initialize", "server/discover":
			out := capture{status: 200, header: make(http.Header)}
			sdk.ServeHTTP(&out, r)
			body := out.Bytes()
			added, code := false, 0
			var reply map[string]json.RawMessage
			var result, caps map[string]json.RawMessage
			if json.Unmarshal(body, &reply) == nil {
				code = rpcCode(reply)
				if event != nil && event.Available(r.Context(), id) && out.status == 200 && json.Unmarshal(reply["result"], &result) == nil &&
					json.Unmarshal(result["capabilities"], &caps) == nil && caps != nil {
					caps["events"] = json.RawMessage("{}")
					result["capabilities"], _ = json.Marshal(caps)
					if call.Method == "server/discover" {
						result["cacheScope"] = json.RawMessage(`"private"`)
					}
					reply["result"], _ = json.Marshal(result)
					body, _ = json.Marshal(reply)
					out.header.Del("Content-Length")
					added = true
				}
			}
			for k, v := range out.header {
				w.Header()[k] = v
			}
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(out.status)
			_, _ = w.Write(body)
			log.InfoContext(r.Context(), "MCP discovery", "request_id", mcpauth.RequestID(r.Context()), "method", call.Method, "http_status", out.status, "rpc_code", code, "advertised_events", added, "duration", time.Since(start))
		case "events/list", "events/subscribe", "events/unsubscribe":
			content, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if content != "application/json" {
				http.Error(w, "Expected application/json", http.StatusUnsupportedMediaType)
				return
			}
			if method := r.Header.Get("Mcp-Method"); method != "" && method != call.Method {
				http.Error(w, "Mcp-Method does not match request", http.StatusBadRequest)
				return
			}
			var result any
			problem := &events.RPCError{Code: -32601, Message: "Events are disabled"}
			if event != nil {
				result, problem = event.Request(r.Context(), id, call.Method, call.Params)
			}
			out := map[string]any{"jsonrpc": "2.0", "id": call.ID}
			code := 0
			var reason any
			if problem == nil {
				out["result"] = result
			} else {
				out["error"] = problem
				code = problem.Code
				if details, ok := problem.Data.(map[string]any); ok {
					reason = details["reason"]
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
			log.InfoContext(r.Context(), "MCP event request", "request_id", mcpauth.RequestID(r.Context()), "method", call.Method, "rpc_code", code, "reason", reason, "duration", time.Since(start))
		default:
			sdk.ServeHTTP(w, r)
			// Tool names and arguments are client data. Log only the RPC operation.
			if strings.HasPrefix(call.Method, "tools/") {
				log.InfoContext(r.Context(), "MCP tool request", "request_id", mcpauth.RequestID(r.Context()), "operation", "tools", "duration", time.Since(start))
			}
		}
	}))
}

type capture struct {
	bytes.Buffer
	header http.Header
	status int
}

func (c *capture) Header() http.Header    { return c.header }
func (c *capture) WriteHeader(status int) { c.status = status }

func validID(id json.RawMessage) bool {
	if len(id) == 0 {
		return false
	}
	return id[0] == '"' || id[0] == '-' || (id[0] >= '0' && id[0] <= '9')
}

func rpcCode(reply map[string]json.RawMessage) int {
	var e struct{ Code int }
	_ = json.Unmarshal(reply["error"], &e)
	return e.Code
}

func Metrics(ctx context.Context, w io.Writer, s *events.Service) error {
	subs, queue, lag, err := s.Store.QueueStats(ctx)
	if err != nil {
		return err
	}
	for _, metric := range []struct{ name, value string }{
		{"watchers", fmt.Sprint(s.Watchers.Load())}, {"watcher_reconnects_total", fmt.Sprint(s.Reconnects.Load())},
		{"subscriptions", fmt.Sprint(subs)}, {"outbox_pending", fmt.Sprint(queue)}, {"outbox_lag_seconds", fmt.Sprint(lag)},
		{"deliveries_total", fmt.Sprint(s.Delivered.Load())}, {"delivery_retries_total", fmt.Sprint(s.Retried.Load())},
		{"delivery_dropped_total", fmt.Sprint(s.Dropped.Load())},
	} {
		if _, err := fmt.Fprintf(w, "mail_mcp_%s %s\n", metric.name, metric.value); err != nil {
			return err
		}
	}
	return nil
}
