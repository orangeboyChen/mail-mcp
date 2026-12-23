package eas

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/qqmail-mcp/internal/mail"
)

func TestEAS(t *testing.T) { RegisterFailHandler(Fail); RunSpecs(t, "Exchange ActiveSync push") }

var _ = Describe("ActiveSync push", func() {
	It("negotiates OPTIONS, discovers Inbox, initializes the sync key, negotiates Ping and syncs changes", func(ctx SpecContext) {
		var mu sync.Mutex
		var calls []string
		syncs, pings := 0, 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			user, password, ok := r.BasicAuth()
			if !ok || user != "synthetic" || password != "code" {
				w.WriteHeader(401)
				return
			}
			if r.Method == "OPTIONS" {
				calls = append(calls, "OPTIONS")
				w.Header().Set("MS-ASProtocolVersions", "2.5, 12.1, 14.1")
				w.Header().Set("MS-ASProtocolCommands", "Sync, FolderSync, Ping")
				return
			}
			cmd := r.URL.Query().Get("Cmd")
			calls = append(calls, cmd)
			if r.Header.Get("MS-ASProtocolVersion") != "14.1" || r.URL.Query().Get("DeviceId") == "" {
				w.WriteHeader(400)
				return
			}
			data, _ := io.ReadAll(r.Body)
			parsed, err := decode(data)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			var response node
			switch cmd {
			case "FolderSync":
				if parsed.child(7, 0x12).text != "0" {
					w.WriteHeader(400)
					return
				}
				response = el(7, 0x16, value(7, 0x0c, "1"), value(7, 0x12, "folder-key"), el(7, 0x0e,
					el(7, 0x0f, value(7, 0x07, "收件箱"), value(7, 0x08, "inbox-id"), value(7, 0x0a, "2"))))
			case "Sync":
				collection := parsed.child(0, 0x1c).child(0, 0x0f)
				if collection.child(0, 0x12).text != "inbox-id" || collection.child(0, 0x0b).text != fmt.Sprint(syncs) {
					w.WriteHeader(400)
					return
				}
				syncs++
				response = el(0, 0x05, el(0, 0x1c, el(0, 0x0f, value(0, 0x0e, "1"), value(0, 0x0b, fmt.Sprint(syncs)))))
			case "Ping":
				pings++
				if parsed.child(13, 0x09).child(13, 0x0a).child(13, 0x0b).text != "inbox-id" {
					w.WriteHeader(400)
					return
				}
				switch pings {
				case 1:
					response = el(13, 5, value(13, 7, "5"), value(13, 8, "60"))
				case 2:
					if parsed.child(13, 8).text != "60" {
						w.WriteHeader(400)
						return
					}
					response = el(13, 5, value(13, 7, "2"), el(13, 9, value(13, 10, "inbox-id")))
				default:
					response = el(13, 5, value(13, 7, "1"))
				}
			default:
				w.WriteHeader(400)
				return
			}
			_, _ = w.Write(encode(response))
		}))
		DeferCleanup(srv.Close)
		adapter := New(time.Second, 30*time.Second)
		adapter.Client = srv.Client()
		account := mail.Account{ID: "mock", EASURL: srv.URL + "/capability", EASUser: "synthetic", EASPassword: "code"}
		listener, err := adapter.Open(ctx, account, "INBOX")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(listener.Close)
		Expect(listener.Wait(ctx)).To(Succeed())
		Expect(listener.Wait(ctx)).To(Succeed())
		mu.Lock()
		Expect(calls).To(Equal([]string{"OPTIONS", "FolderSync", "Sync", "Sync", "Ping", "Ping", "Sync", "Ping"}))
		mu.Unlock()
		account.EASVersion = "2.5"
		_, err = adapter.Open(ctx, account, "INBOX")
		Expect(err).To(MatchError(ContainSubstring("no mutually supported")))
		account.EASURL = "http://example.invalid"
		_, err = adapter.Open(ctx, account, "INBOX")
		Expect(err).To(MatchError(ErrUnavailable))
	})

	It("rejects malformed WBXML and maintains page state", func() {
		root := el(0, 5, value(0, 0x0b, "值"), el(17, 5, value(17, 7, "0")), el(0, 0x13))
		out, err := decode(encode(root))
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(Equal(root))
		for _, raw := range [][]byte{nil, {3, 1, 106, 0, 0}, {3, 1, 106, 0, 1}, {3, 1, 106, 0, 3, 0}, {3, 1, 106, 0, 0x45, 3, 'a'},
			{3, 1, 106, 0, 0x85}, {3, 1, 106, 0, 5, 5}, {3, 1, 106, 0, 0x45, 0xc3, 9, 1}, {3, 1, 106, 0, 0x45}} {
			_, err := decode(raw)
			Expect(err).To(MatchError(errWBXML))
		}
		out, err = decode([]byte{3, 1, 106, 0, 0x45, 0xc3, 1, 0xff, 1})
		Expect(err).NotTo(HaveOccurred())
		Expect(out.token).To(Equal(byte(5)))
	})
})

type fakeHTTP func(*http.Request) (*http.Response, error)

func (f fakeHTTP) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRejectedActiveSyncResponses(t *testing.T) {
	g := NewWithT(t)
	account := mail.Account{ID: "fixture", EASURL: "https://provider.invalid/eas", EASUser: "test", EASPassword: "synthetic"}
	for _, tt := range []struct {
		name, commands, versions, fail string
		isBody                         []byte
		status                         int
	}{
		{"missing required command", "Sync,FolderSync", "14.1", "OPTIONS", nil, 200},
		{"bad auth", "Sync,FolderSync,Ping", "14.1", "OPTIONS", nil, 401},
		{"missing supported version", "Sync,FolderSync,Ping", "2.5", "OPTIONS", nil, 200},
		{"oversized response", "Sync,FolderSync,Ping", "14.1", "FolderSync", make([]byte, (1<<20)+1), 200},
		{"redirect refused", "Sync,FolderSync,Ping", "14.1", "FolderSync", nil, 302},
		{"bad WBXML", "Sync,FolderSync,Ping", "14.1", "FolderSync", []byte{0}, 200},
		{"missing SyncKey", "Sync,FolderSync,Ping", "14.1", "FolderSync", encode(el(7, 0x16, value(7, 0x0c, "1"))), 200},
		{"missing Folder", "Sync,FolderSync,Ping", "14.1", "FolderSync", encode(el(7, 0x16, value(7, 0x0c, "1"), value(7, 0x12, "key"))), 200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := New(time.Second, time.Minute)
			client.Client.Transport = fakeHTTP(func(req *http.Request) (*http.Response, error) {
				res := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}
				if req.Method == "OPTIONS" {
					res.Header.Set("MS-ASProtocolCommands", tt.commands)
					res.Header.Set("MS-ASProtocolVersions", tt.versions)
					if tt.fail == "OPTIONS" {
						res.StatusCode = tt.status
					}
				} else {
					res.StatusCode = tt.status
					res.Body = io.NopCloser(bytes.NewReader(tt.isBody))
				}
				return res, nil
			})
			_, err := client.Open(t.Context(), account, "INBOX")
			g.Expect(err).To(HaveOccurred())
		})
	}
}

func TestActiveSyncPingFolderChangesAndInvalidHeartbeat(t *testing.T) {
	g := NewWithT(t)
	endpoint, _ := url.Parse("https://provider.invalid/eas")
	for _, tt := range []struct {
		name string
		ping node
		err  bool
	}{
		{"folder changes", el(13, 5, value(13, 7, "7")), false},
		{"invalid heartbeat", el(13, 5, value(13, 7, "5"), value(13, 8, "bad")), true},
		{"repeated heartbeat error", el(13, 5, value(13, 7, "5"), value(13, 8, "30")), true},
		{"unknown status", el(13, 5, value(13, 7, "6")), true},
		{"invalid root", el(0, 5), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pings, updates := 0, 0
			adapter := New(time.Second, time.Minute)
			adapter.Client.Transport = fakeHTTP(func(req *http.Request) (*http.Response, error) {
				var payload []byte
				switch req.URL.Query().Get("Cmd") {
				case "Ping":
					pings++
					payload = encode(tt.ping)
				case "FolderSync":
					payload = encode(el(7, 0x16, value(7, 0x0c, "1"), value(7, 0x12, "folder-key"), el(7, 0x0e,
						el(7, 0x0f, value(7, 0x07, "中文"), value(7, 0x08, "new-folder"), value(7, 0x0a, "12")))))
				case "Sync":
					updates++
					if updates == 1 {
						payload = encode(el(0, 0x05, el(0, 0x1c, el(0, 0x0f, value(0, 0x0e, "1"), value(0, 0x0b, "current")))))
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), Header: make(http.Header)}, nil
			})
			s := &session{adapter: adapter, endpoint: endpoint, folder: "中文", serverID: "old-folder", heartbeat: time.Minute, version: "14.1", key: "old-sync"}
			err := s.Wait(t.Context())
			if tt.err {
				g.Expect(err).To(HaveOccurred())
			} else {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(s.serverID).To(Equal("new-folder"))
				g.Expect(s.key).To(Equal("current"))
				g.Expect(updates).To(Equal(2))
			}
			if tt.name == "repeated heartbeat error" {
				g.Expect(pings).To(Equal(3))
			}
		})
	}
}
