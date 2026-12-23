package eas

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/orangeboyChen/qqmail-mcp/internal/mail"
)

type Failure struct {
	Command string
	Status  int
}

func (f *Failure) Error() string {
	return fmt.Sprintf("ActiveSync %s returned HTTP %d", f.Command, f.Status)
}

var ErrUnavailable = errors.New("ActiveSync push is unconfigured or unavailable")

type Adapter struct {
	Client             *http.Client
	Timeout, Heartbeat time.Duration
}

func New(timeout, heartbeat time.Duration) *Adapter {
	return &Adapter{Timeout: timeout, Heartbeat: heartbeat, Client: &http.Client{
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: timeout}).DialContext, TLSHandshakeTimeout: timeout,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 32 << 10,
			MaxConnsPerHost: 64, IdleConnTimeout: time.Minute,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type session struct {
	adapter                                *Adapter
	endpoint                               *url.URL
	account                                mail.Account
	folder, serverID, device, version, key string
	heartbeat                              time.Duration
}

func (a *Adapter) Open(ctx context.Context, account mail.Account, folder string) (mail.Listener, error) {
	endpoint, err := url.Parse(account.EASURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" || endpoint.RawQuery != "" ||
		account.EASUser == "" || account.EASPassword == "" {
		return nil, ErrUnavailable
	}
	hash := sha256.Sum256([]byte(account.ID + "\x00" + folder))
	s := &session{adapter: a, endpoint: endpoint, account: account, folder: folder, device: fmt.Sprintf("%X", hash[:16]), heartbeat: a.Heartbeat}
	if err = s.options(ctx); err != nil {
		return nil, err
	}
	if err = s.discover(ctx); err != nil {
		return nil, err
	}
	if err = s.sync(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *session) Close() {}

func (s *session) options(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.adapter.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, s.endpoint.String(), nil)
	if err != nil {
		return ErrUnavailable
	}
	req.SetBasicAuth(s.account.EASUser, s.account.EASPassword)
	resp, err := s.adapter.Client.Do(req)
	if err != nil {
		return errors.New("ActiveSync OPTIONS transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return httpError("OPTIONS", resp.StatusCode)
	}
	commands := strings.Split(strings.ReplaceAll(resp.Header.Get("MS-ASProtocolCommands"), " ", ""), ",")
	for _, cmd := range []string{"FolderSync", "Sync", "Ping"} {
		if !slices.Contains(commands, cmd) {
			return errors.New("ActiveSync OPTIONS did not advertise FolderSync, Sync and Ping")
		}
	}
	versions := strings.Split(strings.ReplaceAll(resp.Header.Get("MS-ASProtocolVersions"), " ", ""), ",")
	for _, v := range []string{"14.1", "14.0", "12.1", "16.0", "16.1", "12.0"} {
		if (s.account.EASVersion == "" || s.account.EASVersion == v) && slices.Contains(versions, v) {
			s.version = v
			return nil
		}
	}
	return errors.New("no mutually supported ActiveSync protocol version")
}

func httpError(cmd string, status int) error {
	return &Failure{cmd, status}
}

func (s *session) request(ctx context.Context, cmd string, root node, timeout time.Duration) (node, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	u := *s.endpoint
	u.RawQuery = url.Values{"Cmd": {cmd}, "User": {s.account.EASUser}, "DeviceId": {s.device}, "DeviceType": {"QQMailMCP"}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(encode(root)))
	if err != nil {
		return node{}, ErrUnavailable
	}
	req.SetBasicAuth(s.account.EASUser, s.account.EASPassword)
	req.Header.Set("MS-ASProtocolVersion", s.version)
	req.Header.Set("Content-Type", "application/vnd.ms-sync.wbxml")
	resp, err := s.adapter.Client.Do(req)
	if err != nil {
		return node{}, fmt.Errorf("ActiveSync %s transport failed", cmd)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return node{}, httpError(cmd, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return node{}, errors.New("ActiveSync response could not be read within its size limit")
	}
	if len(raw) == 0 && cmd == "Sync" {
		return node{}, nil
	}
	return decode(raw)
}

func (s *session) discover(ctx context.Context) error {
	const page = 7
	reply, err := s.request(ctx, "FolderSync", el(page, 0x16, value(page, 0x12, "0")), s.adapter.Timeout)
	if err != nil {
		return err
	}
	if reply.tag != (tag{page, 0x16}) || reply.child(page, 0x0c).text != "1" || reply.child(page, 0x12).text == "" {
		return errors.New("ActiveSync FolderSync rejected or omitted its sync key")
	}
	s.serverID = ""
	for _, folder := range reply.child(page, 0x0e).children {
		if folder.tag != (tag{page, 0x0f}) {
			continue
		}
		typ := folder.child(page, 0x0a).text
		name := folder.child(page, 0x07).text
		match := s.folder == "INBOX" && typ == "2"
		if s.folder != "INBOX" && typ == "12" && name == s.folder {
			match = true
		}
		if match {
			if s.serverID != "" {
				return errors.New("ActiveSync folder name is ambiguous")
			}
			s.serverID = folder.child(page, 0x08).text
		}
	}
	if s.serverID == "" || strings.ContainsRune(s.serverID, 0) {
		return errors.New("ActiveSync folder could not be mapped to IMAP")
	}
	s.key = "0"
	return nil
}

func (s *session) sync(ctx context.Context) error {
	const page = 0
	for i := 0; i < 40; i++ {
		request := []node{value(page, 0x0b, s.key), value(page, 0x12, s.serverID)}
		if s.key != "0" {
			request = append(request, el(page, 0x13), value(page, 0x15, "32"), el(page, 0x17, value(page, 0x18, "1"),
				el(17, 0x05, value(17, 0x06, "1"), value(17, 0x07, "0"))))
		}
		resp, err := s.request(ctx, "Sync", el(page, 0x05, el(page, 0x1c, el(page, 0x0f, request...))), s.adapter.Timeout)
		if err != nil {
			return err
		}
		if resp.token == 0 && s.key != "0" {
			return nil
		}
		col := resp.child(page, 0x1c).child(page, 0x0f)
		if resp.tag != (tag{page, 0x05}) || col.child(page, 0x0e).text != "1" || col.child(page, 0x0b).text == "" {
			return errors.New("ActiveSync Sync collection failed or its sync key expired")
		}
		initial := s.key == "0"
		s.key = col.child(page, 0x0b).text
		if !initial && col.child(page, 0x14).token == 0 {
			return nil
		}
	}
	return errors.New("ActiveSync Sync did not converge within the bounded window")
}

func (s *session) Wait(ctx context.Context) error {
	const page = 13
	for range 3 {
		root := el(page, 0x05, value(page, 0x08, strconv.FormatInt(int64(s.heartbeat/time.Second), 10)),
			el(page, 0x09, el(page, 0x0a, value(page, 0x0b, s.serverID), value(page, 0x0c, "Email"))))
		resp, err := s.request(ctx, "Ping", root, s.heartbeat+s.adapter.Timeout)
		if err != nil {
			return err
		}
		if resp.tag != (tag{page, 0x05}) {
			return errors.New("invalid ActiveSync Ping response")
		}
		switch resp.child(page, 0x07).text {
		case "1":
			return nil
		case "2":
			return s.sync(ctx)
		case "5":
			seconds, err := strconv.Atoi(resp.child(page, 0x08).text)
			if err != nil || seconds < 10 || seconds > 1200 {
				return errors.New("ActiveSync requested an unsupported heartbeat")
			}
			s.heartbeat = time.Duration(seconds) * time.Second
		case "7":
			if err := s.discover(ctx); err != nil {
				return err
			}
			return s.sync(ctx)
		default:
			return errors.New("ActiveSync Ping declined the folder or requires provider configuration")
		}
	}
	return errors.New("ActiveSync refused heartbeat negotiation")
}
