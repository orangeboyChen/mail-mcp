package mail

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrHeartbeat   = errors.New("push heartbeat elapsed")
	ErrStale       = errors.New("folder identity changed or the message no longer exists")
	ErrUnavailable = errors.New("mail provider unavailable")
	ErrTooLarge    = errors.New("message exceeds the configured size limit")
	ErrUnsafeMove  = errors.New("server lacks MOVE and UIDPLUS; a single-message move is unavailable")
	ErrAmbiguous   = errors.New("mail operation outcome uncertain; verify it before another attempt")
)

const (
	ProviderQQ      = "qq"
	ProviderQiye    = "qiye"
	Provider163     = "163"
	Provider126     = "126"
	ProviderGmail   = "gmail"
	ProviderOutlook = "outlook"
	ProviderGeneric = "generic"

	SMTPImplicitTLS = "implicit"
	SMTPStartTLS    = "starttls"
)

type OAuthClient struct {
	ID     string `json:"client_id"`
	Secret string `json:"client_secret,omitempty"`
}

type AccessToken struct {
	Value  string
	Expiry time.Time
}

type TokenProvider interface {
	Token(context.Context, Account) (AccessToken, error)
}

var ErrOAuthRequired = errors.New("mailbox authorization is required; ask the operator to authorize the account")

type Account struct {
	Provider, SMTPTLS, EventSource                         string
	OAuth                                                  OAuthClient
	ID, Address, User, Password, IMAP, SMTP, Drafts, Trash string
	EASURL, EASUser, EASPassword, EASVersion               string
	Access                                                 map[string]Permissions
	DisplayName                                            string
	Notifications                                          *NotificationPolicy
}

func (a Account) Name() string {
	if a.DisplayName != "" {
		return a.DisplayName
	}
	return a.Address
}

type NotificationPolicy struct {
	Enabled bool     `json:"enabled"`
	Folders []string `json:"folders"`
}

func (a Account) NotificationFolders(filter string) []string {
	if IsJunkFolder(filter) {
		return nil
	}
	p := a.Notifications
	if p == nil {
		return []string{Folder(filter)}
	}
	if !p.Enabled {
		return nil
	}
	if filter == "" {
		if slices.ContainsFunc(p.Folders, IsJunkFolder) {
			return slices.DeleteFunc(slices.Clone(p.Folders), IsJunkFolder)
		}
		return p.Folders
	}
	if slices.Contains(p.Folders, filter) {
		return []string{filter}
	}
	return nil
}

type Permissions struct {
	Organize bool `json:"organize"`
	Send     bool `json:"send"`
}

type Location struct {
	Account string `json:"a"`
	Folder  string `json:"f"`
	Epoch   uint32 `json:"v"`
	UID     uint32 `json:"u"`
}

func (l Location) ID() string {
	b, _ := json.Marshal(l)
	return base64.RawURLEncoding.EncodeToString(b)
}

func ParseID(id string) (Location, error) {
	var l Location
	if len(id) > 2048 {
		return l, ErrStale
	}
	b, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || json.Unmarshal(b, &l) != nil || l.Epoch == 0 || l.UID == 0 || l.Account == "" || !ValidFolder(l.Folder) {
		return Location{}, ErrStale
	}
	return l, nil
}

func ValidFolder(s string) bool {
	return s != "" && len(s) <= 512 && utf8.ValidString(s) && !strings.ContainsAny(s, "\r\n\x00")
}

func Folder(s string) string {
	if s == "" || strings.EqualFold(s, "INBOX") {
		return "INBOX"
	}
	return s
}

func IsJunkFolder(name string) bool {
	name = strings.ToLower(name)
	for _, prefix := range []string{"[gmail]/", "[google mail]/", "inbox/", "inbox."} {
		name = strings.TrimPrefix(name, prefix)
	}
	switch name {
	case "junk", "junk email", "junk e-mail", "spam", "bulk mail", "垃圾邮件", "垃圾郵件", "垃圾信件":
		return true
	default:
		return false
	}
}

type FolderInfo struct {
	Name       string   `json:"name"`
	Attributes []string `json:"attributes"`
}

func (f FolderInfo) Selectable() bool {
	return ValidFolder(f.Name) && !slices.ContainsFunc(f.Attributes, func(attr string) bool {
		return strings.EqualFold(attr, "\\Noselect") || strings.EqualFold(attr, "\\NonExistent")
	})
}

func (f FolderInfo) Junk() bool {
	return IsJunkFolder(f.Name) || slices.ContainsFunc(f.Attributes, func(attr string) bool {
		return strings.EqualFold(attr, "\\Junk")
	})
}

type Message struct {
	ID         string    `json:"id"`
	MessageID  string    `json:"internet_message_id,omitempty"`
	Subject    string    `json:"subject"`
	From       []string  `json:"from,omitempty"`
	To         []string  `json:"to,omitempty"`
	Cc         []string  `json:"cc,omitempty"`
	ReplyTo    []string  `json:"reply_to,omitempty"`
	References []string  `json:"references,omitempty"`
	InReplyTo  []string  `json:"in_reply_to,omitempty"`
	Flags      []string  `json:"flags,omitempty"`
	Received   time.Time `json:"received"`
}

func (m Message) Junk() bool {
	return slices.ContainsFunc(m.Flags, func(flag string) bool {
		return strings.EqualFold(flag, "$Junk")
	})
}

type Search struct {
	From    string   `json:"sender,omitempty" jsonschema:"Sender address or substring"`
	To      string   `json:"recipient,omitempty" jsonschema:"To, Cc, or Bcc address or substring"`
	Subject string   `json:"subject,omitempty"`
	Body    string   `json:"body,omitempty" jsonschema:"Search message body on the mail server"`
	Since   string   `json:"since,omitempty" jsonschema:"Inclusive internal date in YYYY-MM-DD format"`
	Before  string   `json:"before,omitempty" jsonschema:"Exclusive internal date in YYYY-MM-DD format"`
	Flags   []string `json:"flags,omitempty" jsonschema:"Required IMAP system flags"`
	Unread  bool     `json:"unread,omitempty"`
}

type Attachment struct {
	Part int    `json:"part"`
	Name string `json:"name"`
	Type string `json:"type"`
	Size int    `json:"size" jsonschema:"Decoded bytes or -1 if decoding failed"`
}

type Content struct {
	MIMEIncomplete  bool         `json:"mime_incomplete,omitempty" jsonschema:"The MIME structure ended early. Only confirmed parts are included. Do not assume the message is complete."`
	BodyDecodeError bool         `json:"body_decode_error,omitempty" jsonschema:"A body part failed to decode and was omitted"`
	Message         Message      `json:"message"`
	Text            string       `json:"text,omitempty"`
	HTML            string       `json:"html,omitempty"`
	Attachments     []Attachment `json:"attachments"`
	Data            []byte       `json:"-"`
}

type Compose struct {
	To      []string `json:"to,omitempty"`
	Cc      []string `json:"cc,omitempty"`
	Bcc     []string `json:"bcc,omitempty"`
	Subject string   `json:"subject,omitempty"`
	Text    string   `json:"text,omitempty"`
}

type Prepared struct {
	From       string
	Recipients []string
	Raw        []byte
}

type Mailbox interface {
	Check(context.Context, Account) error
	Folders(context.Context, Account) ([]FolderInfo, error)
	List(context.Context, Account, string, Search, int, string) ([]Message, string, error)
	Read(context.Context, Account, Location, int) (Content, error)
	Flag(context.Context, Account, Location, string, bool) error
	Move(context.Context, Account, Location, string) error
	Draft(context.Context, Account, string, *Location, []byte) (string, error)
}

type Sender interface {
	Send(context.Context, Account, Prepared) error
}

type Snapshot struct {
	Epoch uint32
	Next  uint32
}

type Arrival struct {
	UID     uint32
	Message Message
}

type Incoming interface {
	JunkFolder(context.Context, Account, string) (bool, error)
	Snapshot(context.Context, Account, string) (Snapshot, error)
	Scan(context.Context, Account, string, uint32, uint32, uint32) ([]Arrival, Snapshot, error)
}

// WakeSource blocks on a push signal or heartbeat. IMAP UID reconciliation
// determines the identities of newly arrived messages.
type WakeSource interface {
	Open(context.Context, Account, string) (Listener, error)
}

type Listener interface {
	Wait(context.Context) error
	Close()
}
