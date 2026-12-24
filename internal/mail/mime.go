package mail

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-message"
	_ "github.com/emersion/go-message/charset"
	mimemail "github.com/emersion/go-message/mail"
	"golang.org/x/text/encoding/simplifiedchinese"
)

func DecodeText(s string) string {
	decoded, err := (&mime.WordDecoder{CharsetReader: message.CharsetReader}).DecodeHeader(s)
	if err == nil {
		s = decoded
	}
	if !utf8.ValidString(s) {
		if utf, err := simplifiedchinese.GB18030.NewDecoder().String(s); err == nil {
			s = utf
		}
	}
	return strings.ToValidUTF8(s, "�")
}

// AttachmentsOnly skips body decoding when the caller only needs metadata.
const AttachmentsOnly = -1

const maxMIMEDepth = 64

var (
	errTransferEncoding = errors.New("invalid MIME transfer encoding")
	errUnknownEncoding  = errors.New("invalid MIME part (decode: unsupported transfer encoding)")
	errUnexpectedEnd    = errors.New("invalid MIME part (walk: unexpected end)")
	errNesting          = errors.New("invalid MIME part (walk: nesting limit)")
)

func ParseContent(raw []byte, meta Message, wanted int, maxPart int64) (Content, error) {
	out := Content{Message: meta, Attachments: []Attachment{}}
	root, err := message.Read(bytes.NewReader(raw))
	if err != nil && !message.IsUnknownCharset(err) {
		if message.IsUnknownEncoding(err) {
			return out, errors.New("invalid MIME message (decode: unsupported transfer encoding)")
		}
		return out, errors.New("invalid MIME message (read: header)")
	}
	header := mimemail.Header{Header: root.Header}
	if refs, err := header.MsgIDList("References"); err == nil {
		out.Message.References = refs
	}
	part := 0
	var bodyErr error
	var confirmed Content
	var visitedLeaf, confirmedLeaf bool
	visit := func(p *message.Entity, decodeErr error) error {
		visitedLeaf = true
		typ, _, _ := p.Header.ContentType()
		unknown := message.IsUnknownEncoding(decodeErr) || unsupportedEncoding(&p.Header)
		disp, _, _ := p.Header.ContentDisposition()
		// Match go-message/mail's inline and attachment classification.
		if disp == "inline" || (disp != "attachment" && strings.HasPrefix(typ, "text/")) {
			if wanted != 0 || (typ != "text/plain" && typ != "text/html") {
				return nil
			}
			if unknown {
				out.BodyDecodeError = true
				bodyErr = errUnknownEncoding
				return nil
			}
			target := &out.Text
			if typ == "text/html" {
				target = &out.HTML
			}
			if *target != "" {
				return nil
			}
			b, err := readPart(p.Body, maxPart)
			if errors.Is(err, errTransferEncoding) {
				out.BodyDecodeError = true
				if bodyErr == nil {
					bodyErr = err
				}
				return nil
			}
			if err == nil {
				*target = DecodeText(string(b))
			}
			return err
		}

		part++
		if wanted > 0 && wanted != part {
			return nil
		}
		h := mimemail.AttachmentHeader{Header: p.Header}
		name, _ := h.Filename()
		attachment := Attachment{part, DecodeText(name), typ, -1}
		if part == wanted {
			if unknown {
				return errUnknownEncoding
			}
			data, err := readPart(p.Body, maxPart)
			if err != nil {
				return err
			}
			out.Data = data
			attachment.Size = len(data)
		} else if !unknown {
			if n, err := io.Copy(io.Discard, p.Body); err == nil {
				attachment.Size = int(n)
			}
		}
		out.Attachments = append(out.Attachments, attachment)
		return nil
	}
	// Strings and Data are immutable here and Attachments is append-only.
	err = walkMIME(root, err, 0, visit, func() {
		confirmed = out
		confirmedLeaf = visitedLeaf
	})
	if err != nil {
		err = safePartError(err)
		if err != errUnexpectedEnd || !confirmedLeaf {
			return Content{}, err
		}
		// Never expose the last unconfirmed leaf, even if it decoded cleanly.
		if wanted == 0 {
			if confirmed.Text == "" && confirmed.HTML == "" {
				return Content{}, err
			}
		} else if wanted != AttachmentsOnly && len(confirmed.Attachments) == 0 {
			// A list may be empty in the confirmed prefix. A download
			// must always identify a confirmed attachment.
			return Content{}, err
		}
		confirmed.MIMEIncomplete = true
		return confirmed, nil
	}
	if bodyErr != nil && out.Text == "" && out.HTML == "" {
		return out, bodyErr
	}
	if wanted != 0 && wanted != AttachmentsOnly && len(out.Attachments) == 0 {
		return out, errors.New("attachment part does not exist")
	}
	return out, nil
}

// Entity.Walk does not expose when a nested multipart closes. Checkpoint
// only after NextPart accepts a delimiter, never just because a decoder
// stopped. No attempt is made to guess boundaries or resume on a parse error.
func walkMIME(p *message.Entity, decodeErr error, depth int, visit func(*message.Entity, error) error, confirm func()) error {
	if depth > maxMIMEDepth {
		return errNesting
	}
	reader := p.MultipartReader()
	if reader == nil {
		return visit(p, decodeErr)
	}
	defer reader.Close()
	for {
		child, err := reader.NextPart()
		if err == io.EOF {
			confirm()
			return nil
		}
		// The low-level reader preserves entities with decoder errors.
		if err != nil && (child == nil || (!message.IsUnknownEncoding(err) && !message.IsUnknownCharset(err))) {
			return err
		}
		confirm()
		if err := walkMIME(child, err, depth+1, visit, confirm); err != nil {
			return err
		}
	}
}

// message.New can replace an unknown encoding error with a charset error.
// Check the decoder's supported set even when the reader reports only the latter.
func unsupportedEncoding(h *message.Header) bool {
	switch strings.ToLower(h.Get("Content-Transfer-Encoding")) {
	case "", "7bit", "8bit", "binary", "base64", "quoted-printable":
		return false
	default:
		return true
	}
}

// Parser errors can include complete header or boundary lines. Only expose
// fixed categories, never the original error or an untrusted encoding name.
func safePartError(err error) error {
	switch err {
	case ErrTooLarge, errTransferEncoding, errUnknownEncoding, errNesting:
		return err
	}
	switch {
	case strings.HasPrefix(err.Error(), "message: malformed MIME header"):
		return errors.New("invalid MIME part (walk: malformed header)")
	case err.Error() == "multipart: NextPart: EOF", err.Error() == "multipart: NextPart: unexpected EOF":
		return errUnexpectedEnd
	case strings.HasPrefix(err.Error(), "multipart:"):
		return errors.New("invalid MIME part (walk: boundary)")
	default:
		return errors.New("invalid MIME part (walk: structure)")
	}
}

func readPart(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if int64(len(b)) > max {
		return nil, ErrTooLarge
	}
	if err != nil {
		return nil, errTransferEncoding
	}
	return b, nil
}

func Encode(from string, draft Compose, id string, date time.Time, thread Message, draftMode bool) (Prepared, error) {
	out := Prepared{}
	sender, err := mail.ParseAddress(from)
	if err != nil || strings.ContainsAny(from, "\r\n") {
		return out, errors.New("invalid account sender")
	}
	out.From = sender.Address
	header := textproto.MIMEHeader{}
	header.Set("From", sender.String())
	for i, list := range [][]string{draft.To, draft.Cc, draft.Bcc} {
		var formatted []string
		for _, raw := range list {
			addr, err := mail.ParseAddress(raw)
			if err != nil || strings.ContainsAny(raw, "\r\n") {
				return out, errors.New("invalid recipient")
			}
			formatted = append(formatted, addr.String())
			out.Recipients = append(out.Recipients, addr.Address)
		}
		if (i < 2 || draftMode) && len(formatted) != 0 {
			header.Set([]string{"To", "Cc", "Bcc"}[i], strings.Join(formatted, ", "))
		}
	}
	if len(out.Recipients) > 50 || len(draft.Subject) > 512 || len(draft.Text) > 512<<10 || strings.ContainsAny(draft.Subject, "\r\n\x00") {
		return out, errors.New("invalid or oversized message")
	}
	header.Set("Subject", mime.QEncoding.Encode("UTF-8", draft.Subject))
	header.Set("Date", date.Format(time.RFC1123Z))
	header.Set("Message-Id", "<"+id+">")
	header.Set("Mime-Version", "1.0")
	header.Set("Content-Type", "text/plain; charset=UTF-8")
	header.Set("Content-Transfer-Encoding", "quoted-printable")
	if validInternetID(thread.MessageID) {
		header.Set("In-Reply-To", "<"+thread.MessageID+">")
		var refs []string
		for _, ref := range append(append([]string{}, thread.References...), thread.MessageID) {
			if validInternetID(ref) {
				refs = append(refs, "<"+ref+">")
			}
		}
		if len(refs) > 12 {
			refs = refs[len(refs)-12:]
		}
		header.Set("References", strings.Join(refs, " "))
	}
	var raw bytes.Buffer
	for _, key := range []string{"From", "To", "Cc", "Bcc", "Subject", "Date", "Message-Id", "In-Reply-To", "References", "Mime-Version", "Content-Type", "Content-Transfer-Encoding"} {
		if val := header.Get(key); val != "" {
			if len(key)+len(val)+2 > 998 {
				return out, errors.New("message header exceeds line limit")
			}
			fmt.Fprintf(&raw, "%s: %s\r\n", key, val)
		}
	}
	raw.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&raw)
	_, _ = qp.Write([]byte(draft.Text))
	_ = qp.Close()
	out.Raw = raw.Bytes()
	return out, nil
}

func validInternetID(s string) bool {
	return len(s) <= 200 && strings.Contains(s, "@") && !strings.ContainsAny(s, "<> \t\r\n\x00")
}

func Base64(data []byte) string { return base64.StdEncoding.EncodeToString(data) }
