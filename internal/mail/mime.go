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

var errTransferEncoding = errors.New("invalid MIME transfer encoding")

func ParseContent(raw []byte, meta Message, wanted int, maxPart int64) (Content, error) {
	out := Content{Message: meta, Attachments: []Attachment{}}
	reader, err := mimemail.CreateReader(bytes.NewReader(raw))
	if err != nil && !message.IsUnknownCharset(err) {
		return out, errors.New("invalid MIME message")
	}
	defer reader.Close()
	if refs, err := reader.Header.MsgIDList("References"); err == nil {
		out.Message.References = refs
	}
	part := 0
	for {
		p, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil && !message.IsUnknownCharset(err) {
			return out, errors.New("invalid MIME part")
		}
		switch header := p.Header.(type) {
		case *mimemail.InlineHeader:
			typ, _, _ := header.ContentType()
			if wanted == 0 && ((typ == "text/plain" && out.Text == "") || (typ == "text/html" && out.HTML == "")) {
				b, err := readPart(p.Body, maxPart)
				if errors.Is(err, errTransferEncoding) {
					// Discard the entire failed part, including any decoded prefix.
					out.BodyDecodeError = true
					continue
				}
				if err != nil {
					return out, err
				}
				if typ == "text/plain" && out.Text == "" {
					out.Text = DecodeText(string(b))
				}
				if typ == "text/html" && out.HTML == "" {
					out.HTML = DecodeText(string(b))
				}
			}
		case *mimemail.AttachmentHeader:
			part++
			name, _ := header.Filename()
			typ, _, _ := header.ContentType()
			if part == wanted {
				out.Data, err = readPart(p.Body, maxPart)
				out.Attachments = []Attachment{{part, DecodeText(name), typ, len(out.Data)}}
				return out, err
			}
			if wanted > 0 {
				continue
			}
			n, err := io.Copy(io.Discard, p.Body)
			if err != nil {
				// Keep numbering stable without reporting a partial byte count.
				n = -1
			}
			out.Attachments = append(out.Attachments, Attachment{part, DecodeText(name), typ, int(n)})
		}
	}
	if out.BodyDecodeError && out.Text == "" && out.HTML == "" {
		return out, errTransferEncoding
	}
	if wanted != 0 && wanted != AttachmentsOnly {
		return out, errors.New("attachment part does not exist")
	}
	return out, nil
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
