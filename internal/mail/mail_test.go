package mail

import (
	"strconv"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

func TestIdentifiersAndMIMEValidation(t *testing.T) {
	g := NewWithT(t)
	l := Location{"qq", "中文", 11, 24}
	parsed, err := ParseID(l.ID())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(parsed).To(Equal(l))
	for _, b := range []string{"!", strings.Repeat("a", 2049), (Location{Account: "qq", Folder: "INBOX", Epoch: 0, UID: 1}).ID()} {
		_, err := ParseID(b)
		g.Expect(err).To(MatchError(ErrStale))
	}
	g.Expect(Folder("")).To(Equal("INBOX"))
	g.Expect(Folder("Inbox")).To(Equal("INBOX"))
	g.Expect(Folder("中文")).To(Equal("中文"))
	g.Expect(ValidFolder("a\x00b")).To(BeFalse())
	g.Expect(DecodeText(string([]byte{0xd6, 0xd0, 0xce, 0xc4}))).To(Equal("中文"))
	_, err = ParseContent([]byte("broken MIME header"), Message{}, 0, 20)
	g.Expect(err).To(HaveOccurred())
	html := []byte("Content-Type: text/html; charset=UTF-8\r\n\r\n<p>synthetic</p>")
	parsedHTML, err := ParseContent(html, Message{}, 0, 20)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(parsedHTML.HTML).To(Equal("<p>synthetic</p>"))
	_, err = ParseContent(html, Message{}, 1, 20)
	g.Expect(err).To(MatchError(ContainSubstring("does not exist")))
	_, err = ParseContent(html, Message{}, 0, 2)
	g.Expect(err).To(MatchError(ErrTooLarge))
	_, err = ParseContent([]byte("Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n@!"), Message{}, 0, 20)
	g.Expect(err).To(HaveOccurred())
	g.Expect(Base64([]byte("abc"))).To(Equal("YWJj"))
}

func TestComposeUsesSafeHeaders(t *testing.T) {
	g := NewWithT(t)
	from := "owner@example.invalid"
	c := Compose{To: []string{"recipient@example.invalid"}, Cc: []string{"cc@example.invalid"}, Bcc: []string{"bcc@example.invalid"}, Subject: "问候", Text: "中文"}
	thread := Message{MessageID: "id@example.invalid", References: []string{"ref@example.invalid", "bad\n@invalid"}}
	raw, err := Encode(from, c, "new@example.invalid", time.Now(), thread, false)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(string(raw.Raw)).To(ContainSubstring("References: <ref@example.invalid> <id@example.invalid>"))
	g.Expect(string(raw.Raw)).NotTo(ContainSubstring("Bcc:"))
	g.Expect(raw.Recipients).To(ContainElement("bcc@example.invalid"))
	for _, bad := range []struct {
		from string
		c    Compose
	}{
		{"bad", c}, {from, Compose{To: []string{"x\n@example.invalid"}}}, {from, Compose{Subject: "bad\r\nInjected:"}},
		{from, Compose{Subject: strings.Repeat("中", 170)}},
	} {
		_, err := Encode(bad.from, bad.c, "id@example.invalid", time.Now(), Message{}, false)
		g.Expect(err).To(HaveOccurred())
	}
}

func TestMIMEPartIsolation(t *testing.T) {
	g := NewWithT(t)
	const mixed = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
	const next = "\r\n--b\r\n"
	const end = "\r\n--b--\r\n"
	const broken = "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJjYQ"
	const html = "Content-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<p>read=20=\r\nme</p>"
	const file = "Content-Disposition: attachment; filename=f.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n"
	raw := []byte(mixed + broken + next + file + "@!" + next + html + next + file + "Y W\tJj" + end)
	out, err := ParseContent(raw, Message{}, 0, 14)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out.BodyDecodeError).To(BeTrue())
	g.Expect(out.Text).To(BeEmpty())
	g.Expect(out.HTML).To(Equal("<p>read me</p>"))
	g.Expect(out.Attachments).To(HaveLen(2))
	g.Expect(out.Attachments[0].Size).To(Equal(-1))
	g.Expect(out.Attachments[1].Size).To(Equal(3))
	_, err = ParseContent(raw, Message{}, 0, 13)
	g.Expect(err).To(MatchError(ErrTooLarge))
	out, err = ParseContent(raw, Message{}, 1, 14)
	g.Expect(err).To(MatchError("invalid MIME transfer encoding"))
	g.Expect(out.Data).To(BeEmpty())
	out, err = ParseContent(raw, Message{}, 2, 3)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out.Data).To(Equal([]byte("abc")))
	_, err = ParseContent(raw, Message{}, 2, 2)
	g.Expect(err).To(MatchError(ErrTooLarge))
	_, err = ParseContent([]byte(broken), Message{}, 0, 14)
	g.Expect(err).To(MatchError("invalid MIME transfer encoding"))
}

func TestTransferEncodingBoundaries(t *testing.T) {
	g := NewWithT(t)
	const header = "Content-Type: text/plain\r\nContent-Transfer-Encoding: "
	for _, payload := range []string{"BaSe64\r\n\r\nYWJjZA==", "base64\r\n\r\nY W\r\n\tJjZA==", "quoted-printable\r\n\r\nab=63d"} {
		out, err := ParseContent([]byte(header+payload), Message{}, 0, 4)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(out.Text).To(Equal("abcd"))
		g.Expect(out.BodyDecodeError).To(BeFalse())
	}
	for _, payload := range []string{"base64\r\n\r\nYWJjZ", "base64\r\n\r\nYWJjZA=", "quoted-printable\r\n\r\na=\rb"} {
		out, err := ParseContent([]byte(header+payload), Message{}, 0, 4)
		g.Expect(err).To(MatchError("invalid MIME transfer encoding"))
		g.Expect(out.Text).To(BeEmpty())
	}
	_, err := ParseContent([]byte(header+"x-unknown\r\n\r\nopaque"), Message{}, 0, 20)
	g.Expect(err).To(MatchError("invalid MIME message (decode: unsupported transfer encoding)"))
}

func TestUnknownTransferEncoding(t *testing.T) {
	g := NewWithT(t)
	const mixed = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
	const next = "\r\n--b\r\n"
	const end = "\r\n--b--"
	const opaque = "Content-Transfer-Encoding: x-private\r\n\r\nopaque"
	const html = "Content-Type: text/html\r\n\r\nsafe"
	const attachment = "Content-Disposition: attachment; filename=data.bin\r\n"
	const unsupported = "invalid MIME part (decode: unsupported transfer encoding)"
	for _, charset := range []string{"utf-8", "x-private-charset"} {
		body := "Content-Type: text/plain; charset=" + charset + "\r\n" + opaque
		raw := []byte(mixed + body + next + attachment + opaque + next + attachment + "\r\nabc" + end)
		out, err := ParseContent(raw, Message{}, 0, 10)
		g.Expect(err).To(MatchError(unsupported))
		g.Expect(out.Text).To(BeEmpty())
		out, err = ParseContent(raw, Message{}, AttachmentsOnly, 10)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(out.Attachments).To(HaveLen(2))
		g.Expect(out.Attachments[0].Size).To(Equal(-1))
		g.Expect(out.Attachments[1].Part).To(Equal(2))
		g.Expect(out.Attachments[1].Size).To(Equal(3))
		out, err = ParseContent(raw, Message{}, 1, 10)
		g.Expect(err).To(MatchError(unsupported))
		g.Expect(out.Data).To(BeEmpty())
		out, err = ParseContent(raw, Message{}, 2, 3)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(out.Data).To(Equal([]byte("abc")))
		_, err = ParseContent(raw, Message{}, 2, 2)
		g.Expect(err).To(MatchError(ErrTooLarge))
		nested := []byte(mixed + "Content-Type: multipart/alternative; boundary=c\r\n\r\n--c\r\n" + body + "\r\n--c\r\n" + html + "\r\n--c--" + end)
		out, err = ParseContent(nested, Message{}, 0, 4)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(out.BodyDecodeError).To(BeTrue())
		g.Expect(out.HTML).To(Equal("safe"))
		g.Expect(out.Text).To(BeEmpty())
		_, err = ParseContent(nested, Message{}, 0, 3)
		g.Expect(err).To(MatchError(ErrTooLarge))
	}
}

func TestMultipartStructureErrors(t *testing.T) {
	g := NewWithT(t)
	const start = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
	const prefix = start + "Content-Type: text/plain\r\n\r\nsafe\r\n--b\r\nContent-Disposition: attachment\r\n\r\ndata\r\n--b\r\n"
	var deep strings.Builder
	for i := range 66 {
		boundary := "b" + strconv.Itoa(i)
		deep.WriteString("Content-Type: multipart/mixed; boundary=" + boundary + "\r\n\r\n--" + boundary + "\r\n")
	}
	for _, tc := range []struct{ raw, category string }{
		{prefix + "private malformed header\r\n\r\nprivate\r\n--b--", "malformed header"},
		{start + "Content-Type: text/html\r\n\r\nprivate", "unexpected end"},
		{prefix + "Content-Type: multipart/related\r\n\r\nprivate\r\n--b--", "boundary"},
		{deep.String(), "nesting limit"},
	} {
		for _, wanted := range []int{0, AttachmentsOnly, 1} {
			out, err := ParseContent([]byte(tc.raw), Message{}, wanted, 10)
			g.Expect(err).To(MatchError("invalid MIME part (walk: " + tc.category + ")"))
			g.Expect(out).To(Equal(Content{}))
		}
	}
}

func TestConfirmedMIMEParts(t *testing.T) {
	g := NewWithT(t)
	const start = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
	const plain = "Content-Type: text/plain\r\n\r\nsafe"
	const next = "\r\n--b\r\n"
	const file = "Content-Disposition: attachment; filename=f.bin\r\n\r\nabc"
	const end = "\r\n--b--"
	const prefix = start + plain + next + file + next
	const tail = "Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJj"
	for _, raw := range []string{prefix + tail + end, prefix + tail + end + "\r\n", strings.ReplaceAll(prefix+tail+end+"\r\n", "\r\n", "\n")} {
		out, err := ParseContent([]byte(raw), Message{}, 0, 4)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(out.MIMEIncomplete).To(BeFalse())
		g.Expect(out.Text).To(Equal("safe"))
		g.Expect(out.HTML).To(Equal("abc"))
		g.Expect(out.Attachments).To(HaveLen(1))
	}
	for _, suffix := range []string{"", "\r\n--b", "\r\n--b-"} {
		raw := []byte(prefix + tail + suffix)
		out, err := ParseContent(raw, Message{}, 0, 4)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(out.MIMEIncomplete).To(BeTrue())
		g.Expect(out.Text).To(Equal("safe"))
		g.Expect(out.HTML).To(BeEmpty())
		g.Expect(out.Attachments).To(HaveLen(1))
		_, err = ParseContent(raw, Message{}, 0, 3)
		g.Expect(err).To(MatchError(ErrTooLarge))
		_, err = ParseContent(raw, Message{}, 1, 2)
		g.Expect(err).To(MatchError(ErrTooLarge))
	}
	unconfirmed := []byte(start + plain + next + file + "\r\n--b-")
	list, err := ParseContent(unconfirmed, Message{}, AttachmentsOnly, 4)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(list.MIMEIncomplete).To(BeTrue())
	g.Expect(list.Attachments).To(Equal([]Attachment{}))
	for _, wanted := range []int{1, 2} {
		out, err := ParseContent(unconfirmed, Message{}, wanted, 4)
		g.Expect(err).To(MatchError("invalid MIME part (walk: unexpected end)"))
		g.Expect(out).To(Equal(Content{}))
	}
	// A first opening delimiter, a boundary lookalike or an empty nested
	// container cannot establish a complete leaf.
	for _, raw := range []string{start + plain, start + plain + "\r\n--bogus\r\n", start + "Content-Type: multipart/mixed; boundary=c\r\n\r\n--c--\r\n\r\n"} {
		out, err := ParseContent([]byte(raw), Message{}, AttachmentsOnly, 4)
		g.Expect(err).To(MatchError("invalid MIME part (walk: unexpected end)"))
		g.Expect(out).To(Equal(Content{}))
	}
	// An outer EOF can also interrupt the nested reader before it
	// accepts the final delimiter. Only the previous sibling is safe.
	const inner = "Content-Type: multipart/alternative; boundary=c\r\n\r\n--c\r\n"
	out, err := ParseContent([]byte(prefix+inner+tail+"\r\n--c--"), Message{}, 0, 4)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out.MIMEIncomplete).To(BeTrue())
	g.Expect(out.HTML).To(BeEmpty())
	g.Expect(out.Text).To(Equal("safe"))
	const nested = start + "Content-Type: multipart/alternative; boundary=c\r\n\r\n--c\r\n" + plain + "\r\n--c--\r\n\r\n"
	out, err = ParseContent([]byte(nested), Message{}, 0, 4)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out.MIMEIncomplete).To(BeTrue())
	g.Expect(out.Text).To(Equal("safe"))
}
