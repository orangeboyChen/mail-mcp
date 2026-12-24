package mail

import (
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
	g.Expect(err).To(MatchError("invalid MIME message"))
}
