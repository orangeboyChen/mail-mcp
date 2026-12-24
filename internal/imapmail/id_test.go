package imapmail

import (
	"bufio"
	"io"
	"strings"
	"testing"
)

func TestIDResponseConnPreservesFraming(t *testing.T) {
	const list = "* iD (\"name\" \"Provider\")\r\n"
	const untouched = "* IDLE test\r\n* ID NIL\r\n"
	longLine := "* OK " + strings.Repeat("x", 27) + list
	conn := &idResponseConn{
		reader: bufio.NewReaderSize(strings.NewReader(longLine+untouched+list+"A1 OK ID\r\n"), 32),
	}
	expected := longLine + untouched + "* ID NIL\r\nA1 OK ID\r\n"
	result := make([]byte, len(expected))
	for offset := 0; offset < len(result); {
		end := min(offset+3, len(result))
		n, err := io.ReadFull(conn, result[offset:end])
		if err != nil {
			t.Fatal(err)
		}
		offset += n
	}
	if string(result) != expected {
		t.Fatalf("unexpected response stream %q", result)
	}
}

func TestIDResponseConnPassesThroughAfterIdentification(t *testing.T) {
	const reply = "* ID (\"name\" \"Provider\")\r\n"
	conn := &idResponseConn{reader: bufio.NewReader(strings.NewReader(reply))}
	conn.done.Store(true)
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != reply {
		t.Fatalf("unexpected response stream %q: %v", got, err)
	}
}
