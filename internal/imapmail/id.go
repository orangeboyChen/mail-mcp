package imapmail

import (
	"bufio"
	"bytes"
	"net"
	"sync/atomic"
)

// idResponseConn normalizes the unused server ID data until client identification
// finishes. go-imap v2.0.0-beta.10 fails to parse an ID field list because it
// records an error while checking for NIL. The tagged ID result passes through.
type idResponseConn struct {
	net.Conn
	reader     *bufio.Reader
	done       atomic.Bool
	fragment   bool
	pending    []byte
	pendingErr error
}

func (c *idResponseConn) Read(p []byte) (int, error) {
	if len(c.pending) == 0 {
		if c.done.Load() {
			return c.reader.Read(p)
		}
		line, err := c.reader.ReadSlice('\n')
		if len(line) == 0 {
			return 0, err
		}
		const prefix = "* ID ("
		if !c.fragment && err == nil && len(line) >= len(prefix) &&
			bytes.EqualFold(line[:len(prefix)], []byte(prefix)) && bytes.HasSuffix(line, []byte(")\r\n")) {
			line = []byte("* ID NIL\r\n")
		}
		c.fragment = err == bufio.ErrBufferFull
		c.pending = line
		if err != bufio.ErrBufferFull {
			c.pendingErr = err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	if len(c.pending) == 0 {
		err := c.pendingErr
		c.pendingErr = nil
		return n, err
	}
	return n, nil
}
