package tlspsk

import (
	"encoding/binary"
	"errors"
	"io"
	"slices"
)

const (
	recordCCS         byte = 20
	recordAlert       byte = 21
	recordHandshake   byte = 22
	recordApplication byte = 23
	headerSize             = 5
)

// A direction switches keys only at ChangeCipherSpec. MFL applies as
// soon as negotiated, RSL only to protected records (RFC 8449 §4).
type direction struct {
	keys     *traffic
	mfl, rsl int
}

func (d *direction) limit(protected bool) int {
	if d.mfl != 0 {
		return d.mfl
	}
	if d.rsl != 0 && protected {
		return d.rsl
	}
	return maxPlaintext
}

func (c *Conn) setLimits(ch clientHello, sh serverHello) {
	c.in.mfl, c.out.mfl = sh.ext.mfl, sh.ext.mfl
	if sh.ext.rsl != 0 {
		c.in.rsl, c.out.rsl = ch.ext.rsl, sh.ext.rsl
		if c.server {
			c.in.rsl, c.out.rsl = c.out.rsl, c.in.rsl
		}
	}
	c.negotiated = true
}

// Peek retains a partial header or body across a recoverable read timeout.
// A transport EOF without close_notify is a truncated TLS stream.
func (c *Conn) peek(n int) ([]byte, error) {
	p, err := c.reader.Peek(n)
	if errors.Is(err, io.EOF) {
		return nil, io.ErrUnexpectedEOF
	}
	return p, err
}

func (c *Conn) readWire(keys *traffic, maxContent int) (byte, []byte, error) {
	header, err := c.peek(headerSize)
	if err != nil {
		return 0, nil, err
	}
	typ := header[0]
	// RFC 9846 Appendix E.2. The initial ClientHello can have a legacy
	// record version. Its handshake body determines the protocol version.
	// Also recognize a plaintext rejection before ServerHello (RFC 9846 §5.1).
	version := binary.BigEndian.Uint16(header[1:])
	legacyAlert := !c.negotiated && keys == nil && typ == recordAlert && version == 0x0301
	if (!c.server || c.negotiated) && version != VersionTLS12 && !legacyAlert {
		return 0, nil, protocolVersion
	}
	n := int(binary.BigEndian.Uint16(header[3:]))
	if n == 0 {
		return 0, nil, decodeError
	}
	limit := c.in.limit(keys != nil)
	if keys != nil {
		limit = keys.wireLimit(limit, c.in.rsl != 0)
	}
	if n > limit {
		return 0, nil, recordOverflow
	}
	// Historical RFC 5246 §§6.2.3.2, 7.4.9. Bound Finished before
	// buffering or authenticating it. Allow full CBC padding subject to
	// the independent negotiated expansion limit above (RFC 8449 §4.1).
	if keys != nil && maxContent < maxPlaintext && n > keys.wireLimit(maxContent, false) {
		if c.server {
			return 0, nil, decryptError
		}
		return 0, nil, unexpectedMessage
	}
	record, err := c.peek(headerSize + n)
	if err != nil {
		return 0, nil, err
	}
	body := slices.Clone(record[headerSize:])
	if _, err = c.reader.Discard(len(record)); err != nil {
		return 0, nil, err
	}
	return typ, body, nil
}

func (c *Conn) readRecord(maxContent int) (byte, []byte, error) {
	typ, p, err := c.readWire(c.in.keys, maxContent)
	if err != nil {
		return 0, nil, err
	}
	if c.in.keys != nil {
		p, err = c.in.keys.open(typ, p)
		if err != nil {
			return 0, nil, err
		}
		if len(p) > c.in.limit(true) {
			clear(p)
			return 0, nil, recordOverflow
		}
		// Historical RFC 5246 §6.2.1 permits empty application fragments.
		if len(p) == 0 && typ != recordApplication {
			return 0, nil, unexpectedMessage
		}
	}
	if typ == recordAlert {
		return 0, nil, peerAlert(p)
	}
	return typ, p, nil
}

func (c *Conn) writeRecord(typ byte, p []byte) error {
	if len(p) == 0 || len(p) > c.out.limit(c.out.keys != nil) {
		return internalError
	}
	if c.out.keys != nil {
		var err error
		p, err = c.out.keys.seal(typ, p)
		if err != nil {
			return err
		}
	}
	record := make([]byte, headerSize+len(p))
	record[0] = typ
	binary.BigEndian.PutUint16(record[1:], VersionTLS12)
	binary.BigEndian.PutUint16(record[3:], uint16(len(p)))
	copy(record[headerSize:], p)
	n, err := c.raw.Write(record)
	if err == nil && n != len(record) {
		return io.ErrShortWrite
	}
	return err
}

func (c *Conn) writeFragments(typ byte, p []byte) (int, error) {
	written := 0
	limit := c.out.limit(c.out.keys != nil)
	for len(p) > 0 {
		n := min(len(p), limit)
		if err := c.writeRecord(typ, p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}
