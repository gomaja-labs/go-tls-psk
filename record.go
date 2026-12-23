package tlspsk

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
)

const (
	recordCCS         byte = 20
	recordAlert       byte = 21
	recordHandshake   byte = 22
	recordApplication byte = 23
	headerSize             = 5
)

// While awaiting Finished, allow up to 32 coalesced alerts per record
// (historical RFC 5246 §§6.2.1, 7.2). This is a local work limit.
const maxFinishedAlert = 64

// A direction switches keys only at ChangeCipherSpec. MFL applies as
// soon as negotiated, RSL only to protected records (RFC 8449 §4).
type direction struct {
	keys     *traffic
	mfl, rsl int
	scratch  []byte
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

// peekWire lends the buffered body until discardWire. During rotation
// both candidates must finish authenticating it before the discard.
func (c *Conn) peekWire(keys *traffic, maxContent int) (byte, []byte, error) {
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
		if typ == recordAlert && maxContent < maxPlaintext {
			limit = min(limit, keys.wireLimit(maxFinishedAlert, false))
		}
	}
	if n > limit {
		return 0, nil, recordOverflow
	}
	// Historical RFC 5246 §§6.2.1, 6.2.3.2, 7.4.9. Bound the Finished
	// flight separately from alerts. Both allow full CBC padding
	// subject to the negotiated expansion limit above (RFC 8449 §4.1).
	if keys != nil && typ != recordAlert && maxContent < maxPlaintext && n > keys.wireLimit(maxContent, false) {
		if c.server {
			return 0, nil, decryptError
		}
		return 0, nil, unexpectedMessage
	}
	record, err := c.peek(headerSize + n)
	if err != nil {
		return 0, nil, err
	}
	return typ, record[headerSize:len(record):len(record)], nil
}

func (c *Conn) discardWire(wire []byte) {
	clear(wire)
	// Discard of bytes already returned by Peek cannot fail.
	_, _ = c.reader.Discard(headerSize + len(wire))
}

// readRecord returns an owned slice. Read can instead reuse its private
// storage once all pending plaintext has been delivered.
func (c *Conn) readRecord(maxContent int) (byte, []byte, error) {
	return c.readRecordInto(nil, maxContent)
}

func (c *Conn) readRecordInto(dst []byte, maxContent int) (byte, []byte, error) {
	for {
		typ, p, err := c.readContent(dst, maxContent)
		if err != nil {
			return 0, nil, err
		}
		if typ == recordAlert {
			err = c.consumeAlerts(p)
			clear(p)
			if err != nil {
				return 0, nil, err
			}
			continue
		}
		if err = c.finishAlerts(); err != nil {
			clear(p)
			return 0, nil, err
		}
		return typ, p, nil
	}
}

func (c *Conn) readContent(dst []byte, maxContent int) (byte, []byte, error) {
	typ, wire, err := c.peekWire(c.in.keys, maxContent)
	if err != nil {
		return 0, nil, err
	}
	defer c.discardWire(wire)
	if c.in.keys == nil {
		return typ, append(dst[:0], wire...), nil
	}
	p, err := c.in.keys.openInto(dst, typ, wire)
	if err != nil {
		return 0, nil, err
	}
	// CBC padding can hide excess content within the wire limit.
	if len(p) > c.in.limit(true) || (typ == recordAlert && maxContent < maxPlaintext && len(p) > maxFinishedAlert) {
		clear(p)
		return 0, nil, recordOverflow
	}
	// Historical RFC 5246 §6.2.1 permits empty application fragments.
	if len(p) == 0 && typ != recordApplication {
		return 0, nil, unexpectedMessage
	}
	return typ, p, nil
}

func (c *Conn) writeRecord(typ byte, p []byte) error {
	_, err := c.writeFragment(typ, p)
	return err
}

// A transport may report an error together with the last byte of a
// complete record. Only complete records contribute to the plaintext count.
func (c *Conn) writeFragment(typ byte, p []byte) (int, error) {
	size := len(p)
	if len(p) == 0 || len(p) > c.out.limit(c.out.keys != nil) {
		return 0, internalError
	}
	// Leave room for the header so the protected payload stays in place.
	limit := size
	if c.out.keys != nil {
		limit = c.out.keys.wireLimit(size, true)
	}
	record := slices.Grow(c.out.scratch[:0], headerSize+limit)
	if c.out.keys != nil {
		var err error
		p, err = c.out.keys.sealInto(record[headerSize:headerSize], typ, p)
		if err != nil {
			return 0, err
		}
		record = record[:headerSize+len(p)]
	} else {
		record = append(record[:headerSize], p...)
	}
	c.out.scratch = record[:0]
	record[0] = typ
	binary.BigEndian.PutUint16(record[1:], VersionTLS12)
	binary.BigEndian.PutUint16(record[3:], uint16(len(p)))
	n, err := c.raw.Write(record)
	clear(record)
	if n == len(record) {
		return size, err
	}
	if err == nil {
		err = io.ErrShortWrite
	}
	return 0, err
}

func (c *Conn) writeFragments(typ byte, p []byte) (int, error) {
	written := 0
	limit := c.out.limit(c.out.keys != nil)
	for len(p) > 0 {
		if typ == recordApplication && c.peerClosed.Load() {
			return written, net.ErrClosed
		}
		n := min(len(p), limit)
		count, err := c.writeFragment(typ, p[:n])
		written += count
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	return written, nil
}
