package tlspsk

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
	"slices"
	"unicode/utf8"
)

// TLS 1.2 handshake types and order, RFC 4279 §2 and historical
// RFC 5246 §7.4 (see also Appendix A.4, verified Erratum 3122).
// No Certificate, CertificateRequest or ticket messages are permitted.
const (
	typeHelloRequest      byte = 0
	typeClientHello       byte = 1
	typeServerHello       byte = 2
	typeServerKeyExchange byte = 12
	typeServerHelloDone   byte = 14
	typeClientKeyExchange byte = 16
	typeFinished          byte = 20
)

const maxHelloRequests = 16

type handshaker struct {
	c             *Conn
	transcript    []byte
	buffered      []byte
	ch            clientHello
	sh            serverHello
	identity      []byte
	index         int
	helloRequests int
}

func (c *Conn) handshake(ctx context.Context) (ConnectionState, error) {
	h := handshaker{c: c}
	var err error
	if c.server {
		err = h.runServer(ctx)
	} else {
		err = h.runClient()
	}
	if err != nil {
		if c.peerClosed.Load() {
			c.finalCloseNotify()
		}
		// Even a transport write can return EOF. Read must not report
		// a clean end of stream before the handshake completes.
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return ConnectionState{}, err
	}
	return ConnectionState{
		Identity: slices.Clone(h.identity), KeyIndex: h.index, Version: VersionTLS12,
		CipherSuite: h.sh.suite, MaxFragmentLength: h.sh.ext.mfl,
		RecordSizeLimit: c.out.rsl, EncryptThenMAC: h.sh.ext.etm,
		ExtendedMasterSecret: h.sh.ext.ems,
	}, nil
}

func appendHandshake(dst []byte, typ byte, p []byte) []byte {
	n := len(p)
	dst = slices.Grow(dst, 4+n)
	dst = append(dst, typ, byte(n>>16), byte(n>>8), byte(n))
	return append(dst, p...)
}

func (h *handshaker) send(typ byte, body []byte) error {
	if len(body) > maxHandshake-4 {
		return internalError
	}
	// Historical RFC 5246 §7.4.9. The transcript includes the handshake
	// header, so its new tail is exactly the message to fragment.
	start := len(h.transcript)
	h.transcript = appendHandshake(h.transcript, typ, body)
	_, err := h.c.writeFragments(recordHandshake, h.transcript[start:])
	return err
}

// Headers may themselves span records. Preserve coalesced messages but
// never carry unconsumed handshake bytes over a flight or cipher change.
func (h *handshaker) fill(n int) error {
	for len(h.buffered) < n {
		limit := maxHandshake
		if h.c.in.keys != nil {
			// Historical RFC 5246 §§6.2.1, 7.4.1.1, 7.4.9. Budget only
			// the remaining empty requests until Finished itself starts.
			limit = finishedSize - len(h.buffered)
			if !h.c.server && (len(h.buffered) == 0 || h.buffered[0] == typeHelloRequest) {
				limit += 4 * (maxHelloRequests - h.helloRequests)
			}
		}
		typ, p, err := h.c.readRecord(limit)
		if err != nil {
			return err
		}
		if typ != recordHandshake || len(p) > limit {
			clear(p)
			return unexpectedMessage
		}
		if len(h.buffered) == 0 && h.c.in.keys == nil {
			// readRecord returns owned bytes. Keep the first plaintext
			// fragment directly, even when it contains several messages.
			h.buffered = p
		} else {
			h.buffered = append(h.buffered, p...)
			clear(p)
		}
	}
	return nil
}

// Historical RFC 5246 §§7.4.1.1, 7.4.9. Only a negotiating client
// ignores HelloRequest. Consume it before appending to the transcript.
func (h *handshaker) skipHelloRequests() error {
	for !h.c.server && len(h.buffered) != 0 && h.buffered[0] == typeHelloRequest {
		if err := h.fill(4); err != nil {
			return err
		}
		if h.buffered[1]|h.buffered[2]|h.buffered[3] != 0 {
			return decodeError
		}
		h.helloRequests++
		if h.helloRequests > maxHelloRequests {
			return unexpectedMessage
		}
		h.buffered = h.buffered[4:]
	}
	return nil
}

func (h *handshaker) next(want ...byte) (byte, []byte, error) {
	for {
		if err := h.fill(4); err != nil {
			return 0, nil, err
		}
		if err := h.skipHelloRequests(); err != nil {
			return 0, nil, err
		}
		if len(h.buffered) >= 4 {
			break
		}
	}
	typ := h.buffered[0]
	if !slices.Contains(want, typ) {
		return 0, nil, unexpectedMessage
	}
	n := int(h.buffered[1])<<16 | int(h.buffered[2])<<8 | int(h.buffered[3])
	if n > maxHandshake-4 {
		return 0, nil, decodeError
	}
	if err := h.fill(n + 4); err != nil {
		return 0, nil, err
	}
	msg := h.buffered[:n+4]
	h.buffered = h.buffered[n+4:]
	h.transcript = append(h.transcript, msg...)
	return typ, msg[4:], nil
}

func (h *handshaker) readCCS() error {
	for len(h.buffered) == 0 {
		typ, p, err := h.c.readRecord(maxPlaintext)
		if err != nil {
			return err
		}
		if typ == recordCCS && len(p) == 1 && p[0] == 1 {
			return nil
		}
		if h.c.server || typ != recordHandshake {
			return unexpectedMessage
		}
		h.buffered = append(h.buffered, p...)
		if err := h.skipHelloRequests(); err != nil {
			return err
		}
	}
	return unexpectedMessage
}

func (h *handshaker) sendFinished(key **traffic, msg []byte) error {
	if err := h.c.writeRecord(recordCCS, []byte{1}); err != nil {
		return err
	}
	h.c.out.keys = *key
	*key = nil // Ownership moves to the connection.
	return h.c.writeRecord(recordHandshake, msg)
}

// The header is public once its fragment is authenticated. Reject an
// impossible prefix without blocking on the rest of the advertised body.
func checkFinishedHeader(p []byte) error {
	if len(p) > 0 && p[0] != typeFinished {
		return unexpectedMessage
	}
	if (len(p) >= 2 && p[1] != 0) || (len(p) >= 3 && p[2] != 0) || (len(p) >= 4 && p[3] != finishedSize-4) {
		return decodeError
	}
	if len(p) > finishedSize {
		return unexpectedMessage
	}
	return nil
}

func (h *handshaker) runClient() error {
	cfg := h.c.cfg
	h.ch = cfg.offer()
	rand.Read(h.ch.random[:])
	if err := h.send(typeClientHello, h.ch.marshal()); err != nil {
		return err
	}
	_, body, err := h.next(typeServerHello)
	if err != nil {
		return err
	}
	h.sh, err = parseServerHello(body)
	if err != nil {
		return err
	}
	if err = cfg.checkServer(h.ch, h.sh); err != nil {
		return err
	}
	h.c.setLimits(h.ch, h.sh)
	typ, body, err := h.next(typeServerKeyExchange, typeServerHelloDone)
	if err != nil {
		return err
	}
	if typ == typeServerKeyExchange {
		r := cursor{data: body}
		r.vec16() // The hint is opaque and ignored per RFC 4279 §5.2.
		if !r.done() {
			return decodeError
		}
		_, body, err = h.next(typeServerHelloDone)
		if err != nil {
			return err
		}
	}
	if len(body) != 0 {
		return decodeError
	}
	if err = h.skipHelloRequests(); err != nil {
		return err
	}
	if len(h.buffered) != 0 {
		return unexpectedMessage
	}
	h.identity = cfg.Identity
	if err = h.send(typeClientKeyExchange, appendVector(nil, h.identity)); err != nil {
		return err
	}
	k, err := derive(h.ch, h.sh, cfg.PSK, h.transcript)
	if err != nil {
		return internalError
	}
	defer k.erase()
	if err = h.sendFinished(&k.client, k.clientFinished[:]); err != nil {
		return err
	}
	if err = h.readCCS(); err != nil {
		return err
	}
	h.c.in.keys = k.server
	k.server = nil
	h.buffered = make([]byte, 0, finishedSize)
	defer func() {
		clear(h.buffered)
		h.buffered = nil
	}()
	for len(h.buffered) < finishedSize {
		if err = h.fill(len(h.buffered) + 1); err != nil {
			return err
		}
		if err = h.skipHelloRequests(); err != nil {
			return err
		}
		if err = checkFinishedHeader(h.buffered); err != nil {
			return err
		}
	}
	if subtle.ConstantTimeCompare(h.buffered, k.serverFinished[:]) != 1 {
		return decryptError
	}
	return nil
}

func (h *handshaker) runServer(ctx context.Context) error {
	_, body, err := h.next(typeClientHello)
	if err != nil {
		return err
	}
	if len(h.buffered) != 0 {
		return unexpectedMessage
	}
	h.ch, err = parseClientHello(body)
	if err != nil {
		return err
	}
	cfg := h.c.cfg
	h.sh, err = cfg.negotiate(h.ch)
	if err != nil {
		return err
	}
	rand.Read(h.sh.random[:])
	h.c.setLimits(h.ch, h.sh)
	if err = h.send(typeServerHello, h.sh.marshal()); err != nil {
		return err
	}
	if len(cfg.IdentityHint) > 0 {
		if err = h.send(typeServerKeyExchange, appendVector(nil, cfg.IdentityHint)); err != nil {
			return err
		}
	}
	if err = h.send(typeServerHelloDone, nil); err != nil {
		return err
	}
	_, body, err = h.next(typeClientKeyExchange)
	if err != nil {
		return err
	}
	r := cursor{data: body}
	h.identity = r.vec16()
	if !r.done() {
		return decodeError
	}
	if !utf8.Valid(h.identity) {
		return illegalParameter
	} // RFC 4279 §5.1.
	if len(h.buffered) != 0 {
		return unexpectedMessage
	}

	result, lookupErr := cfg.LookupPSK(ctx, slices.Clone(h.identity))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err = h.readCCS(); err != nil {
		return err
	}
	return h.acceptFinished(result, lookupErr)
}
