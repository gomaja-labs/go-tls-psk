package tlspsk

import (
	"bytes"
	"encoding/binary"
	"slices"
)

const (
	extMFL                 uint16 = 1
	extPadding             uint16 = 21
	extEtM                 uint16 = 22
	extEMS                 uint16 = 23
	extRSL                 uint16 = 28
	extVersions            uint16 = 43
	extRenegotiation       uint16 = 0xff01
	emptyRenegotiationSCSV uint16 = 0x00ff
)

// A cursor keeps a truncated vector distinct from a valid empty vector.
// RFC 9846 §3.4 and historical RFC 5246 §4.3, verified Erratum 4750,
// require whole elements, including uint16s.
type cursor struct {
	data   []byte
	failed bool
}

func (r *cursor) take(n int) []byte {
	if r.failed || n > len(r.data) {
		r.failed = true
		return nil
	}
	p := r.data[:n:n]
	r.data = r.data[n:]
	return p
}

func (r *cursor) u8() byte {
	b := r.take(1)
	if r.failed {
		return 0
	}
	return b[0]
}

func (r *cursor) u16() uint16 {
	b := r.take(2)
	if r.failed {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (r *cursor) vec8() []byte  { return r.take(int(r.u8())) }
func (r *cursor) vec16() []byte { return r.take(int(r.u16())) }
func (r *cursor) done() bool    { return !r.failed && len(r.data) == 0 }

func append16(b []byte, v uint16) []byte                    { return binary.BigEndian.AppendUint16(b, v) }
func appendVector(b, p []byte) []byte                       { return append(append16(b, uint16(len(p))), p...) }
func appendExtension(b []byte, typ uint16, p []byte) []byte { return appendVector(append16(b, typ), p) }

func fragmentCode(n int) byte {
	for i := byte(1); i <= 4; i++ {
		if 256<<i == n {
			return i
		}
	}
	return 0
}

type extensions struct {
	mfl, rsl         int
	etm, ems, secure bool
}

// Encoded MFL, RSL, EtM, EMS and renegotiation_info, including headers.
const extensionCapacity = 5 + 6 + 4 + 4 + 5

func (e extensions) marshal(b []byte) []byte {
	var storage [extensionCapacity]byte
	v := storage[:0]
	if e.mfl != 0 {
		v = appendExtension(v, extMFL, []byte{fragmentCode(e.mfl)})
	}
	if e.rsl != 0 {
		v = appendExtension(v, extRSL, append16(nil, uint16(e.rsl)))
	}
	if e.etm {
		v = appendExtension(v, extEtM, nil)
	}
	if e.ems {
		v = appendExtension(v, extEMS, nil)
	}
	if e.secure {
		v = appendExtension(v, extRenegotiation, []byte{0})
	}
	if len(v) == 0 {
		return b
	}
	return appendVector(b, v)
}

type clientHello struct {
	random [32]byte
	suites []uint16
	ext    extensions
}

type serverHello struct {
	random [32]byte
	suite  uint16
	ext    extensions
}

func (h *clientHello) marshal() []byte {
	b := make([]byte, 0, 39+2*len(h.suites)+2+extensionCapacity)
	b = append(append16(b, VersionTLS12), h.random[:]...)
	b = append(b, 0) // Empty session ID, no resumption.
	b = append16(b, uint16(2*len(h.suites)))
	for _, id := range h.suites {
		b = append16(b, id)
	}
	b = append(b, 1, 0) // Only null compression, RFC 9325 §3.3.
	return h.ext.marshal(b)
}

func (h *serverHello) marshal() []byte {
	b := make([]byte, 0, 38+2+extensionCapacity)
	b = append(append16(b, VersionTLS12), h.random[:]...)
	b = append16(append(b, 0), h.suite)
	return h.ext.marshal(append(b, 0))
}

func parseClientHello(b []byte) (clientHello, error) {
	var h clientHello
	r := cursor{data: b}
	legacy := r.u16()
	copy(h.random[:], r.take(32))
	sid := r.vec8()
	ids := r.vec16()
	compression := r.vec8()
	if r.failed || len(sid) > 32 || len(ids) == 0 || len(ids)%2 != 0 {
		return h, decodeError
	}
	h.suites = make([]uint16, len(ids)/2)
	for i := range h.suites {
		h.suites[i] = binary.BigEndian.Uint16(ids)
		ids = ids[2:]
	}
	e, err := parseExtensions(&r, false, legacy)
	if err != nil {
		return h, err
	}
	// RFC 9846 §4.2.2 refers TLS 1.2 to historical RFC 5246 §7.4.1.2.
	// The client must offer null. We never select another method.
	if len(compression) == 0 {
		return h, decodeError
	}
	if !slices.Contains(compression, 0) {
		return h, illegalParameter
	}
	// RFC 5746 §§3.3, 3.6. SCSV is a signal, never a selectable suite.
	e.secure = e.secure || slices.Contains(h.suites, emptyRenegotiationSCSV)
	h.ext = e
	return h, nil
}

func parseServerHello(b []byte) (serverHello, error) {
	var h serverHello
	r := cursor{data: b}
	version := r.u16()
	copy(h.random[:], r.take(32))
	sid := r.vec8()
	h.suite = r.u16()
	compression := r.u8()
	if r.failed || len(sid) > 32 {
		return h, decodeError
	}
	if version != VersionTLS12 {
		return h, protocolVersion
	}
	if compression != 0 {
		return h, illegalParameter
	}
	e, err := parseExtensions(&r, true, version)
	h.ext = e
	return h, err
}

// RFC 9846 §4.3.1, Appendix E.2 and verified Erratum 9040. Only
// supported_versions governs negotiation when the client supplies it.
func offersTLS12(data []byte) (bool, error) {
	r := cursor{data: data}
	v := r.vec8()
	if !r.done() || len(v) == 0 || len(v)%2 != 0 {
		return false, decodeError
	}
	for len(v) != 0 {
		if binary.BigEndian.Uint16(v) == VersionTLS12 {
			return true, nil
		}
		v = v[2:]
	}
	return false, nil
}

func parseExtensions(r *cursor, fromServer bool, version uint16) (extensions, error) {
	var e extensions
	var x cursor
	if len(r.data) > 0 {
		x.data = r.vec16()
	}
	if !r.done() {
		return e, decodeError
	}
	seen := make(map[uint16]bool)
	var mfl []byte
	versionOK := version == VersionTLS12
	for !x.done() {
		typ := x.u16()
		p := x.vec16()
		if x.failed {
			return e, decodeError
		}
		if seen[typ] {
			return e, illegalParameter
		}
		seen[typ] = true
		switch typ {
		case extMFL:
			mfl = p
		case extRSL:
			// RFC 8449 §4. Future clients may advertise a larger maximum.
			if len(p) != 2 {
				return e, decodeError
			}
			n := int(binary.BigEndian.Uint16(p))
			if n < 64 || (fromServer && n > maxPlaintext) {
				return e, illegalParameter
			}
			e.rsl = min(n, maxPlaintext)
		case extEMS, extEtM:
			if len(p) != 0 {
				return e, decodeError
			}
			if typ == extEMS {
				e.ems = true
			} else {
				e.etm = true
			}
		case extRenegotiation:
			if !bytes.Equal(p, []byte{0}) {
				return e, handshakeFailure
			}
			e.secure = true
		default:
			// Ignore unknown client extensions. The client never offers tickets,
			// padding or supported_versions, so a response is unsolicited.
			if fromServer {
				return e, unsupportedExtension
			}
			switch typ {
			case extVersions:
				ok, err := offersTLS12(p)
				if err != nil {
					return e, err
				}
				versionOK = ok
			case extPadding:
				// RFC 7685 §3 permits only zero-valued padding.
				for _, v := range p {
					if v != 0 {
						return e, illegalParameter
					}
				}
			}
		}
	}
	if !versionOK {
		return e, protocolVersion
	}
	// RFC 8449 §5 takes precedence independently of extension order.
	if seen[extMFL] && e.rsl != 0 && fromServer {
		return e, illegalParameter
	}
	if seen[extMFL] && e.rsl == 0 {
		// RFC 6066 §4. Illegal values require alert 47.
		if len(mfl) != 1 || mfl[0] < 1 || mfl[0] > 4 {
			return e, illegalParameter
		}
		e.mfl = 256 << mfl[0]
	}
	return e, nil
}

func (cfg *Config) offer() clientHello {
	h := clientHello{suites: cfg.suites()}
	h.ext = extensions{ems: true, secure: true, mfl: cfg.MaxFragmentLength, rsl: cfg.RecordSizeLimit}
	// RFC 8449 §§4–5. Advertise the full limit by default, but preserve
	// an explicit MFL request that a simultaneous RSL would override.
	if h.ext.mfl == 0 && h.ext.rsl == 0 {
		h.ext.rsl = maxPlaintext
	}
	for _, id := range h.suites {
		if suiteByID(id).cbc() {
			h.ext.etm = true
		}
	}
	return h
}

func (cfg *Config) negotiate(ch clientHello) (serverHello, error) {
	var h serverHello
	if cfg.RequireExtendedMasterSecret && !ch.ext.ems {
		return h, handshakeFailure
	}
	for _, id := range cfg.suites() {
		if !slices.Contains(ch.suites, id) {
			continue
		}
		s := suiteByID(id)
		if s.cbc() && cfg.RequireEncryptThenMAC && !ch.ext.etm {
			continue
		}
		h.suite = id
		h.ext = ch.ext
		// RFC 7366 §3 forbids EtM with AEAD and stream (including NULL).
		h.ext.etm = s.cbc() && ch.ext.etm
		if ch.ext.rsl != 0 {
			h.ext.mfl = 0
			h.ext.rsl = cfg.RecordSizeLimit
			if h.ext.rsl == 0 {
				h.ext.rsl = maxPlaintext
			}
		}
		return h, nil
	}
	return h, handshakeFailure
}

func (cfg *Config) checkServer(ch clientHello, sh serverHello) error {
	s := suiteByID(sh.suite)
	if s.id == 0 || !slices.Contains(ch.suites, sh.suite) {
		return illegalParameter
	}
	e := sh.ext
	if (e.etm && !ch.ext.etm) || (e.ems && !ch.ext.ems) || (e.rsl != 0 && ch.ext.rsl == 0) || (e.mfl != 0 && ch.ext.mfl == 0) {
		return unsupportedExtension
	}
	if (e.etm && !s.cbc()) || (e.mfl != 0 && e.mfl != ch.ext.mfl) {
		return illegalParameter
	}
	// RFC 9325 §3.5 requires acknowledgement even without renegotiation.
	if !e.secure || (cfg.RequireExtendedMasterSecret && !e.ems) || (cfg.RequireEncryptThenMAC && s.cbc() && !e.etm) {
		return handshakeFailure
	}
	return nil
}
