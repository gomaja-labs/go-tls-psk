package tlspsk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"math"
	"slices"
)

// A traffic key belongs to a single direction or handshake candidate.
// The record operations below are serialized by that owner. No scratch
// slice may escape to the caller or be shared with another key.
type traffic struct {
	suite suite
	seq   uint64
	mac   []byte
	block cipher.Block
	aead  cipher.AEAD
	etm   bool

	nonce    [12]byte // Four fixed salt bytes followed by the explicit nonce.
	aad      [13]byte
	auth     hash.Hash
	sum      [sha512.Size384]byte
	enc, dec resettableCBC
}

// SetIV is optional on cipher.BlockMode. Keep the standard library's
// optimized CBC implementation and build a fresh mode if it lacks SetIV.
type resettableCBC interface {
	cipher.BlockMode
	SetIV([]byte)
}

func (t *traffic) mode(cache *resettableCBC, newMode func(cipher.Block, []byte) cipher.BlockMode, iv []byte) cipher.BlockMode {
	if m := *cache; m != nil {
		m.SetIV(iv)
		return m
	}
	m := newMode(t.block, iv)
	*cache, _ = m.(resettableCBC)
	return m
}

func (t *traffic) erase() {
	if t != nil {
		clear(t.mac)
		*t = traffic{}
	}
}

// RFC 9325 §4.4 limits encryption under a GCM key. Reserve one
// additional sequence for close_notify, still below 2^24.5 records.
const gcmWriteLimit = 1 << 24

// With null compression the largest supported record is AES-CBC with
// an explicit IV, SHA-384 MAC and 255 padding bytes plus their length.
// Historical RFC 5246 §§6.2.3, 6.2.3.2 and RFC 5487 §3.1.
const maxCiphertext = maxPlaintext + aes.BlockSize + sha512.Size384 + 256

// RFC 6066 §4 bounds expansion before decryption. For a reduced RSL,
// RFC 8449 §4.1 also caps CBC padding at the size of a minimally padded
// maximum-length record. Both CBC MAC sizes are multiples of 16.
func (t *traffic) wireLimit(limit int, rsl bool) int {
	if t.suite.gcm() {
		return limit + 8 + t.aead.Overhead()
	}
	if !t.suite.cbc() {
		return limit + t.suite.macLen
	}
	padding := 256
	if rsl && limit < maxPlaintext {
		padding = aes.BlockSize
	}
	return aes.BlockSize + t.suite.macLen + (limit+padding)/aes.BlockSize*aes.BlockSize
}

func (t *traffic) header(typ byte, n int) []byte {
	h := t.aad[:]
	binary.BigEndian.PutUint64(h, t.seq)
	h[8] = typ
	binary.BigEndian.PutUint16(h[9:], VersionTLS12)
	binary.BigEndian.PutUint16(h[11:], uint16(n))
	return h
}

func (t *traffic) recordMAC() hash.Hash {
	if t.auth == nil {
		t.auth = hmac.New(t.suite.hash, t.mac)
	}
	return t.auth
}

// The result is borrowed until the next MAC on this direction.
func (t *traffic) tag(typ byte, p []byte) []byte {
	h := t.recordMAC()
	defer h.Reset()
	h.Write(t.header(typ, len(p)))
	h.Write(p)
	return h.Sum(t.sum[:0])
}

// dst has room for wireLimit(len(p), true) bytes after the record header.
func (t *traffic) sealInto(dst []byte, typ byte, p []byte) ([]byte, error) {
	if t.suite.gcm() && t.seq >= gcmWriteLimit {
		if t.seq != gcmWriteLimit || typ != recordAlert || len(p) != 2 || p[0] != 1 || p[1] != byte(closeNotify) {
			return nil, internalError
		}
	}
	if t.seq == math.MaxUint64 {
		return nil, internalError
	}
	out := dst[:0]
	switch {
	case t.suite.gcm():
		// RFC 5288 §§3, 6.1 and verified Erratum 4694. Each sender has a
		// separate salt, key and monotonically increasing explicit nonce.
		binary.BigEndian.PutUint64(t.nonce[4:], t.seq)
		out = append(out, t.nonce[4:]...)
		out = t.aead.Seal(out, t.nonce[:], p, t.header(typ, len(p)))
	case t.suite.cbc():
		out = t.sealCBC(out, typ, p)
	default:
		out = append(append(out, p...), t.tag(typ, p)...)
	}
	t.seq++
	return out, nil
}

func (t *traffic) sealCBC(out []byte, typ byte, p []byte) []byte {
	out = out[:aes.BlockSize]
	rand.Read(out)
	out = append(out, p...)
	if !t.etm {
		out = append(out, t.tag(typ, p)...)
	}
	n := aes.BlockSize - len(out)%aes.BlockSize
	for range n {
		out = append(out, byte(n-1))
	}
	body := out[aes.BlockSize:]
	t.mode(&t.enc, cipher.NewCBCEncrypter, out[:aes.BlockSize]).CryptBlocks(body, body)
	if t.etm {
		// RFC 7366 §3, verified Erratum 4212. Authenticate the explicit
		// IV and ciphertext, excluding the external MAC from the length.
		out = append(out, t.tag(typ, out)...)
	}
	return out
}

// open never writes to the input. During rotation the same wire image
// is independently authenticated with both candidate keys.
func (t *traffic) open(typ byte, wire []byte) ([]byte, error) {
	p, err := t.openInto(nil, typ, wire)
	return slices.Clip(p), err
}

func (t *traffic) openInto(dst []byte, typ byte, wire []byte) ([]byte, error) {
	// Historical RFC 5246 §6.1. Never wrap the sequence number.
	// The peer need not use our conservative GCM sender limit.
	if t.seq == math.MaxUint64 {
		return nil, internalError
	}
	var p []byte
	var err error
	switch {
	case t.suite.gcm():
		n := len(wire) - 8 - t.aead.Overhead()
		if n < 0 {
			return nil, badRecordMAC
		}
		copy(t.nonce[4:], wire[:8])
		p, err = t.aead.Open(dst[:0], t.nonce[:], wire[8:], t.header(typ, n))
	case t.suite.cbc():
		p, err = t.openCBC(dst, typ, wire)
	default:
		n := len(wire) - t.suite.macLen
		if n < 0 || !hmac.Equal(t.tag(typ, wire[:n]), wire[n:]) {
			return nil, badRecordMAC
		}
		p = append(dst[:0], wire[:n]...)
	}
	if err != nil {
		clear(dst[:cap(dst)])
		return nil, badRecordMAC
	}
	t.seq++
	return p, nil
}

func (t *traffic) openCBC(dst []byte, typ byte, wire []byte) ([]byte, error) {
	if t.etm {
		// RFC 7366 §3 requires authenticating before any CBC decryption.
		n := len(wire) - t.suite.macLen
		if n < 0 || !hmac.Equal(t.tag(typ, wire[:n]), wire[n:]) {
			return nil, badRecordMAC
		}
		wire = wire[:n]
	}
	if len(wire) < 2*aes.BlockSize || len(wire)%aes.BlockSize != 0 {
		return nil, badRecordMAC
	}
	size := len(wire) - aes.BlockSize
	data := slices.Grow(dst[:0], size)[:size]
	t.mode(&t.dec, cipher.NewCBCDecrypter, wire[:aes.BlockSize]).CryptBlocks(data, wire[aes.BlockSize:])
	var n, ok int
	subtle.WithDataIndependentTiming(func() { n, ok = t.checkCBC(typ, data) })
	if ok != 1 {
		clear(data)
		return nil, badRecordMAC
	}
	clear(data[n:])
	return data[:n], nil
}

// checkCBC scans every possible TLS padding length, including 256. In
// MAC-then-encrypt mode it performs one complete HMAC for EACH possible
// content length. All slice bounds, HMAC block counts and tag offsets
// depend only on public record length and suite, never decrypted bytes.
// Only after this loop may the caller branch on the combined result.
func (t *traffic) checkCBC(typ byte, data []byte) (length, valid int) {
	var mac hash.Hash
	size := 0
	if !t.etm {
		mac = t.recordMAC()
		defer mac.Reset()
		defer clear(t.sum[:])
		size = mac.Size()
	}
	header := t.header(typ, 0)
	last := data[len(data)-1]
	suffixOK := 1
	for pad := 1; pad <= min(256, len(data)-size); pad++ {
		end := len(data) - pad
		n := end - size
		suffixOK &= subtle.ConstantTimeByteEq(data[end], last)
		match := suffixOK & subtle.ConstantTimeByteEq(last, byte(pad-1))
		if mac != nil {
			binary.BigEndian.PutUint16(header[11:], uint16(n))
			mac.Reset()
			mac.Write(header)
			mac.Write(data[:n])
			tag := mac.Sum(t.sum[:0])
			match &= subtle.ConstantTimeCompare(tag, data[n:end])
		}
		length = subtle.ConstantTimeSelect(match, n, length)
		valid |= match
	}
	return length, valid
}
