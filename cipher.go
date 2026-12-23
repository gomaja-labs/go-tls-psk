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

type traffic struct {
	suite suite
	seq   uint64
	mac   []byte
	salt  [4]byte
	block cipher.Block
	aead  cipher.AEAD
	etm   bool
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

func (t *traffic) header(typ byte, n int) [13]byte {
	var h [13]byte
	binary.BigEndian.PutUint64(h[:], t.seq)
	h[8] = typ
	binary.BigEndian.PutUint16(h[9:], VersionTLS12)
	binary.BigEndian.PutUint16(h[11:], uint16(n))
	return h
}

func (t *traffic) tag(typ byte, p []byte) []byte {
	h := hmac.New(t.suite.hash, t.mac)
	header := t.header(typ, len(p))
	h.Write(header[:])
	h.Write(p)
	return h.Sum(nil)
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
		var nonce [12]byte
		copy(nonce[:], t.salt[:])
		binary.BigEndian.PutUint64(nonce[4:], t.seq)
		header := t.header(typ, len(p))
		out = append(out, nonce[4:]...)
		out = t.aead.Seal(out, nonce[:], p, header[:])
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
	cipher.NewCBCEncrypter(t.block, out[:aes.BlockSize]).CryptBlocks(body, body)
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
		var nonce [12]byte
		copy(nonce[:], t.salt[:])
		copy(nonce[4:], wire[:8])
		header := t.header(typ, n)
		p, err = t.aead.Open(dst[:0], nonce[:], wire[8:], header[:])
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
	cipher.NewCBCDecrypter(t.block, wire[:aes.BlockSize]).CryptBlocks(data, wire[aes.BlockSize:])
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
		mac = hmac.New(t.suite.hash, t.mac)
		size = mac.Size()
	}
	header := t.header(typ, 0)
	var scratch [sha512.Size384]byte
	defer clear(scratch[:])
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
			mac.Write(header[:])
			mac.Write(data[:n])
			tag := mac.Sum(scratch[:0])
			match &= subtle.ConstantTimeCompare(tag, data[n:end])
		}
		length = subtle.ConstantTimeSelect(match, n, length)
		valid |= match
	}
	return length, valid
}
