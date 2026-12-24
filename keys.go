package tlspsk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"slices"
)

// TLS 1.2 P_hash follows historical RFC 5246 §5 and RFC 5487 §§2, 3.1.
// RFC 9846 Appendix D leaves the literal ASCII PRF labels unchanged.
func (s suite) prf(secret []byte, label string, seed []byte, out []byte) {
	h := hmac.New(s.hash, secret)
	data := append([]byte(label), seed...)
	var a, block [sha512.Size384]byte
	defer clear(a[:])
	defer clear(block[:])
	previous := data
	for len(out) > 0 {
		h.Reset()
		h.Write(previous)
		previous = h.Sum(a[:0])
		h.Reset()
		h.Write(previous)
		h.Write(data)
		n := copy(out, h.Sum(block[:0]))
		out = out[n:]
	}
	clear(data)
}

// RFC 4279 §2. Both length-prefixed vectors have the size of the PSK.
// The first contains only zeroes. The caller still owns the original PSK.
func preliminarySecret(psk []byte) []byte {
	n := len(psk)
	p := make([]byte, 4+2*n, 4+2*maxKey)
	binary.BigEndian.PutUint16(p, uint16(n))
	binary.BigEndian.PutUint16(p[2+n:], uint16(n))
	copy(p[4+n:], psk)
	return p
}

// RFC 2104 §2. An HMAC key longer than one hash block is hashed first.
// For SHA-256 this happens at a 31-byte PSK, for SHA-384 at 63 bytes.
// Compute every possible long-key reduction on a zero-extended buffer
// and select the right one without disclosing that threshold in the
// amount of hash work. Short keys just use the zero-padded first block.
func (s suite) sessionPRFKey(psk []byte) []byte {
	p := preliminarySecret(psk)
	padded := p[:cap(p)]
	defer clear(padded)
	h := s.hash()
	key := slices.Clone(padded[:h.BlockSize()])
	var reduced [sha512.BlockSize]byte
	defer clear(reduced[:])
	subtle.WithDataIndependentTiming(func() {
		// Each extra octet of PSK increases the preliminary secret by two.
		for n := len(key) + 2; n <= len(padded); n += 2 {
			h.Reset()
			h.Write(padded[:n])
			sum := h.Sum(reduced[:0])
			copy(reduced[:], sum)
			subtle.ConstantTimeCopy(subtle.ConstantTimeEq(int32(len(p)), int32(n)), key, reduced[:len(key)])
		}
	})
	return key
}

const finishedSize = 4 + 12

type schedule struct {
	client, server                 *traffic
	clientFinished, serverFinished [finishedSize]byte
}

func (k *schedule) erase() {
	k.client.erase()
	k.server.erase()
	clear(k.clientFinished[:])
	clear(k.serverFinished[:])
}

// RFC 9846 Appendix D retains the original TLS 1.2 labels. For EMS the
// session hash ends with ClientKeyExchange. The second Finished covers
// the first, so both can be prepared before sending anything keyed.
func derive(ch clientHello, sh serverHello, psk, transcript []byte) (*schedule, error) {
	s := suiteByID(sh.suite)
	digest := s.hash()
	digest.Write(transcript)
	preliminary := s.sessionPRFKey(psk)
	var mainSecret [48]byte
	defer clear(mainSecret[:])
	if sh.ext.ems {
		s.prf(preliminary, "extended master secret", digest.Sum(nil), mainSecret[:])
	} else {
		s.prf(preliminary, "master secret", append(ch.random[:], sh.random[:]...), mainSecret[:])
	}
	clear(preliminary)
	k := new(schedule)
	s.finished(mainSecret[:], "client finished", digest, k.clientFinished[:])
	digest.Write(k.clientFinished[:])
	s.finished(mainSecret[:], "server finished", digest, k.serverFinished[:])

	// TLS 1.2 key expansion reverses the order of the hello randoms.
	m, n, v := s.macLen, s.keyLen, s.ivLen
	block := make([]byte, 2*(m+n+v))
	defer clear(block)
	s.prf(mainSecret[:], "key expansion", append(sh.random[:], ch.random[:]...), block)
	mac, keys, iv := block[:2*m], block[2*m:2*(m+n)], block[2*(m+n):]
	var err error
	k.client, err = newTraffic(s, sh.ext.etm, mac[:m], keys[:n], iv[:v])
	if err == nil {
		k.server, err = newTraffic(s, sh.ext.etm, mac[m:], keys[n:], iv[v:])
	}
	if err != nil {
		k.erase()
		return nil, err
	}
	return k, nil
}

func (s suite) finished(secret []byte, label string, digest hash.Hash, out []byte) {
	out[0], out[3] = typeFinished, 12
	s.prf(secret, label, digest.Sum(nil), out[4:])
}

// Each direction owns its MAC key and cipher. No traffic key aliases the
// short-lived key block. Go cipher implementations own their expanded keys.
func newTraffic(s suite, etm bool, mac, key, salt []byte) (*traffic, error) {
	t := &traffic{suite: s, etm: etm, mac: slices.Clone(mac)}
	if s.keyLen != 0 {
		block, err := aes.NewCipher(key)
		if err != nil {
			t.erase()
			return nil, err
		}
		if s.gcm() {
			t.aead, err = cipher.NewGCM(block)
			if err != nil {
				t.erase()
				return nil, err
			}
			copy(t.nonce[:4], salt)
		} else {
			t.block = block
		}
	}
	return t, nil
}
