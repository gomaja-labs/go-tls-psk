package tlspsk

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math"
	"os/exec"
	"testing"
)

func testTraffic(tb testing.TB, s suite, etm bool) *traffic {
	tb.Helper()
	k, err := newTraffic(s, etm, bytes.Repeat([]byte{1}, s.macLen), bytes.Repeat([]byte{2}, s.keyLen), bytes.Repeat([]byte{3}, s.ivLen))
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

// Synthetic peers retain individual records while composing a flight.
func (t *traffic) seal(typ byte, p []byte) ([]byte, error) {
	return t.sealInto(make([]byte, 0, t.wireLimit(len(p), true)), typ, p)
}

func TestPreliminarySecret(t *testing.T) {
	got := preliminarySecret([]byte{0xab, 0xcd, 0xef})
	want := []byte{0, 3, 0, 0, 0, 0, 3, 0xab, 0xcd, 0xef}
	if !bytes.Equal(got, want) {
		t.Fatalf("preliminary secret %x, want %x", got, want)
	}
}

func TestInteropPRF(t *testing.T) {
	requirePeer(t, "openssl")
	for _, tc := range []struct {
		id     uint16
		digest string
	}{{0xa8, "SHA256"}, {0xa9, "SHA384"}} {
		t.Run(tc.digest, func(t *testing.T) {
			secret := preliminarySecret(testKey)
			seed := bytes.Repeat([]byte{0x42}, 64)
			const label = "key expansion"
			want, err := exec.CommandContext(t.Context(), "openssl", "kdf", "-binary", "-keylen", "161", "-kdfopt", "digest:"+tc.digest, "-kdfopt", "hexsecret:"+hex.EncodeToString(secret), "-kdfopt", "hexseed:"+hex.EncodeToString(append([]byte(label), seed...)), "TLS1-PRF").Output()
			if err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 161)
			suiteByID(tc.id).prf(secret, label, seed, got)
			if !bytes.Equal(got, want) {
				t.Fatal("P_hash disagrees with OpenSSL")
			}
		})
	}
}

func TestRecordProtection(t *testing.T) {
	for _, s := range supported {
		for _, etm := range []bool{false, true} {
			if etm && !s.cbc() {
				continue
			}
			t.Run(fmt.Sprintf("%04x/EtM%t", s.id, etm), func(t *testing.T) {
				send, recv := testTraffic(t, s, etm), testTraffic(t, s, etm)
				for _, n := range []int{1, 15, 16, 17, 31, 32, 63, 64, 127, 128, 255, 256, 257, 511, 512, 16384} {
					p := bytes.Repeat([]byte{byte(n)}, n)
					wire, err := send.seal(23, p)
					if err != nil {
						t.Fatal(err)
					}
					if len(wire) > send.wireLimit(n, true) {
						t.Fatalf("expansion for %d", n)
					}
					if s.gcm() && binary.BigEndian.Uint64(wire) != recv.seq {
						t.Fatal("GCM nonce sequence")
					}
					orig := bytes.Clone(wire)
					for _, i := range []int{0, len(wire) / 2, len(wire) - 1} {
						wire[i] ^= 0x40
						if got, err := recv.open(23, wire); !errors.Is(err, badRecordMAC) || got != nil {
							t.Fatalf("altered byte %d accepted: %v", i, err)
						}
						wire[i] ^= 0x40
					}
					if _, err = recv.open(22, wire); !errors.Is(err, badRecordMAC) {
						t.Fatalf("wrong content type: %v", err)
					}
					got, err := recv.open(23, wire)
					if err != nil || !bytes.Equal(got, p) || !bytes.Equal(wire, orig) {
						t.Fatalf("round trip n=%d: %v", n, err)
					}
					if _, err = recv.open(23, wire); !errors.Is(err, badRecordMAC) {
						t.Fatalf("replayed sequence: %v", err)
					}
				}
				for n := range 64 {
					if _, err := recv.open(23, make([]byte, n)); !errors.Is(err, badRecordMAC) {
						t.Fatalf("short record n=%d: %v", n, err)
					}
				}
				send.seq, recv.seq = math.MaxUint64, math.MaxUint64
				if _, err := send.seal(23, testID); !errors.Is(err, internalError) || send.seq != math.MaxUint64 {
					t.Fatal("send sequence exhaustion")
				}
				if _, err := recv.open(23, nil); !errors.Is(err, internalError) || recv.seq != math.MaxUint64 {
					t.Fatal("receive sequence exhaustion")
				}
				mac := recv.mac
				recv.erase()
				if !bytes.Equal(mac, make([]byte, len(mac))) || recv.block != nil || recv.aead != nil ||
					recv.nonce != [12]byte{} || recv.auth != nil || recv.enc != nil || recv.dec != nil ||
					recv.sum != [48]byte{} {
					t.Fatal("traffic key retained")
				}
			})
		}
	}
}

// Build all legal CBC padding sizes independently of the sender, which
// emits only minimal padding. Recompute the outer MAC for EtM to exercise
// the padding check even on an authenticated malformed fragment.
func paddedRecord(k *traffic, p []byte, pad int, broken bool) []byte {
	data := bytes.Clone(p)
	if !k.etm {
		data = append(data, k.tag(23, p)...)
	}
	data = append(data, bytes.Repeat([]byte{byte(pad - 1)}, pad)...)
	if broken {
		data[len(data)-pad] ^= 0x80
	}
	iv := bytes.Repeat([]byte{0x77}, aes.BlockSize)
	cipher.NewCBCEncrypter(k.block, iv).CryptBlocks(data, data)
	wire := append(iv, data...)
	if k.etm {
		wire = append(wire, k.tag(23, wire)...)
	}
	return wire
}

func TestEveryCBCCount(t *testing.T) {
	for _, s := range supported {
		if !s.cbc() {
			continue
		}
		for _, etm := range []bool{true, false} {
			k := testTraffic(t, s, etm)
			for pad := 1; pad <= 256; pad++ {
				p := bytes.Repeat([]byte{0x99}, 32+(16-pad%16)%16)
				if _, err := k.open(23, paddedRecord(k, p, pad, true)); !errors.Is(err, badRecordMAC) {
					t.Fatalf("bad padding %d, EtM %t: %v", pad, etm, err)
				}
				got, err := k.open(23, paddedRecord(k, p, pad, false))
				if err != nil || !bytes.Equal(got, p) {
					t.Fatalf("valid padding %d, EtM %t: %v", pad, etm, err)
				}
			}
		}
	}
}

type hashWork struct{ writes, bytes, sums int }
type countingHash struct {
	hash.Hash
	work *hashWork
}

func (h *countingHash) Write(b []byte) (int, error) {
	h.work.writes++
	h.work.bytes += len(b)
	return h.Hash.Write(b)
}

func (h *countingHash) Sum(b []byte) []byte {
	h.work.sums++
	return h.Hash.Sum(b)
}

// Verify the amount of HMAC work for a fixed ciphertext size. This is a
// structural regression test, not a wall-clock timing assertion.
func TestCBCConstantWork(t *testing.T) {
	for _, s := range supported {
		if !s.cbc() {
			continue
		}
		k := testTraffic(t, s, false)
		var want hashWork
		for i, pad := range []int{1, 2, 15, 16, 17, 32, 63, 64, 127, 128, 129, 255, 256} {
			p := bytes.Repeat([]byte{1}, 512-pad-s.macLen)
			data := append(p, k.tag(23, p)...)
			data = append(data, bytes.Repeat([]byte{byte(pad - 1)}, pad)...)
			for fault := range 3 {
				b := bytes.Clone(data)
				if fault == 1 {
					b[len(p)] ^= 1
				}
				if fault == 2 {
					b[len(b)-1] ^= 1
				}
				var work hashWork
				counted := s
				counted.hash = func() hash.Hash { return &countingHash{s.hash(), &work} }
				reader := testTraffic(t, counted, false)
				n, ok := reader.checkCBC(23, b)
				reader.erase()
				if (ok == 1) != (fault == 0) || (ok == 1 && n != len(p)) {
					t.Fatalf("pad %d fault %d: n=%d ok=%d", pad, fault, n, ok)
				}
				if i == 0 && fault == 0 {
					want = work
				}
				if work != want || work.sums < 512 {
					t.Fatalf("pad %d, fault %d: work %+v, want %+v", pad, fault, work, want)
				}
			}
		}
	}
}

func TestEtMHeader(t *testing.T) {
	k := testTraffic(t, suiteByID(0xae), true)
	wire, err := k.seal(23, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	// RFC 7366 §3, EID 4212. 16 bytes of IV plus one encrypted block.
	if len(wire) != 64 {
		t.Fatalf("wire length %d", len(wire))
	}
	h := hmac.New(sha256.New, k.mac)
	h.Write([]byte{0, 0, 0, 0, 0, 0, 0, 0, 23, 3, 3, 0, 32})
	h.Write(wire[:32])
	if !hmac.Equal(h.Sum(nil), wire[32:]) {
		t.Fatal("EtM authenticated the wrong header or payload")
	}
}

// RFC 2104 §2 normally hashes HMAC keys longer than the hash block.
// Mixed 16/32/64-byte deployments cross that threshold. Check both
// equivalence with the standard library and the hash work in each slot.
func TestPSKLengths(t *testing.T) {
	for _, id := range []uint16{0xa8, 0xa9} {
		s := suiteByID(id)
		var wantWork hashWork
		for n := 16; n <= 64; n++ {
			key := bytes.Repeat([]byte{byte(n)}, n)
			var expected, actual [48]byte
			s.prf(preliminarySecret(key), "master secret", testID, expected[:])
			counted := s
			var work hashWork
			counted.hash = func() hash.Hash { return &countingHash{s.hash(), &work} }
			secret := counted.sessionPRFKey(key)
			if want := (4 + 2*64 - s.hash().BlockSize()) / 2; work.sums != want {
				t.Fatalf("%04x length %d: %d key reductions, want %d", id, n, work.sums, want)
			}
			counted.prf(secret, "master secret", testID, actual[:])
			clear(secret)
			if expected != actual {
				t.Fatalf("%04x length %d normalization", id, n)
			}
			if n == 16 {
				wantWork = work
			}
			if work != wantWork {
				t.Fatalf("%04x length %d work %+v, want %+v", id, n, work, wantWork)
			}
		}
	}
}

func TestGCMLimits(t *testing.T) {
	s := suiteByID(0xa8)
	send, recv := testTraffic(t, s, false), testTraffic(t, s, false)
	send.seq, recv.seq = 1<<24, 1<<24
	for _, typ := range []byte{recordApplication, recordAlert} {
		if _, err := send.seal(typ, []byte{2, 80}); !errors.Is(err, internalError) || send.seq != 1<<24 {
			t.Fatalf("unexpected record at write limit: %v", err)
		}
	}
	closeAlert := []byte{1, 0}
	body, err := send.seal(recordAlert, closeAlert)
	if err != nil {
		t.Fatal(err)
	}
	got, err := recv.open(recordAlert, body)
	if err != nil || !bytes.Equal(got, closeAlert) {
		t.Fatalf("final alert %x: %v", got, err)
	}
	if _, err = send.seal(recordAlert, closeAlert); !errors.Is(err, internalError) {
		t.Fatal("second close_notify accepted")
	}
	// A peer may still send application data above our local write limit.
	var nonce [12]byte
	copy(nonce[:4], recv.nonce[:4])
	binary.BigEndian.PutUint64(nonce[4:], recv.seq)
	aad := recv.header(recordApplication, len(testID))
	body = recv.aead.Seal(nonce[4:], nonce[:], testID, aad)
	got, err = recv.open(recordApplication, body)
	if err != nil || !bytes.Equal(got, testID) {
		t.Fatalf("peer data %x: %v", got, err)
	}
}

// Historical RFC 5246 §6.1 uses all 64 bits for TLS. Cross the 48-bit
// boundary with CBC, which has no local GCM sender cap.
func TestTLSSequenceWidth(t *testing.T) {
	s := suiteByID(TLS_PSK_WITH_AES_128_CBC_SHA256)
	send, recv := testTraffic(t, s, true), testTraffic(t, s, true)
	defer send.erase()
	defer recv.erase()
	send.seq, recv.seq = 1<<48-1, 1<<48-1
	for _, seq := range []uint64{1<<48 - 1, 1 << 48} {
		if got := binary.BigEndian.Uint64(send.header(recordApplication, len(testID))); got != seq {
			t.Fatalf("sequence in MAC header %d, want %d", got, seq)
		}
		wire, err := send.seal(recordApplication, testID)
		if err != nil {
			t.Fatal(err)
		}
		p, err := recv.open(recordApplication, wire)
		if err != nil || !bytes.Equal(p, testID) || recv.seq != seq+1 {
			t.Fatalf("sequence %d: read %q, next %d, err %v", seq, p, recv.seq, err)
		}
	}
}

func TestLargestCiphertext(t *testing.T) {
	// Historical RFC 5246 §§6.2.1, 6.2.3 and 6.2.3.2. The largest
	// possible record must fit in one Peek, including its header.
	if maxCiphertext > 1<<14+2048 {
		t.Fatal("profile exceeds the TLS 1.2 record limit")
	}
	for _, s := range supported {
		k := testTraffic(t, s, false)
		if limit := k.wireLimit(1<<14, false); limit > maxCiphertext {
			t.Fatalf("suite %04x requires %d bytes", s.id, limit)
		}
	}
	s := suiteByID(TLS_PSK_WITH_AES_256_CBC_SHA384)
	p := bytes.Repeat([]byte{0x69}, 1<<14)
	for _, etm := range []bool{false, true} {
		wire := paddedRecord(testTraffic(t, s, etm), p, 256, false)
		if len(wire) != maxCiphertext {
			t.Fatalf("largest fragment %d, buffer %d", len(wire), maxCiphertext)
		}
		c := Client(script(frame(recordApplication, wire)), nil)
		c.in.keys = testTraffic(t, s, etm)
		typ, got, err := c.readRecord(maxPlaintext)
		if err != nil || typ != recordApplication || !bytes.Equal(got, p) {
			t.Fatalf("EtM %t: type %d, length %d, err %v", etm, typ, len(got), err)
		}
		c.erase()
	}
}
