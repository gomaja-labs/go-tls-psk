package tlspsk

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
)

// Hello body tails from the loopback peers. Replace the randoms and
// session identifiers with zeroes to keep the fixtures reproducible.
const (
	openSSLClientTail = "00000200ae01000046ff0100010000010001010016000000170000000d0030002e040305030603080708080809080a080b080408050806040105010601030302030301020103020202040205020602"
	gnuTLSClientTail  = "00000200ae0100004b001c000202000001000101ff01000100000d00220020040108090804040308070501080a0805050308080601080b0806060302010203001700000023000000050005010000000000160000"
	openSSLServerTail = "0000ae000012ff0100010000010001010016000000170000"
	gnuTLSServerTail  = "20000000000000000000000000000000000000000000000000000000000000000000ae0000130016000000170000ff01000100001c00020200"
)

func helloSeed(tb testing.TB, tail string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(tail)
	if err != nil {
		tb.Fatal(err)
	}
	return slices.Concat([]byte{3, 3}, make([]byte, 32), b)
}

func TestPeerSeeds(t *testing.T) {
	for _, tail := range []string{openSSLClientTail, gnuTLSClientTail} {
		ch, err := parseClientHello(helloSeed(t, tail))
		if err != nil || !ch.ext.etm || !ch.ext.ems || !ch.ext.secure || !slices.Equal(ch.suites, []uint16{0xae}) {
			t.Fatalf("ClientHello seed: %+v %v", ch, err)
		}
	}
	for _, tail := range []string{openSSLServerTail, gnuTLSServerTail} {
		sh, err := parseServerHello(helloSeed(t, tail))
		if err != nil || !sh.ext.etm || !sh.ext.ems || !sh.ext.secure || sh.suite != 0xae {
			t.Fatalf("ServerHello seed: %+v %v", sh, err)
		}
	}
}

func FuzzParseClientHello(f *testing.F) {
	f.Add(bareClient())
	f.Add(helloSeed(f, openSSLClientTail))
	f.Add(helloSeed(f, gnuTLSClientTail))
	f.Add(appendVector(bareClient(), extension(1, 5)))
	f.Add(appendVector(bareClient(), extension(43, 2, 3, 3)))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxHandshake {
			return
		}
		ch, err := parseClientHello(data)
		if err != nil {
			return
		}
		round, err := parseClientHello(ch.marshal())
		if err != nil || ch.random != round.random || !slices.Equal(ch.suites, round.suites) || ch.ext != round.ext {
			t.Fatalf("client hello round trip: %v", err)
		}
	})
}

func FuzzParseServerHello(f *testing.F) {
	f.Add(bareServer())
	f.Add(helloSeed(f, openSSLServerTail))
	f.Add(helloSeed(f, gnuTLSServerTail))
	f.Add(appendVector(bareServer(), append(extension(23), extension(23)...)))
	f.Add([]byte{3, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxHandshake {
			return
		}
		sh, err := parseServerHello(data)
		if err != nil {
			return
		}
		round, err := parseServerHello(sh.marshal())
		if err != nil || sh != round {
			t.Fatalf("server hello round trip: %v", err)
		}
	})
}

func FuzzRecordDecode(f *testing.F) {
	for i, s := range supported {
		for _, etm := range []bool{false, true} {
			if etm && !s.cbc() {
				continue
			}
			k := testTraffic(f, s, etm)
			body, err := k.seal(23, []byte("fragment"))
			if err != nil {
				f.Fatal(err)
			}
			empty, err := testTraffic(f, s, etm).seal(recordApplication, nil)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(byte(i), etm, frame(recordApplication, empty))
			f.Add(byte(i), etm, frame(23, body))
			body[len(body)-1] ^= 1
			f.Add(byte(i), etm, frame(23, body))
		}
	}
	f.Add(byte(0), false, []byte{23, 3, 3, 255, 255})
	f.Fuzz(func(t *testing.T, i byte, etm bool, data []byte) {
		if len(data) > maxPlaintext+2048+headerSize {
			return
		}
		s := supported[int(i)%len(supported)]
		k := testTraffic(t, s, etm && s.cbc())
		c := Client(script(data), nil)
		c.in.keys = k
		typ, plain, err := c.readRecord(maxPlaintext)
		if err != nil {
			if plain != nil {
				t.Fatal("released failed record")
			}
			return
		}
		if (len(plain) == 0 && typ != recordApplication) || len(plain) > maxPlaintext || k.seq != 1 {
			t.Fatal("invalid decoded record")
		}
		original := bytes.Clone(data[5 : 5+int(data[3])*256+int(data[4])])
		got, err := testTraffic(t, s, k.etm).open(typ, original)
		if err != nil || !bytes.Equal(plain, got) {
			t.Fatalf("inconsistent decode: %v", err)
		}
		if _, err = k.open(typ, original); !errors.Is(err, badRecordMAC) {
			t.Fatal("record replay accepted")
		}
	})
}

func FuzzServerHandshake(f *testing.F) {
	for _, tail := range []string{openSSLClientTail, gnuTLSClientTail} {
		f.Add(slices.Concat(exchange(1, helloSeed(f, tail)), exchange(16, appendVector(nil, testID)), frame(20, []byte{1}), frame(22, make([]byte, 80))))
	}
	f.Add(exchange(1, bareClient()))
	f.Add(frame(22, []byte{1, 255, 255, 255}))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4*maxHandshake {
			return
		}
		c := Server(script(data), serverConfig(testKey, oldKey))
		fuzzHandshake(t, c)
	})
}

func FuzzClientHandshake(f *testing.F) {
	for _, tail := range []string{openSSLServerTail, gnuTLSServerTail} {
		f.Add(slices.Concat(exchange(2, helloSeed(f, tail)), exchange(12, []byte{0, 1, 'x'}), exchange(14, nil), frame(20, []byte{1}), frame(22, make([]byte, 80))))
	}
	f.Add(frame(21, []byte{2, 51}))
	f.Add(exchange(2, bareServer()))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4*maxHandshake {
			return
		}
		cfg := clientConfig(testKey)
		cfg.MaxFragmentLength, cfg.RecordSizeLimit = 512, 1024
		fuzzHandshake(t, Client(script(data), cfg))
	})
}

func fuzzHandshake(t *testing.T, c *Conn) {
	t.Helper()
	err := c.HandshakeContext(t.Context())
	if (err == nil) != c.ConnectionState().HandshakeComplete {
		t.Fatal("inconsistent handshake state")
	}
	if err != nil && (c.in.keys != nil || c.out.keys != nil || c.cfg != nil) {
		t.Fatal("failed handshake retained keys")
	}
	_ = c.Close()
}
