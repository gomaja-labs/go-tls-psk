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
			sender := testTraffic(f, s, etm)
			var stream []byte
			for _, levelOrCode := range []byte{1, 100} {
				part, err := sender.seal(recordAlert, []byte{levelOrCode})
				if err != nil {
					f.Fatal(err)
				}
				stream = append(stream, frame(recordAlert, part)...)
			}
			payload, err := sender.seal(recordApplication, testID)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(byte(i), etm, append(stream, frame(recordApplication, payload)...))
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
		raw := script(data)
		c := Client(raw, nil)
		c.in.keys = k
		typ, plain, err := c.readRecord(maxPlaintext)
		if err != nil {
			if plain != nil {
				t.Fatal("released failed record")
			}
			return
		}
		if (len(plain) == 0 && typ != recordApplication) || len(plain) > maxPlaintext || k.seq == 0 {
			t.Fatal("invalid decoded record")
		}
		// A successful read may have consumed preceding warning alerts.
		check := testTraffic(t, s, k.etm)
		var original, got []byte
		consumed := len(data) - raw.Len() - c.reader.Buffered()
		records(t, data[:consumed], func(rt byte, body []byte) {
			original = body
			got, err = check.open(rt, body)
			if err != nil {
				t.Fatal(err)
			}
		})
		if check.seq != k.seq || !bytes.Equal(plain, got) {
			t.Fatal("inconsistent decode")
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

// A flightPeer synthesizes each flight only after the endpoint has
// emitted its own. Exhausted input always returns EOF instead of blocking.
type flightPeer struct {
	*scriptedConn
	respond func([]byte) []byte
}

func (p *flightPeer) Read(b []byte) (int, error) {
	if p.Len() == 0 && p.respond != nil && p.out.Len() != 0 {
		flight := p.respond(p.out.Bytes())
		p.out.Reset()
		p.Reader.Reset(flight)
	}
	return p.Reader.Read(b)
}

// Keep the plaintext transcript separate from the protected records
// following ChangeCipherSpec. The latter need the derived traffic keys.
func splitFlight(t *testing.T, flight []byte) (messages []byte, protected [][]byte) {
	t.Helper()
	records(t, flight, func(typ byte, p []byte) {
		switch {
		case typ == recordCCS && protected == nil && bytes.Equal(p, []byte{1}):
			protected = [][]byte{}
		case typ != recordHandshake:
			t.Fatalf("unexpected record %d in handshake flight", typ)
		case protected == nil:
			messages = append(messages, p...)
		default:
			protected = append(protected, p)
		}
	})
	return messages, protected
}

func verifyPeerFinished(t *testing.T, rx *traffic, protected [][]byte, want []byte) {
	t.Helper()
	var got []byte
	for _, wire := range protected {
		p, err := rx.open(recordHandshake, wire)
		if err != nil || len(p) == 0 {
			t.Fatalf("invalid protected Finished fragment: %v", err)
		}
		got = append(got, p...)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("missing or incorrect outbound Finished")
	}
}

func FuzzStatefulHandshake(f *testing.F) {
	for i := range supported {
		for _, server := range []bool{false, true} {
			f.Add(server, byte(i), false, false, byte(16), byte(0), byte(5))
			f.Add(server, byte(i), true, true, byte(1), byte(0), byte(7))
		}
	}
	for mutation := byte(1); mutation <= 4; mutation++ {
		f.Add(false, byte(0), false, false, byte(8), mutation, byte(10))
	}
	f.Fuzz(func(t *testing.T, server bool, index byte, legacyMAC, noEMS bool, fragment, mutation, offset byte) {
		mutation %= 5
		s := supported[int(index)%len(supported)]
		sc, cc := serverConfig(oldKey, testKey), clientConfig(testKey)
		sc.CipherSuites, cc.CipherSuites = []uint16{s.id}, []uint16{s.id}
		sc.AllowNULL, cc.AllowNULL = s.keyLen == 0, s.keyLen == 0
		peer := &flightPeer{scriptedConn: script(nil)}
		var ch clientHello
		var sh serverHello
		var transcript []byte
		if server {
			ch = cc.offer()
			ch.ext.etm = ch.ext.etm && !legacyMAC
			ch.ext.ems = !noEMS
			ch.random[0] = offset
			transcript = handshakeMessage(typeClientHello, ch.marshal())
			peer.Reader.Reset(frame(recordHandshake, transcript))
		}
		var keys *schedule
		defer func() {
			if keys != nil {
				keys.erase()
			}
		}()
		// Read the endpoint's actual random from the observed Hello.
		peer.respond = func(flight []byte) []byte {
			messages, protected := splitFlight(t, flight)
			if protected != nil && (server || len(messages) == 0 || messages[0] != typeClientKeyExchange) {
				t.Fatal("premature ChangeCipherSpec")
			}
			if len(messages) < 4 {
				t.Fatal("missing handshake flight")
			}
			transcript = append(transcript, messages...)
			var err error
			if messages[0] == typeClientHello {
				ch, err = parseClientHello(messages[4:])
				if err != nil {
					t.Fatal(err)
				}
				sh, err = sc.negotiate(ch)
				if err != nil {
					t.Fatal(err)
				}
				sh.ext.etm = sh.ext.etm && !legacyMAC
				sh.ext.ems = !noEMS
				sh.random[0] = offset
				reply := slices.Concat(handshakeMessage(typeServerHello, sh.marshal()), handshakeMessage(typeServerHelloDone, nil))
				transcript = append(transcript, reply...)
				return frame(recordHandshake, reply)
			}
			peer.respond = nil
			var reply []byte
			if server {
				done := handshakeMessage(typeServerHelloDone, nil)
				if messages[0] != typeServerHello || !bytes.HasSuffix(messages, done) {
					t.Fatal("missing server hello or done")
				}
				sh, err = parseServerHello(messages[4 : len(messages)-len(done)])
				if err != nil {
					t.Fatal(err)
				}
				ck := handshakeMessage(typeClientKeyExchange, appendVector(nil, testID))
				transcript = append(transcript, ck...)
				reply = frame(recordHandshake, ck)
			}
			keys, err = derive(ch, sh, testKey, transcript)
			if err != nil {
				t.Fatal(err)
			}
			tx, finished := keys.server, keys.serverFinished[:]
			if server {
				tx, finished = keys.client, keys.clientFinished[:]
			} else {
				verifyPeerFinished(t, keys.client, protected, keys.clientFinished[:])
			}
			return append(reply, finishedFlight(t, tx, finished, fragment, mutation, offset)...)
		}

		cfg := cc
		if server {
			cfg = sc
		}
		c := newConn(peer, cfg, server)
		defer func() { _ = c.Close() }()
		err := c.HandshakeContext(t.Context())
		st := c.ConnectionState()
		if (err == nil) != (mutation == 0) || st.HandshakeComplete != (err == nil) {
			t.Fatalf("mutation %d: state %+v, error %v", mutation, st, err)
		}
		if err != nil {
			if c.cfg != nil || c.in.keys != nil || c.out.keys != nil {
				t.Fatal("failed handshake retained keys")
			}
			return
		}
		if server {
			messages, protected := splitFlight(t, peer.out.Bytes())
			if len(messages) != 0 {
				t.Fatal("unexpected plaintext before server Finished")
			}
			verifyPeerFinished(t, keys.server, protected, keys.serverFinished[:])
		}
		if st.CipherSuite != s.id || st.ExtendedMasterSecret == noEMS || st.EncryptThenMAC != (s.cbc() && !legacyMAC) || server && st.KeyIndex != 1 {
			t.Fatalf("wrong negotiation: %+v", st)
		}
		buf := make([]byte, len(testID))
		if n, err := c.Read(buf); err != nil || n != len(buf) || !bytes.Equal(buf, testID) {
			t.Fatalf("first application record: %d bytes, %v", n, err)
		}
	})
}

// Mutate the Finished before protection, the CCS, the final protected
// record, or its framing. Mutation zero leaves a complete valid flight.
func finishedFlight(t *testing.T, tx *traffic, finished []byte, fragment, mutation, offset byte) []byte {
	t.Helper()
	ccs := byte(1)
	switch mutation {
	case 1:
		finished[int(offset)%len(finished)] ^= 1
	case 2:
		ccs = 0
	}
	reply := frame(recordCCS, []byte{ccs})
	for len(finished) > 0 {
		n := min(len(finished), max(1, int(fragment)))
		body, err := tx.seal(recordHandshake, finished[:n])
		if err != nil {
			t.Fatal(err)
		}
		reply = append(reply, frame(recordHandshake, body)...)
		finished = finished[n:]
	}
	switch mutation {
	case 3:
		reply[len(reply)-1] ^= 1
	case 4:
		return reply[:len(reply)-1]
	}
	body, err := tx.seal(recordApplication, testID)
	if err != nil {
		t.Fatal(err)
	}
	return append(reply, frame(recordApplication, body)...)
}
