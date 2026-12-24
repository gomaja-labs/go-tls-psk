package tlspsk

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"slices"
	"testing"
	"time"
)

// A finite input stream makes rejection paths and fuzzing independent
// of TCP timeouts. All emitted records are available for inspection.
type scriptedConn struct {
	*bytes.Reader
	out bytes.Buffer
}

func script(input []byte) *scriptedConn                { return &scriptedConn{Reader: bytes.NewReader(input)} }
func (s *scriptedConn) Write(p []byte) (int, error)    { return s.out.Write(p) }
func (*scriptedConn) Close() error                     { return nil }
func (*scriptedConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*scriptedConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*scriptedConn) SetDeadline(time.Time) error      { return nil }
func (*scriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (*scriptedConn) SetWriteDeadline(time.Time) error { return nil }

func frame(typ byte, p []byte) []byte {
	return append([]byte{typ, 3, 3, byte(len(p) >> 8), byte(len(p))}, p...)
}

func handshakeMessage(typ byte, body []byte) []byte { return appendHandshake(nil, typ, body) }

func exchange(typ byte, body []byte) []byte { return frame(22, handshakeMessage(typ, body)) }

func TestServerRejectsInvalidFlights(t *testing.T) {
	ch := exchange(1, bareClient())
	ck := exchange(16, appendVector(nil, testID))
	ccs := frame(20, []byte{1})
	invalidVersion := bytes.Clone(ck)
	invalidVersion[2] = 1
	for _, tc := range []struct {
		name  string
		input []byte
		alert AlertError
	}{
		{"empty", frame(22, nil), 50},
		{"length", []byte{22, 3, 3, 0x40, 1}, 22},
		{"one-over-handshake-limit", frame(22, []byte{1, 0, 0x3f, 0xfd}), 50},
		{"oversized-handshake", frame(22, []byte{1, 0, 0x40, 1}), 50},
		{"wrong-type", frame(23, []byte{1}), 10},
		{"certificate", exchange(11, nil), 10},
		{"extra-message", frame(22, append(handshakeMessage(1, bareClient()), 0)), 10},
		{"premature-ccs", slices.Concat(ch, ccs), 10},
		{"version-change", slices.Concat(ch, invalidVersion), 70},
		{"invalid-UTF8", slices.Concat(ch, exchange(16, []byte{0, 1, 255})), 47},
		{"trailing-identity", slices.Concat(ch, exchange(16, []byte{0, 0, 1})), 50},
		{"truncated-identity", slices.Concat(ch, exchange(16, []byte{0, 2, 1})), 50},
		{"extra-identity", slices.Concat(ch, frame(22, append(handshakeMessage(16, []byte{0, 0}), 1))), 10},
		{"bad-ccs", slices.Concat(ch, ck, frame(20, []byte{2})), 10},
		{"ccs-trailing", slices.Concat(ch, ck, frame(20, []byte{1, 1})), 10},
		{"second-ccs", slices.Concat(ch, ck, ccs, ccs), 10},
		{"bad-finished", slices.Concat(ch, ck, ccs, frame(22, make([]byte, 40))), 51},
		{"invalid-MFL", exchange(1, appendVector(bareClient(), extension(1, 7))), 47},
		{"RSL-below-minimum", exchange(1, appendVector(bareClient(), extension(28, 0, 63))), 47},
		{"invalid-alert", frame(21, []byte{3, 1}), 50},
		{"bad-ems", exchange(1, appendVector(bareClient(), extension(23, 1))), 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := script(tc.input)
			c := Server(transport, serverConfig(testKey))
			if err := c.Handshake(); !errors.Is(err, tc.alert) {
				t.Fatalf("got %v, want %v", err, tc.alert)
			}
			if err := c.Handshake(); !errors.Is(err, tc.alert) || c.ConnectionState().HandshakeComplete {
				t.Fatal("handshake failure was not sticky")
			}
			checkFatal(t, transport.out.Bytes(), nil, tc.alert)
		})
	}
}

func TestClientRejectsInvalidFlights(t *testing.T) {
	sh := handshakeMessage(2, appendVector(bareServer(), extension(0xff01, 0)))
	done := handshakeMessage(14, nil)
	for _, tc := range []struct {
		name string
		msg  []byte
		want AlertError
	}{
		{"certificate", handshakeMessage(11, nil), 10},
		{"non-empty-hello-request", handshakeMessage(typeHelloRequest, []byte{1}), 50},
		{"hello-request-limit", bytes.Repeat(handshakeMessage(typeHelloRequest, nil), 17), 10},
		{"omitted-renegotiation-info", handshakeMessage(2, bareServer()), 40},
		{"non-empty-done", slices.Concat(sh, handshakeMessage(14, []byte{0})), 50},
		{"bad-hint", slices.Concat(sh, handshakeMessage(12, []byte{0, 0, 1}), done), 50},
		{"certificate-request", slices.Concat(sh, handshakeMessage(13, nil)), 10},
		{"duplicate-hint", slices.Concat(sh, handshakeMessage(12, []byte{0, 0}), handshakeMessage(12, []byte{0, 0})), 10},
		{"after-done", slices.Concat(sh, done, done), 10},
		{"ticket", handshakeMessage(2, appendVector(bareServer(), extension(35))), 110},
		{"both-limits", handshakeMessage(2, appendVector(bareServer(), append(extension(1, 1), extension(28, 4, 0)...))), 47},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Split the header, then coalesce all remaining handshake messages.
			transport := script(slices.Concat(frame(22, tc.msg[:2]), frame(22, tc.msg[2:])))
			c := Client(transport, clientConfig(testKey))
			if err := c.Handshake(); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			checkFatal(t, transport.out.Bytes(), nil, tc.want)
		})
	}
}

func TestFirstFlight(t *testing.T) {
	for _, hint := range []int{0, 1, 512, 1025, maxHandshake - 6} {
		ch := clientHello{suites: []uint16{0xff, 0xae}, ext: extensions{mfl: 512, etm: true, ems: true}}
		msg := handshakeMessage(1, ch.marshal())
		var stream []byte
		for _, b := range msg {
			record := frame(22, []byte{b})
			record[2] = 1 // ClientHello record compatibility, RFC 9846 Appendix E.
			stream = append(stream, record...)
		}
		cfg := serverConfig(testKey)
		cfg.IdentityHint = bytes.Repeat([]byte{0x41}, hint)
		transport := script(stream)
		if err := Server(transport, cfg).Handshake(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal(err)
		}
		var flight []byte
		records(t, transport.out.Bytes(), func(typ byte, p []byte) {
			if typ != 22 || len(p) > 512 {
				t.Fatalf("flight type=%d len=%d", typ, len(p))
			}
			flight = append(flight, p...)
		})
		if len(flight) < 42 || flight[0] != 2 || flight[38] != 0 {
			t.Fatal("invalid ServerHello or nonempty session ID")
		}
		end := 4 + int(binary.BigEndian.Uint16(flight[2:4]))
		hello, err := parseServerHello(flight[4:end])
		if err != nil || !hello.ext.secure || hello.ext.mfl != 512 || !hello.ext.etm || !hello.ext.ems {
			t.Fatalf("extensions %+v: %v", hello.ext, err)
		}
		var want []byte
		if hint > 0 {
			want = handshakeMessage(12, appendVector(nil, cfg.IdentityHint))
		}
		want = append(want, 14, 0, 0, 0)
		if !bytes.Equal(flight[end:], want) {
			t.Fatalf("unexpected key exchange or done, hint length %d", hint)
		}
	}
}

func TestFinishedTrial(t *testing.T) {
	for _, s := range supported {
		for _, split := range []int{1, 3, 16} {
			for _, bad := range []bool{false, true} {
				t.Run(fmt.Sprintf("%04x/split%d/bad%t", s.id, split, bad), func(t *testing.T) {
					ch := clientHello{suites: []uint16{s.id}}
					sh := serverHello{suite: s.id, ext: extensions{ems: true}}
					log := slices.Concat(handshakeMessage(1, ch.marshal()), handshakeMessage(2, sh.marshal()), handshakeMessage(14, nil), handshakeMessage(16, appendVector(nil, testID)))
					sender, err := derive(ch, sh, oldKey, log)
					if err != nil {
						t.Fatal(err)
					}
					defer sender.erase()
					msg := sender.clientFinished[:]
					if bad {
						msg[15] ^= 1
					} // Valid record authentication, wrong verify_data.
					var wire []byte
					for len(msg) > 0 {
						n := min(split, len(msg))
						body, e := sender.client.seal(22, msg[:n])
						if e != nil {
							t.Fatal(e)
						}
						wire = append(wire, frame(22, body)...)
						msg = msg[n:]
					}
					transport := script(wire)
					c := Server(transport, serverConfig(testKey, oldKey))
					h := handshaker{c: c, ch: ch, sh: sh, transcript: log}
					err = h.acceptFinished(PSKResult{Keys: [][]byte{testKey, oldKey}}, nil)
					if bad {
						if !errors.Is(err, decryptError) || transport.out.Len() != 0 {
							t.Fatalf("bad Finished accepted or server sent keyed data: %v", err)
						}
						return
					}
					if err != nil || h.index != 1 || c.in.keys.seq != sender.client.seq || c.out.keys.seq != 1 {
						t.Fatalf("rotation failed at split %d: %v", split, err)
					}
					records(t, transport.out.Bytes(), func(typ byte, p []byte) {
						if typ == 20 && bytes.Equal(p, []byte{1}) {
							return
						}
						response, e := sender.server.open(typ, p)
						if typ != 22 || e != nil || !bytes.Equal(response, sender.serverFinished[:]) {
							t.Fatalf("wrong server Finished: %v", e)
						}
					})
					c.erase()
				})
			}
		}
	}
}

func TestRotationAuthenticationWork(t *testing.T) {
	// Count hash operations independently in the two slots. In particular,
	// a successful first slot must never short-circuit the second trial.
	for _, id := range []uint16{0xae, 0xaf} {
		for _, etm := range []bool{false, true} {
			ch := clientHello{suites: []uint16{id}}
			sh := serverHello{suite: id, ext: extensions{ems: true, etm: etm}}
			s := suiteByID(id)
			var baseline hashWork
			for idx, psk := range [][]byte{testKey, oldKey, []byte("absent-test-psk!")} {
				sender, err := derive(ch, sh, psk, testID)
				if err != nil {
					t.Fatal(err)
				}
				body, err := sender.client.seal(22, sender.clientFinished[:])
				sender.erase()
				if err != nil {
					t.Fatal(err)
				}
				var choices [2]*schedule
				var work [2]hashWork
				for i, key := range [][]byte{testKey, oldKey} {
					k, e := derive(ch, sh, key, testID)
					if e != nil {
						t.Fatal(e)
					}
					k.client.suite.hash = func() hash.Hash { return &countingHash{s.hash(), &work[i]} }
					choices[i] = k
				}
				stream := script(frame(22, body))
				h := handshaker{c: Server(stream, serverConfig(testKey, oldKey))}
				got, err := h.verifyClients(choices, len(choices))
				for _, k := range choices {
					k.erase()
				}
				want := [][2]int{{1, 0}, {0, 1}, {0, 0}}[idx]
				if err != nil || got != want || stream.Len() != 0 {
					t.Fatalf("%04x EtM %t: got %v, want %v, err %v", id, etm, got, want, err)
				}
				if idx == 0 {
					baseline = work[0]
				}
				if baseline.sums == 0 || work[0] != baseline || work[1] != baseline {
					t.Fatalf("%04x EtM %t slot %d: work %+v, want %+v in both slots", id, etm, idx, work, baseline)
				}
			}
		}
	}
}

func TestIdentityFailurePolicy(t *testing.T) {
	deny := false
	for _, tc := range []struct {
		name    string
		result  PSKResult
		failure error
		pinned  int
		null    bool
	}{
		{"empty", PSKResult{}, nil, 0, false},
		{"lookup-error", PSKResult{Keys: [][]byte{testKey}}, errors.New("private lookup error"), 0, false},
		{"wrong", PSKResult{Keys: [][]byte{oldKey}}, nil, 0, false},
		{"too-many", PSKResult{Keys: [][]byte{testKey, oldKey, testKey}}, nil, 0, false},
		{"short", PSKResult{Keys: [][]byte{testKey, nil}}, nil, 0, false},
		{"length-mismatch", PSKResult{Keys: [][]byte{testKey}}, nil, 32, false},
		{"NULL-policy", PSKResult{Keys: [][]byte{testKey}, AllowNULL: &deny}, nil, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := serverConfig()
			sc.PSKLength = tc.pinned
			sc.LookupPSK = func(context.Context, []byte) (PSKResult, error) { return tc.result, tc.failure }
			cc := clientConfig(testKey)
			if tc.null {
				sc.AllowNULL, cc.AllowNULL = true, true
				cc.CipherSuites = []uint16{0xb0}
			}
			s, c := pipePair(t, sc, cc)
			done := make(chan error, 1)
			go func() { done <- s.Handshake() }()
			ce, se := c.Handshake(), <-done
			if !errors.Is(ce, decryptError) || !errors.Is(se, decryptError) || c.ConnectionState().HandshakeComplete || s.ConnectionState().HandshakeComplete {
				t.Fatalf("client %v server %v", ce, se)
			}
		})
	}
}

func TestProtectedRecordLimits(t *testing.T) {
	for _, tc := range []struct {
		mfl, rsl, n, pad int
		want             error
	}{
		{0, 64, 64, 16, nil}, {0, 64, 65, 15, recordOverflow}, {0, 64, 64, 32, recordOverflow},
		{512, 0, 512, 256, nil}, {512, 0, 513, 15, recordOverflow}, {512, 0, 0, 16, nil},
	} {
		send := testTraffic(t, suiteByID(0xae), false)
		body := paddedRecord(send, make([]byte, tc.n), tc.pad, false)
		c := Client(script(frame(23, body)), nil)
		c.in = direction{keys: testTraffic(t, send.suite, false), mfl: tc.mfl, rsl: tc.rsl}
		_, got, err := c.readRecord(maxPlaintext)
		if !errors.Is(err, tc.want) || err == nil && len(got) != tc.n {
			t.Fatalf("%+v: %d bytes %v", tc, len(got), err)
		}
	}
}

// An authenticated prefix can already make the header impossible.
// Neither peer should wait for more bytes in that case.
func TestPartialFinished(t *testing.T) {
	ch := clientHello{suites: []uint16{0xa8}}
	sh := serverHello{suite: 0xa8}
	for _, bad := range [][]byte{{1}, {20, 1}, {20, 0, 1}, {20, 0, 0, 1}} {
		k, err := derive(ch, sh, testKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := k.client.seal(22, bad)
		k.erase()
		if err != nil {
			t.Fatal(err)
		}
		h := handshaker{c: Server(script(frame(22, body)), serverConfig(testKey)), ch: ch, sh: sh}
		if err = h.acceptFinished(PSKResult{Keys: [][]byte{testKey}}, nil); !errors.Is(err, decryptError) {
			t.Errorf("bad Finished header %x: %v", bad, err)
		}
	}
}

func TestClientFinishedValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  []byte
		want error
	}{
		{"type", []byte{1, 0, 0, 0}, unexpectedMessage},
		{"length-high", []byte{20, 1}, decodeError},
		{"length-middle", []byte{20, 0, 1}, decodeError},
		{"length", []byte{20, 0, 0, 1}, decodeError},
		{"extra", append([]byte{20, 0, 0, 12}, make([]byte, 13)...), unexpectedMessage},
		{"verify-data", append([]byte{20, 0, 0, 12}, make([]byte, 12)...), decryptError},
		{"split", nil, nil},
		{"hello-request", nil, nil},
		{"coalesced", nil, nil},
		{"split-coalesced", nil, nil},
		{"request-limit", nil, nil},
		{"request-overflow", bytes.Repeat(handshakeMessage(typeHelloRequest, nil), 17), unexpectedMessage},
		{"request-extra", slices.Concat(handshakeMessage(typeHelloRequest, nil), handshakeMessage(typeFinished, make([]byte, 12)), []byte{0}), unexpectedMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := pipePair(t, serverConfig(testKey), clientConfig(testKey))
			h := handshaker{c: s}
			result := make(chan error, 1)
			go func() { result <- c.Handshake() }()
			_, raw, err := h.next(1)
			if err != nil {
				t.Fatal(err)
			}
			h.ch, err = parseClientHello(raw)
			if err != nil {
				t.Fatal(err)
			}
			h.sh, err = s.cfg.negotiate(h.ch)
			if err != nil {
				t.Fatal(err)
			}
			s.setLimits(h.ch, h.sh)
			// Inject requests directly on the wire. Finished will only verify
			// if the client excluded every request from its transcript.
			request := handshakeMessage(typeHelloRequest, nil)
			if tc.name == "hello-request" {
				for _, part := range [][]byte{request[:1], request[1:]} {
					if err = s.writeRecord(recordHandshake, part); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err = h.send(2, h.sh.marshal()); err != nil {
				t.Fatal(err)
			}
			if tc.name == "hello-request" {
				done := handshakeMessage(typeServerHelloDone, nil)
				h.transcript = append(h.transcript, done...)
				if err = s.writeRecord(recordHandshake, slices.Concat(request, done, request)); err != nil {
					t.Fatal(err)
				}
			} else if err = h.send(14, nil); err != nil {
				t.Fatal(err)
			}
			if _, _, err = h.next(16); err != nil {
				t.Fatal(err)
			}
			if err = h.readCCS(); err != nil {
				t.Fatal(err)
			}
			k, err := derive(h.ch, h.sh, testKey, h.transcript)
			if err != nil {
				t.Fatal(err)
			}
			defer k.erase()
			s.in.keys = k.client
			if err = h.fill(16); err != nil {
				t.Fatal(err)
			}
			if tc.name == "hello-request" {
				if err = s.writeRecord(recordHandshake, request); err != nil {
					t.Fatal(err)
				}
			}
			if err = s.writeRecord(20, []byte{1}); err != nil {
				t.Fatal(err)
			}
			s.out.keys = k.server
			finished := k.serverFinished[:]
			var parts [][]byte
			switch tc.name {
			case "coalesced":
				parts = [][]byte{slices.Concat(request, finished)}
			case "split-coalesced":
				parts = [][]byte{request[:2], slices.Concat(request[2:], request, finished[:13]), finished[13:]}
			case "request-limit":
				parts = [][]byte{slices.Concat(bytes.Repeat(request, 16), finished)}
			case "hello-request", "split":
				if tc.name == "hello-request" {
					parts = append(parts, request)
				}
				for i := range finished {
					parts = append(parts, finished[i:i+1])
				}
			default:
				parts = [][]byte{tc.msg}
			}
			for _, part := range parts {
				if err = s.writeRecord(recordHandshake, part); err != nil {
					t.Fatal(err)
				}
			}
			if tc.want != nil {
				if err = s.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, _, err = s.readRecord(maxPlaintext); !errors.Is(err, tc.want) {
					t.Fatalf("peer alert %v, want %v", err, tc.want)
				}
			}
			if err = <-result; !errors.Is(err, tc.want) {
				t.Fatalf("client %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFinishedWireBounds(t *testing.T) {
	for _, tc := range []struct {
		typ             byte
		id              uint16
		rsl, mfl, limit int
	}{
		{recordHandshake, 0xa8, 0, 0, 40},
		{recordHandshake, 0xae, 0, 512, 320},
		{recordHandshake, 0xaf, 0, 0, 336},
		{recordHandshake, 0xaf, 64, 0, 144},
		{recordHandshake, 0xaf, 512, 0, 336},
		{recordHandshake, 0xb0, 0, 0, 48},
		{recordAlert, 0xa8, 0, 0, 88},
		{recordAlert, 0xae, 0, 512, 368},
		{recordAlert, 0xaf, 0, 0, 384},
		{recordAlert, 0xaf, 64, 0, 144},
		{recordAlert, 0xaf, 512, 0, 384},
		{recordAlert, 0xb0, 0, 0, 96},
	} {
		t.Run(fmt.Sprintf("type%d/%04x/rsl%d/mfl%d", tc.typ, tc.id, tc.rsl, tc.mfl), func(t *testing.T) {
			// A header alone must suffice for rejection. The exact limit
			// must still reach the body read, including maximal CBC padding.
			for _, extra := range []int{0, 1, 16} {
				wire := append16([]byte{tc.typ, 3, 3}, uint16(tc.limit+extra))
				if extra == 16 {
					// Include a whole extra block to exercise the hash counter.
					wire = append(wire, make([]byte, tc.limit+extra)...)
				}
				s := suiteByID(tc.id)
				var work hashWork
				s.hash = func() hash.Hash { return &countingHash{suiteByID(tc.id).hash(), &work} }
				var choices [2]*schedule
				for i := range choices {
					choices[i] = &schedule{client: testTraffic(t, s, false)}
				}
				sc := Server(script(wire), nil)
				sc.in.rsl, sc.in.mfl = tc.rsl, tc.mfl
				h := handshaker{c: sc}
				_, err := h.verifyClients(choices, len(choices))
				cc := Client(script(wire), nil)
				cc.in = direction{keys: testTraffic(t, s, false), rsl: tc.rsl, mfl: tc.mfl}
				// Once the request allowance is exhausted, both directions
				// have the same strict 16-byte Finished budget.
				client := handshaker{c: cc, helloRequests: maxHelloRequests}
				clientErr := client.fill(finishedSize)
				wantServer, wantClient := error(decryptError), error(unexpectedMessage)
				if extra == 0 {
					wantServer, wantClient = io.ErrUnexpectedEOF, io.ErrUnexpectedEOF
				} else if tc.rsl == 64 || tc.typ == recordAlert {
					wantServer, wantClient = recordOverflow, recordOverflow
				}
				if !errors.Is(err, wantServer) || !errors.Is(clientErr, wantClient) || work != (hashWork{}) {
					t.Fatalf("extra %d: server %v client %v hash work %+v", extra, err, clientErr, work)
				}
			}
		})
	}
}

func TestFinishedAlertContent(t *testing.T) {
	// CBC padding gives both lengths the same wire size. A fatal alert
	// at the start must only be processed for an in-budget record.
	s := suiteByID(0xaf)
	for _, n := range []int{64, 65} {
		payload := bytes.Repeat([]byte{2, byte(handshakeFailure)}, 33)[:n]
		wire, err := testTraffic(t, s, false).seal(recordAlert, payload)
		if err != nil {
			t.Fatal(err)
		}
		input := frame(recordAlert, wire)
		server := handshaker{c: Server(script(input), nil)}
		var choices [2]*schedule
		for i := range choices {
			choices[i] = &schedule{client: testTraffic(t, s, false)}
		}
		_, serverErr := server.verifyClients(choices, len(choices))
		client := handshaker{c: Client(script(input), nil)}
		client.c.in.keys = testTraffic(t, s, false)
		clientErr := client.fill(finishedSize)
		want := handshakeFailure
		if n > 64 {
			want = recordOverflow
		}
		if !errors.Is(serverErr, want) || !errors.Is(clientErr, want) {
			t.Fatalf("%d bytes: server %v client %v, want %v", n, serverErr, clientErr, want)
		}
		// After Finished, only the negotiated record limit applies.
		c := Client(script(input), nil)
		c.state.Store(&ConnectionState{HandshakeComplete: true})
		c.in.keys = testTraffic(t, s, false)
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, handshakeFailure) {
			t.Fatalf("%d bytes after Finished: %v", n, err)
		}
	}
}

func TestLegacyServerAlert(t *testing.T) {
	alert := []byte{21, 3, 1, 0, 2, 2, 40}
	transport := script(alert)
	c := Client(transport, clientConfig(testKey))
	if err := c.Handshake(); !errors.Is(err, handshakeFailure) || errors.Unwrap(err) == nil {
		t.Fatalf("expected peer handshake_failure, got %v", err)
	}
	records(t, transport.out.Bytes(), func(typ byte, _ []byte) {
		if typ != recordHandshake {
			t.Fatalf("replied with record %d", typ)
		}
	})
	c = Client(script(alert), nil)
	c.negotiated = true
	if _, _, err := c.readRecord(maxPlaintext); !errors.Is(err, protocolVersion) {
		t.Fatalf("post-negotiation: %v", err)
	}
}

func TestServerProtectedAlerts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		parts [][]byte
		want  error
	}{
		{"fatal", [][]byte{{2, 40}}, handshakeFailure},
		{"split fatal", [][]byte{{1, 90, 2}, {40}}, handshakeFailure},
		{"split close", [][]byte{{1}, {0}}, io.ErrUnexpectedEOF},
		{"warning then finished", [][]byte{bytes.Repeat([]byte{1, 100}, 16)}, nil},
		{"duplicate keys", [][]byte{bytes.Repeat([]byte{1, 90}, 16)}, nil},
		{"interrupted warning", [][]byte{{1}}, unexpectedMessage},
		{"warning limit", [][]byte{bytes.Repeat([]byte{1, 100}, 17)}, unexpectedMessage},
		{"wrong key", [][]byte{{2, 40}}, decryptError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch := clientConfig(testKey).offer()
			hello := handshakeMessage(typeClientHello, ch.marshal())
			peer := &flightPeer{scriptedConn: script(frame(recordHandshake, hello))}
			peer.respond = func(flight []byte) []byte {
				peer.respond = nil
				messages, protected := splitFlight(t, flight)
				if protected != nil || len(messages) < 8 || messages[0] != typeServerHello || !bytes.HasSuffix(messages, handshakeMessage(typeServerHelloDone, nil)) {
					t.Fatal("invalid server hello flight")
				}
				sh, err := parseServerHello(messages[4 : len(messages)-4])
				if err != nil {
					t.Fatal(err)
				}
				ck := handshakeMessage(typeClientKeyExchange, appendVector(nil, testID))
				k, err := derive(ch, sh, testKey, slices.Concat(hello, messages, ck))
				if err != nil {
					t.Fatal(err)
				}
				defer k.erase()
				reply := slices.Concat(frame(recordHandshake, ck), frame(recordCCS, []byte{1}))
				seal := func(typ byte, p []byte) {
					wire, err := k.client.seal(typ, p)
					if err != nil {
						t.Fatal(err)
					}
					reply = append(reply, frame(typ, wire)...)
				}
				for _, part := range tc.parts {
					seal(recordAlert, part)
				}
				if tc.want == nil || tc.name == "interrupted warning" {
					seal(recordHandshake, k.clientFinished[:])
				}
				return reply
			}
			cfg := serverConfig(oldKey, testKey)
			wantIndex := 1
			switch tc.name {
			case "wrong key":
				cfg = serverConfig(oldKey)
			case "duplicate keys":
				cfg = serverConfig(testKey, testKey)
				wantIndex = 0
			}
			s := Server(peer, cfg)
			defer func() { _ = s.Close() }()
			err := s.Handshake()
			if !errors.Is(err, tc.want) || s.ConnectionState().HandshakeComplete != (tc.want == nil) {
				t.Fatalf("handshake: %v, want %v", err, tc.want)
			}
			switch {
			case err == nil:
				if s.ConnectionState().KeyIndex != wantIndex || s.in.keys.seq != 2 {
					t.Fatal("wrong rotation slot or sequence")
				}
			case errors.Is(err, handshakeFailure):
				if errors.Unwrap(err) == nil || peer.out.Len() != 0 {
					t.Fatal("lost remote fatal alert or sent a reply")
				}
			case errors.Is(err, io.ErrUnexpectedEOF):
				if !bytes.Equal(peer.out.Bytes(), frame(recordAlert, []byte{1, 0})) {
					t.Fatal("missing or duplicate reciprocal close")
				}
			default:
				var alert AlertError
				if !errors.As(err, &alert) {
					t.Fatal(err)
				}
				checkFatal(t, peer.out.Bytes(), nil, alert)
			}
		})
	}
}

func TestClientFinishedWireBudget(t *testing.T) {
	// GCM adds 24 bytes. No body is available, so only an in-budget
	// header should cause a body read and an unexpected EOF.
	for _, tc := range []struct {
		requests int
		prefix   []byte
		limit    int
	}{
		{0, nil, 80},
		{15, []byte{typeHelloRequest, 0}, 18},
		{0, []byte{typeFinished}, 15},
	} {
		for _, extra := range []int{0, 1} {
			header := append16([]byte{recordHandshake, 3, 3}, uint16(24+tc.limit+extra))
			c := Client(script(header), nil)
			c.in.keys = testTraffic(t, suiteByID(0xa8), false)
			h := handshaker{c: c, helloRequests: tc.requests, buffered: tc.prefix}
			want := io.ErrUnexpectedEOF
			if extra != 0 {
				want = unexpectedMessage
			}
			if err := h.fill(len(tc.prefix) + 1); !errors.Is(err, want) {
				t.Fatalf("prefix %x, requests %d, extra %d: %v, want %v", tc.prefix, tc.requests, extra, err, want)
			}
		}
	}
}
