package tlspsk

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestAlertFraming(t *testing.T) {
	for _, tc := range []struct {
		name  string
		parts [][]byte
		want  error
	}{
		{"split close", [][]byte{{1}, {0}}, io.EOF},
		{"split fatal", [][]byte{{2}, {40}}, handshakeFailure},
		{"warnings then close", [][]byte{{1, 90, 1, 100, 1, 0}}, io.EOF},
		{"warning then split fatal", [][]byte{{1, 90, 2}, {40}}, handshakeFailure},
		{"fatal first", [][]byte{{2, 40, 1, 0}}, handshakeFailure},
		{"close first", [][]byte{{1, 0, 2, 40}}, io.EOF},
		{"invalid level", [][]byte{{1, 90, 3}}, decodeError},
		{"partial", [][]byte{{1}}, io.ErrUnexpectedEOF},
		{"warning limit", [][]byte{bytes.Repeat([]byte{1, 100}, 17)}, unexpectedMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := testTraffic(t, supported[0], false)
			var stream []byte
			for _, part := range tc.parts {
				wire, err := sender.seal(recordAlert, part)
				if err != nil {
					t.Fatal(err)
				}
				stream = append(stream, frame(recordAlert, wire)...)
			}
			raw := script(stream)
			c := Client(raw, nil)
			c.state.Store(&ConnectionState{HandshakeComplete: true})
			c.in.keys = testTraffic(t, sender.suite, false)
			c.out.keys = testTraffic(t, sender.suite, false)
			if _, err := c.Read(make([]byte, 1)); !errors.Is(err, tc.want) {
				t.Fatalf("read: %v, want %v", err, tc.want)
			}
			if c.alertLevel != 0 || c.warnings != 0 || c.reader != nil {
				t.Fatal("terminal read retained alert state or transport buffer")
			}
			if _, err := c.Write(testID); err == nil {
				t.Fatal("terminal alert left writer open")
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			switch {
			case errors.Is(tc.want, io.EOF):
				peer := testTraffic(t, sender.suite, false)
				records(t, raw.out.Bytes(), func(typ byte, body []byte) {
					p, err := peer.open(typ, body)
					if err != nil || typ != recordAlert || !bytes.Equal(p, []byte{1, 0}) {
						t.Fatalf("reply %x, %v", p, err)
					}
				})
				if peer.seq != 1 {
					t.Fatalf("sent %d replies", peer.seq)
				}
			case errors.Is(tc.want, handshakeFailure):
				if raw.out.Len() != 0 {
					t.Fatal("answered remote fatal alert")
				}
			}
		})
	}
}

func TestAlertFragmentInterleaving(t *testing.T) {
	c := Client(script(append(frame(recordAlert, []byte{1}), frame(recordHandshake, []byte{0})...)), nil)
	if _, _, err := c.readRecord(maxPlaintext); !errors.Is(err, unexpectedMessage) {
		t.Fatalf("interrupted alert: %v", err)
	}
}

func TestBoundedPeerClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, blocked := range []bool{false, true} {
			s, c := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
			if blocked {
				go func() { _, _ = s.Write(testID) }()
				synctest.Wait()
			}
			go func() { _ = c.CloseWrite() }()
			start := time.Now()
			if _, err := s.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatal(err)
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("reply blocked for %v", elapsed)
			}
			if _, err := s.Write(testID); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("write after peer close: %v", err)
			}
		}
	})
}

func TestAlertTimeoutAndWarningReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, c := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
		if err := s.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		send := func(typ byte, p []byte) {
			body, err := c.out.keys.seal(typ, p)
			if err == nil {
				_, err = c.raw.Write(frame(typ, body))
			}
			if err != nil {
				t.Error(err)
			}
		}
		go send(recordAlert, append(bytes.Repeat([]byte{1, 90}, 15), 1))
		var b [1]byte
		if _, err := s.Read(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) || s.alertLevel != 1 || s.warnings != 15 {
			t.Fatalf("partial warning: %v, level %d count %d", err, s.alertLevel, s.warnings)
		}
		if err := s.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		go func() {
			send(recordAlert, []byte{100})
			send(recordApplication, nil)
			send(recordAlert, bytes.Repeat([]byte{1, 100}, 16))
			send(recordApplication, []byte{'x'})
		}()
		if n, err := s.Read(b[:]); err != nil || n != 1 || b[0] != 'x' || s.alertLevel != 0 || s.warnings != 0 {
			t.Fatalf("read after warning: %d %q, %v", n, b, err)
		}
	})
}
