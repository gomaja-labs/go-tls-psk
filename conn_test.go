package tlspsk

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

var (
	testKey = []byte("0123456789abcdef")
	oldKey  = []byte("previous-testkey")
	testID  = []byte("sensor-01")
)

func serverConfig(keys ...[]byte) *Config {
	return &Config{LookupPSK: func(_ context.Context, id []byte) (PSKResult, error) {
		if !bytes.Equal(id, testID) {
			return PSKResult{}, nil
		}
		return PSKResult{Keys: keys}, nil
	}}
}

func clientConfig(key []byte) *Config {
	return &Config{Identity: testID, PSK: key}
}

func pipePair(t *testing.T, sc, cc *Config) (*Conn, *Conn) {
	t.Helper()
	l, r := net.Pipe()
	t.Cleanup(func() { _ = l.Close(); _ = r.Close() })
	deadline := time.Now().Add(5 * time.Second)
	if err := l.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := r.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	return Server(l, sc), Client(r, cc)
}

func handshakePair(t *testing.T, sc, cc *Config) (*Conn, *Conn) {
	t.Helper()
	s, c := pipePair(t, sc, cc)
	done := make(chan error, 1)
	go func() { done <- s.HandshakeContext(t.Context()) }()
	ce := c.HandshakeContext(t.Context())
	if se := <-done; se != nil || ce != nil {
		t.Fatalf("handshake server %v, client %v", se, ce)
	}
	return s, c
}

func TestRotation(t *testing.T) {
	keys := [][]byte{testKey, oldKey}
	for i, key := range keys {
		sc, cc := serverConfig(keys...), clientConfig(key)
		cc.MaxFragmentLength = 512
		sc.IdentityHint = bytes.Repeat([]byte("x"), 1300)
		s, c := handshakePair(t, sc, cc)
		for _, conn := range []*Conn{c, s} {
			st := conn.ConnectionState()
			if !st.HandshakeComplete || st.Version != 0x0303 || st.CipherSuite != 0xa8 || !bytes.Equal(st.Identity, testID) || !st.ExtendedMasterSecret || st.EncryptThenMAC || st.MaxFragmentLength != 512 {
				t.Fatalf("state %+v", st)
			}
			st.Identity[0] ^= 1
			if !bytes.Equal(conn.ConnectionState().Identity, testID) {
				t.Fatal("state aliases identity")
			}
		}
		if got := s.ConnectionState().KeyIndex; got != i {
			t.Fatalf("key index %d want %d", got, i)
		}
		p := bytes.Repeat([]byte("application data"), 1100)
		sent := make(chan error, 1)
		go func() { _, err := c.Write(p); sent <- err }()
		buf := make([]byte, len(p))
		if _, err := io.ReadFull(s, buf); err != nil {
			t.Fatal(err)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(p, buf) {
			t.Fatal("data mismatch")
		}
	}
}

func TestSimultaneousReadWrite(t *testing.T) {
	sc, cc := serverConfig(testKey), clientConfig(testKey)
	sc.RecordSizeLimit, cc.RecordSizeLimit = 73, 137
	cc.MaxFragmentLength = 512
	s, c := pipePair(t, sc, cc)
	var lookups atomic.Int32
	lookup := sc.LookupPSK
	sc.LookupPSK = func(ctx context.Context, id []byte) (PSKResult, error) { lookups.Add(1); return lookup(ctx, id) }
	a, b := bytes.Repeat([]byte{0xab}, 18001), bytes.Repeat([]byte{0xcd}, 18002)
	done := make(chan error, 8)
	start := make(chan struct{})
	for _, tc := range []struct {
		conn          *Conn
		send, receive []byte
	}{{s, a, b}, {c, b, a}} {
		go func() {
			<-start
			n, err := tc.conn.Write(tc.send)
			if err == nil && n != len(tc.send) {
				err = io.ErrShortWrite
			}
			done <- err
		}()
		go func() {
			<-start
			buf := make([]byte, len(tc.receive))
			_, err := io.ReadFull(tc.conn, buf)
			if err == nil && !bytes.Equal(buf, tc.receive) {
				err = errors.New("data mismatch")
			}
			done <- err
		}()
		go func() { <-start; done <- tc.conn.Handshake() }()
		go func() {
			<-start
			for range 64 {
				st := tc.conn.ConnectionState()
				if st.HandshakeComplete && !bytes.Equal(st.Identity, testID) {
					done <- errors.New("partial state")
					return
				}
			}
			done <- nil
		}()
	}
	close(start)
	for range 8 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if lookups.Load() != 1 {
		t.Fatalf("lookup count %d", lookups.Load())
	}
	for _, tc := range []struct {
		conn     *Conn
		limit, n int
	}{{s, 137, len(a)}, {c, 73, len(b)}} {
		state := tc.conn.ConnectionState()
		if state.RecordSizeLimit != tc.limit || state.MaxFragmentLength != 0 {
			t.Fatalf("asymmetric RSL %+v", state)
		}
		if got, want := tc.conn.out.keys.seq, uint64(1+(tc.n+tc.limit-1)/tc.limit); got != want {
			t.Fatalf("sent %d records, want %d", got, want)
		}
	}
}

// GSMA SGP.02 v4.3 §§2.4.4.1.1–2.4.4.1.2. Supply the hexadecimal TLV
// text exactly as provisioned. The TLS layer must preserve its bytes.
func TestSCP81Identity(t *testing.T) {
	const id = "800102811000000000000000000000000000000001" +
		"4F10A0000000000000000000000000000001820101830141"
	for _, suiteID := range []uint16{TLS_PSK_WITH_AES_128_GCM_SHA256, TLS_PSK_WITH_AES_128_CBC_SHA256} {
		sc := &Config{LookupPSK: func(_ context.Context, identity []byte) (PSKResult, error) {
			if string(identity) != id {
				t.Errorf("unexpected PSK identity %q", identity)
				return PSKResult{}, nil
			}
			return PSKResult{Keys: [][]byte{testKey}}, nil
		}}
		cc := &Config{Identity: []byte(id), PSK: testKey, CipherSuites: []uint16{suiteID}}
		s, c := handshakePair(t, sc, cc)
		for _, peer := range []*Conn{s, c} {
			st := peer.ConnectionState()
			if st.Version != VersionTLS12 || st.CipherSuite != suiteID || string(st.Identity) != id {
				t.Fatalf("suite %04x: unexpected state %+v", suiteID, st)
			}
		}
	}
}

func TestReadTimeoutPreservesRecord(t *testing.T) {
	s, c := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
	for _, split := range []int{2, 7} {
		body, err := c.out.keys.seal(23, []byte("payload"))
		if err != nil {
			t.Fatal(err)
		}
		wire := frame(23, body)
		done := make(chan error, 1)
		go func() {
			if _, e := c.raw.Write(wire[:split]); e != nil {
				done <- e
				return
			}
			done <- s.SetReadDeadline(time.Now().Add(-time.Second))
		}()
		var buf [7]byte
		if n, err := s.Read(buf[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("split %d timeout: %d %v", split, n, err)
		}
		if err = <-done; err != nil {
			t.Fatal(err)
		}
		if err = s.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		go func() { _, e := c.raw.Write(wire[split:]); done <- e }()
		if _, err = io.ReadFull(s, buf[:]); err != nil || string(buf[:]) != "payload" {
			t.Fatalf("retry %q %v", buf, err)
		}
		if err = <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestCloseNotifyAndKeyErasure(t *testing.T) {
	key := bytes.Clone(testKey)
	sc, cc := serverConfig(key), clientConfig(key)
	cc.CipherSuites = []uint16{0xaf}
	s, c := handshakePair(t, sc, cc)
	si, so, ci, co := s.in.keys.mac, s.out.keys.mac, c.in.keys.mac, c.out.keys.mac
	if len(si) != 48 || !bytes.Equal(key, testKey) {
		t.Fatal("unexpected key ownership")
	}
	if n, err := c.Write(nil); n != 0 || err != nil {
		t.Fatalf("empty Write %d %v", n, err)
	}
	if n, err := c.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty Read %d %v", n, err)
	}
	// The initiator keeps reading after CloseWrite to receive the reply.
	done := make(chan error, 1)
	go func() {
		if err := s.CloseWrite(); err != nil {
			done <- err
			return
		}
		_, err := s.Read(make([]byte, 1))
		done <- err
	}()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("close_notify: %v", err)
	}
	if err := <-done; !errors.Is(err, io.EOF) {
		t.Fatalf("reciprocal close_notify: %v", err)
	}
	for _, conn := range []*Conn{c, s} {
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("second read: %v", err)
		}
		if _, err := conn.Write(testID); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("write after close: %v", err)
		}
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if conn.in.keys != nil || conn.out.keys != nil {
			t.Fatal("peer closure retained traffic keys")
		}

		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		if err := conn.Close(); !errors.Is(err, net.ErrClosed) {
			t.Fatal("double close")
		}
		if err := conn.CloseWrite(); !errors.Is(err, net.ErrClosed) {
			t.Fatal("CloseWrite after Close")
		}
		if err := conn.Handshake(); !errors.Is(err, net.ErrClosed) {
			t.Fatal("handshake after Close")
		}
		if conn.in.keys != nil || conn.out.keys != nil || conn.cfg != nil {
			t.Fatal("retained key references")
		}
	}
	for _, mac := range [][]byte{si, so, ci, co} {
		if !bytes.Equal(mac, make([]byte, 48)) {
			t.Fatal("MAC not cleared")
		}
	}
	if !bytes.Equal(key, testKey) {
		t.Fatal("caller PSK modified")
	}
}

func TestHandshakeCancellation(t *testing.T) {
	for _, closeConn := range []bool{false, true} {
		waiting := make(chan struct{})
		sc := &Config{LookupPSK: func(ctx context.Context, _ []byte) (PSKResult, error) {
			close(waiting)
			<-ctx.Done()
			return PSKResult{}, ctx.Err()
		}}
		s, c := pipePair(t, sc, clientConfig(testKey))
		if s.CloseWrite() == nil {
			t.Fatal("premature CloseWrite")
		}
		ctx, cancel := context.WithCancel(t.Context())
		sd, cd := make(chan error, 1), make(chan error, 1)
		go func() { sd <- s.HandshakeContext(ctx) }()
		go func() { cd <- c.Handshake() }()
		select {
		case <-waiting:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("lookup not called")
		}
		abandoned, stop := context.WithCancel(t.Context())
		stop()
		if err := s.HandshakeContext(abandoned); !errors.Is(err, context.Canceled) {
			cancel()
			t.Fatalf("waiter: %v", err)
		}
		want := context.Canceled
		if closeConn {
			want = net.ErrClosed
			_ = s.Close()
		}
		cancel()
		if err := <-sd; !errors.Is(err, want) {
			t.Fatalf("initiator %v want %v", err, want)
		}
		if err := <-cd; err == nil {
			t.Fatal("peer accepted canceled handshake")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s, _ := pipePair(t, serverConfig(testKey), clientConfig(testKey))
	if err := s.HandshakeContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestListenAndDial(t *testing.T) {
	if _, err := Listen("tcp", "127.0.0.1:0", nil); err == nil {
		t.Fatal("unconfigured listener")
	}
	if _, err := Dial("tcp", "127.0.0.1:0", nil); err == nil {
		t.Fatal("unconfigured dial")
	}
	if _, err := Listen("bad", "", serverConfig()); err == nil {
		t.Fatal("invalid network")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := DialContext(ctx, "tcp", "127.0.0.1:0", clientConfig(testKey)); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled dial: %v", err)
	}
	l, err := Listen("tcp4", "127.0.0.1:0", serverConfig(testKey))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	done := make(chan error, 1)
	go func() {
		raw, e := l.Accept()
		if e != nil {
			done <- e
			return
		}
		defer func() { _ = raw.Close() }()
		if e = raw.SetDeadline(time.Now().Add(5 * time.Second)); e != nil {
			done <- e
			return
		}
		buf := make([]byte, len(testID))
		if _, e = io.ReadFull(raw, buf); e == nil {
			_, e = raw.Write(buf)
		}
		done <- e
	}()
	c, err := Dial("tcp4", l.Addr().String(), clientConfig(testKey))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if c.RemoteAddr().String() != l.Addr().String() || c.LocalAddr() == nil || !c.ConnectionState().HandshakeComplete {
		t.Fatal("dial incomplete")
	}
	if err = c.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write(testID); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, testID) {
		t.Fatalf("echo %q, %v", got, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept on closed listener: %v", err)
	}
}

func TestRefuseRenegotiation(t *testing.T) {
	for _, typ := range []byte{22, 20} {
		s, c := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
		done := make(chan error, 1)
		go func() { _, err := s.Read(make([]byte, 1)); done <- err }()
		if err := c.writeRecord(typ, handshakeMessage(1, bareClient())); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, unexpectedMessage) {
			t.Fatalf("peer alert %v", err)
		}
		if err := <-done; !errors.Is(err, unexpectedMessage) {
			t.Fatalf("server rejection %v", err)
		}
		if _, err := s.Write(testID); !errors.Is(err, unexpectedMessage) {
			t.Fatalf("write after fatal alert %v", err)
		}
	}
}

func TestTruncationAndWriteFailure(t *testing.T) {
	s, c := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
	if err := c.raw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(make([]byte, 8)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncation %v", err)
	}
	s, c = handshakePair(t, serverConfig(testKey), clientConfig(testKey))
	if err := s.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if n, err := s.Write(testID); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write timeout %d %v", n, err)
		}
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
}

func TestTerminalWriteCleanup(t *testing.T) {
	raw := &failingWriter{script(nil), 1}
	c := Client(raw, nil)
	c.state.Store(&ConnectionState{HandshakeComplete: true})
	c.in.keys = testTraffic(t, suiteByID(0xaf), true)
	c.out.keys = testTraffic(t, suiteByID(0xaf), true)
	inKey, outKey := c.in.keys.mac, c.out.keys.mac
	sender := testTraffic(t, suiteByID(0xaf), true)
	body, err := sender.seal(recordApplication, testID)
	if err != nil {
		t.Fatal(err)
	}
	raw.Reader.Reset(frame(recordApplication, body))
	if _, err = c.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	pending := c.pending
	if _, err = c.Write(testID); err != nil {
		t.Fatal(err)
	}
	_, err = c.Write(testID)
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write failure: %v", err)
	}
	if c.in.keys != nil || c.out.keys != nil || c.reader != nil || c.pending != nil ||
		c.in.scratch != nil || c.out.scratch != nil {
		t.Fatal("terminal write retained traffic state")
	}
	for _, buf := range [][]byte{pending, inKey, outKey} {
		if len(buf) == 0 || !bytes.Equal(buf, make([]byte, len(buf))) {
			t.Fatal("pending plaintext or MAC key not cleared")
		}
	}
	if n, err := c.Read(make([]byte, 1)); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after terminal write: %d, %v", n, err)
	}
}

func TestCloseWriteReleasesWriter(t *testing.T) {
	s := suiteByID(0xae)
	sender := testTraffic(t, s, true)
	wire, err := sender.seal(recordApplication, testID)
	if err != nil {
		t.Fatal(err)
	}
	c := Client(script(frame(recordApplication, wire)), nil)
	c.state.Store(&ConnectionState{HandshakeComplete: true})
	c.in.keys, c.out.keys = testTraffic(t, s, true), testTraffic(t, s, true)
	defer func() { _ = c.Close() }()
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if c.out.keys != nil || c.out.scratch != nil {
		t.Fatal("close_notify retained writer state")
	}
	buf := make([]byte, len(testID))
	if _, err := io.ReadFull(c, buf); err != nil || !bytes.Equal(buf, testID) {
		t.Fatalf("half-closed read %q, %v", buf, err)
	}
}

func TestWriteDeadlineInterruptsBlockedRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
		read, write := make(chan error, 1), make(chan error, 1)
		go func() { _, err := s.Read(make([]byte, 1)); read <- err }()
		go func() {
			_, err := s.Write(testID)
			write <- err
		}()
		synctest.Wait()
		start := time.Now()
		if err := s.SetWriteDeadline(start.Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if err := <-write; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write: %v", err)
		}
		if err := <-read; err == nil || time.Since(start) != time.Millisecond {
			t.Fatalf("blocked read after %v: %v", time.Since(start), err)
		}
		if s.in.keys != nil || s.out.keys != nil {
			t.Fatal("terminal deadline retained traffic keys")
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

// Losing the alert must not lose data the peer already sent.
func TestCloseWriteFailureKeepsReads(t *testing.T) {
	s, c := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
	sent := make(chan error, 1)
	go func() { _, err := c.Write(testID); sent <- err }()
	if err := s.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.CloseWrite(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("close_notify: %v", err)
	}
	buf := make([]byte, len(testID))
	if _, err := io.ReadFull(s, buf); err != nil || !bytes.Equal(buf, testID) {
		t.Fatalf("read after failed close_notify: %q, %v", buf, err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

type panickingConn struct{ *scriptedConn }

func (panickingConn) Write([]byte) (int, error) { panic("transport failure") }

// An application may recover from a transport panic and then close.
func TestCloseAfterTransportPanic(t *testing.T) {
	for name, op := range map[string]func(*Conn){
		"write":       func(c *Conn) { _, _ = c.Write(testID) },
		"close write": func(c *Conn) { _ = c.CloseWrite() },
	} {
		c := Client(panickingConn{script(nil)}, nil)
		c.state.Store(&ConnectionState{HandshakeComplete: true})
		c.out.keys = testTraffic(t, supported[0], false)
		func() {
			defer func() { _ = recover() }()
			op(c)
		}()
		if !c.writeMu.TryLock() {
			t.Fatalf("%s: write lock leaked, Close would block forever", name)
		}
		c.writeMu.Unlock()
	}
}

func TestReadFailurePreservesWriteError(t *testing.T) {
	c := Client(script(nil), nil)
	c.state.Store(&ConnectionState{HandshakeComplete: true})
	c.writeErr = io.ErrClosedPipe
	c.abortRead(unexpectedMessage)
	if _, err := c.Write(testID); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write failure replaced by %v", err)
	}
}

type signaledConn struct {
	net.Conn
	read, write chan struct{}
}

func (s *signaledConn) Read(p []byte) (int, error) {
	select {
	case s.read <- struct{}{}:
	default:
	}
	return s.Conn.Read(p)
}
func (s *signaledConn) Write(p []byte) (int, error) {
	select {
	case s.write <- struct{}{}:
	default:
	}
	return s.Conn.Write(p)
}

func TestCloseUnblocksBothDirections(t *testing.T) {
	l, r := net.Pipe()
	t.Cleanup(func() { _ = l.Close(); _ = r.Close() })
	tap := &signaledConn{Conn: l}
	s, c := Server(tap, serverConfig(testKey)), Client(r, clientConfig(testKey))
	if err := s.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { done <- c.Handshake() }()
	if err := s.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	tap.read, tap.write = make(chan struct{}, 1), make(chan struct{}, 1)
	go func() { _, err := s.Read(make([]byte, 1)); done <- err }()
	go func() { _, err := s.Write(testID); done <- err }()
	for _, started := range []chan struct{}{tap.read, tap.write} {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("transport I/O did not start")
		}
	}
	closed := make(chan struct{})
	go func() { _ = s.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close blocked behind I/O")
	}
	for range 2 {
		if err := <-done; err == nil {
			t.Fatal("blocked I/O returned success")
		}
	}
	if s.in.keys != nil || s.out.keys != nil {
		t.Fatal("close retained traffic keys")
	}
}

func TestLiveRotation(t *testing.T) {
	// Publish immutable snapshots. A connection established before the
	// rotation must keep working after the old key leaves the lookup table.
	var current atomic.Pointer[PSKResult]
	current.Store(&PSKResult{Keys: [][]byte{oldKey}})
	sc := &Config{LookupPSK: func(_ context.Context, id []byte) (PSKResult, error) {
		if !bytes.Equal(id, testID) {
			return PSKResult{}, nil
		}
		id[0] ^= 1 // A callback must not alias the transcript or state.
		return *current.Load(), nil
	}}
	s, c := handshakePair(t, sc, clientConfig(oldKey))
	next := bytes.Repeat([]byte{0xd7}, 64)
	current.Store(&PSKResult{Keys: [][]byte{next, oldKey}})
	for i, key := range [][]byte{next, oldKey} {
		peer, _ := handshakePair(t, sc, clientConfig(key))
		st := peer.ConnectionState()
		if st.KeyIndex != i || !bytes.Equal(st.Identity, testID) {
			t.Fatalf("rotation state %+v", st)
		}
	}
	current.Store(&PSKResult{Keys: [][]byte{next}})
	stale, peer := pipePair(t, sc, clientConfig(oldKey))
	done := make(chan error, 1)
	go func() { done <- stale.Handshake() }()
	if err := peer.Handshake(); !errors.Is(err, decryptError) {
		t.Fatalf("retired key %v", err)
	}
	if err := <-done; !errors.Is(err, decryptError) {
		t.Fatal(err)
	}
	go func() { _, err := c.Write(testID); done <- err }()
	buf := make([]byte, len(testID))
	if _, err := io.ReadFull(s, buf); err != nil || !bytes.Equal(buf, testID) {
		t.Fatalf("existing connection %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	current.Store(&PSKResult{Keys: [][]byte{next, next}})
	duplicate, _ := handshakePair(t, sc, clientConfig(next))
	if duplicate.ConnectionState().KeyIndex != 0 {
		t.Fatal("first candidate lost precedence")
	}
}

func TestEmptyApplicationRecords(t *testing.T) {
	sender := testTraffic(t, suiteByID(0xa8), false)
	var stream []byte
	add := func(plain []byte) {
		body, err := sender.seal(recordApplication, plain)
		if err != nil {
			t.Fatal(err)
		}
		stream = append(stream, frame(recordApplication, body)...)
	}
	for range 2 {
		for range 16 {
			add(nil)
		}
		add([]byte("ok"))
	}
	for range 17 {
		add(nil)
	}
	raw := script(stream)
	c := Client(raw, nil)
	c.state.Store(&ConnectionState{HandshakeComplete: true})
	c.in.keys = testTraffic(t, sender.suite, false)
	c.out.keys = testTraffic(t, sender.suite, false)
	var b [1]byte
	for _, want := range []byte("okok") {
		n, err := c.Read(b[:])
		if n != 1 || err != nil || b[0] != want {
			t.Fatalf("read %d, %q, %v, want %q", n, b, err, want)
		}
		if want == 'k' && c.pending != nil {
			t.Fatal("retained drained record")
		}
	}
	for range 2 {
		if n, err := c.Read(b[:]); n != 0 || !errors.Is(err, unexpectedMessage) {
			t.Fatalf("excess empty records: %d, %v", n, err)
		}
	}
	checkFatal(t, raw.out.Bytes(), testTraffic(t, sender.suite, false), unexpectedMessage)
}

func TestEmptyControlRecords(t *testing.T) {
	for _, typ := range []byte{recordAlert, recordCCS, recordHandshake} {
		s := suiteByID(0xae)
		body, err := testTraffic(t, s, false).seal(typ, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := Client(script(frame(typ, body)), nil)
		c.in.keys = testTraffic(t, s, false)
		if _, _, err = c.readRecord(maxPlaintext); !errors.Is(err, unexpectedMessage) {
			t.Fatalf("type %d: %v", typ, err)
		}
	}
}

func TestGCMWriteExhaustion(t *testing.T) {
	s, c := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
	w := capture(t, s.raw)
	s.raw = w
	s.out.keys.seq, c.in.keys.seq = 1<<24-1, 1<<24-1
	done := make(chan error, 1)
	go func() {
		n, err := s.Write(make([]byte, maxPlaintext+1))
		if n != maxPlaintext {
			t.Errorf("wrote %d bytes", n)
		}
		done <- err
	}()
	data, err := io.ReadAll(c)
	if err != nil || len(data) != maxPlaintext || c.in.keys != nil {
		t.Fatalf("read %d bytes, %v", len(data), err)
	}
	if err = <-done; !errors.Is(err, internalError) {
		t.Fatalf("exhausted write: %v", err)
	}
	var types []byte
	records(t, w.outgoing.Bytes(), func(typ byte, body []byte) {
		if len(body) < 8 || binary.BigEndian.Uint64(body) != uint64(gcmWriteLimit-1+len(types)) {
			t.Fatal("wrong explicit nonce at the GCM limit")
		}
		types = append(types, typ)
	})
	if !bytes.Equal(types, []byte{recordApplication, recordAlert}) || s.out.keys != nil {
		t.Fatal("expected one final alert and release of the GCM key")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
}

type closeRecorder struct {
	net.Conn
	closes         atomic.Int32
	writeDeadlines atomic.Int32
}

func (r *closeRecorder) Close() error {
	if r.closes.Add(1) != 1 {
		return net.ErrClosed
	}
	return r.Conn.Close()
}

func (r *closeRecorder) SetWriteDeadline(d time.Time) error {
	r.writeDeadlines.Add(1)
	return r.Conn.SetWriteDeadline(d)
}

func TestTerminalClose(t *testing.T) {
	for _, op := range []string{"close", "fatal", "write", "read", "handshake", "half-closed"} {
		t.Run(op, func(t *testing.T) {
			raw := &closeRecorder{Conn: script(nil)}
			c := Client(raw, clientConfig(testKey))
			if err := c.SetWriteDeadline(time.Now().Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
			if op != "handshake" {
				c.state.Store(&ConnectionState{HandshakeComplete: true})
				c.in.keys = testTraffic(t, suiteByID(0xa8), false)
				c.out.keys = testTraffic(t, suiteByID(0xa8), false)
			}
			switch op {
			case "fatal":
				c.abortRead(unexpectedMessage)
			case "write":
				c.out.keys.seq = 1 << 24
				if _, err := c.Write(testID); !errors.Is(err, internalError) {
					t.Fatal(err)
				}
			case "read":
				if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatal(err)
				}
			case "handshake":
				if err := c.Handshake(); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
			case "half-closed":
				if err := c.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.Close(); err != nil {
				t.Errorf("first Close: %v", err)
			}
			if got := raw.closes.Load(); got != 1 {
				t.Errorf("closed transport %d times", got)
			}
			if got := raw.writeDeadlines.Load(); got != 1 {
				t.Errorf("changed caller deadline %d times", got-1)
			}
		})
	}
}

func TestCloseWaitsForHandshakeCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		sc := &Config{LookupPSK: func(ctx context.Context, _ []byte) (PSKResult, error) {
			<-ctx.Done()
			<-release
			return PSKResult{}, ctx.Err()
		}}
		s, c := pipePair(t, sc, clientConfig(testKey))
		go func() { _ = c.Handshake() }()
		go func() { _ = s.Handshake() }()
		synctest.Wait()
		done := make(chan error, 1)
		go func() { done <- s.Close() }()
		synctest.Wait()
		if len(done) != 0 {
			t.Error("Close returned before lookup finished")
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if s.cfg != nil || s.in.keys != nil || s.out.keys != nil || !errors.Is(s.hsErr, net.ErrClosed) {
			t.Fatal("incomplete handshake cleanup")
		}
	})
}

func TestCloseInterruptsReadBeforeAlert(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, c := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
		read, closed := make(chan error, 1), make(chan error, 1)
		go func() { _, err := s.Read(make([]byte, 1)); read <- err }()
		synctest.Wait()
		start := time.Now()
		go func() { closed <- s.Close() }()
		if err := <-read; !errors.Is(err, net.ErrClosed) || time.Since(start) != 0 {
			t.Fatalf("read returned %v after %v", err, time.Since(start))
		}
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("peer: %v", err)
		}
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
	})
}

func TestFinalAlertDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, fatal := range []bool{false, true} {
			for _, limit := range []time.Duration{-time.Second, 25 * time.Millisecond, time.Minute} {
				s, _ := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
				start := time.Now()
				if err := s.SetDeadline(start.Add(limit)); err != nil {
					t.Fatal(err)
				}
				if fatal {
					s.abortRead(unexpectedMessage)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				if got, want := time.Since(start), min(time.Second, max(0, limit)); got != want {
					t.Fatalf("fatal %t deadline %v: elapsed %v, want %v", fatal, limit, got, want)
				}
			}
		}
	})
}

func TestEmptyLimitSurvivesTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, c := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
		send := func(n int) {
			for range n {
				body, err := c.out.keys.seal(recordApplication, nil)
				if err != nil {
					t.Error(err)
					return
				}
				if _, err = c.raw.Write(frame(recordApplication, body)); err != nil {
					t.Error(err)
					return
				}
			}
		}
		if err := s.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		go send(16)
		if _, err := s.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("first read: %v", err)
		}
		synctest.Wait()
		if err := s.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		go send(1)
		if _, err := s.Read(make([]byte, 1)); !errors.Is(err, unexpectedMessage) {
			t.Fatalf("after timeout: %v", err)
		}
	})
}

func TestLookupTransportDeadline(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*Conn, time.Time) error
	}{
		{"both", (*Conn).SetDeadline},
		{"read", (*Conn).SetReadDeadline},
		{"write", (*Conn).SetWriteDeadline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := make(chan context.Context, 1)
				sc := &Config{LookupPSK: func(ctx context.Context, _ []byte) (PSKResult, error) {
					started <- ctx
					<-ctx.Done()
					return PSKResult{}, ctx.Err()
				}}
				s, c := pipePair(t, sc, clientConfig(testKey))
				set := func(d time.Time) {
					if err := tc.set(s, d); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
					t.Fatal(err)
				}
				set(time.Now().Add(time.Second))
				go func() { _ = c.Handshake() }()
				done := make(chan error, 1)
				go func() {
					if tc.name == "write" {
						_, err := s.Write(testID)
						done <- err
					} else {
						_, err := s.Read(make([]byte, 1))
						done <- err
					}
				}()
				ctx := <-started
				set(time.Now().Add(2 * time.Second))
				time.Sleep(1500 * time.Millisecond)
				set(time.Time{})
				time.Sleep(time.Second)
				if ctx.Err() != nil {
					t.Fatal("stale deadline canceled lookup")
				}
				set(time.Now().Add(10 * time.Millisecond))
				time.Sleep(11 * time.Millisecond)
				synctest.Wait()
				if !errors.Is(context.Cause(ctx), os.ErrDeadlineExceeded) {
					_ = s.Close()
					t.Fatalf("lookup cause: %v", context.Cause(ctx))
				}
				if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("implicit handshake: %v", err)
				}
			})
		})
	}
}

type failingWriter struct {
	*scriptedConn
	short int
}

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.out.Len() == 0 {
		return w.out.Write(p)
	}
	n, _ := w.out.Write(p[:len(p)-w.short])
	return n, io.ErrClosedPipe
}

func TestWriteCountOnTransportError(t *testing.T) {
	for _, short := range []int{0, 1} {
		raw := &failingWriter{script(nil), short}
		c := Client(raw, nil)
		c.state.Store(&ConnectionState{HandshakeComplete: true})
		c.out = direction{keys: testTraffic(t, supported[0], false), rsl: 64}
		want := 128
		if short != 0 {
			want = 64
		}
		if n, err := c.Write(make([]byte, 150)); n != want || !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("short by %d bytes: got %d, %v, want %d, closed pipe", short, n, err, want)
		}
		if n, err := c.Write(testID); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("retry: %d %v", n, err)
		}
	}
}

func TestRecordBufferOwnership(t *testing.T) {
	for _, s := range supported {
		for _, etm := range []bool{false, true} {
			if etm && !s.cbc() {
				continue
			}
			testRecordBufferOwnership(t, s, etm)
		}
	}
}

func testRecordBufferOwnership(t *testing.T, s suite, etm bool) {
	t.Helper()
	sender := testTraffic(t, s, etm)
	var stream []byte
	for _, p := range [][]byte{testID, oldKey, testKey} {
		wire, err := sender.seal(recordApplication, p)
		if err != nil {
			t.Fatal(err)
		}
		stream = append(stream, frame(recordApplication, wire)...)
	}
	c := Client(script(stream), nil)
	c.state.Store(&ConnectionState{HandshakeComplete: true})
	c.in.keys = testTraffic(t, s, etm)
	c.out.keys = testTraffic(t, s, etm)
	_, owned, err := c.readRecord(maxPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, len(oldKey))
	if _, err := io.ReadFull(c, first); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	input := bytes.Clone(testKey)
	if _, err := c.Write(input); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.pending, testKey[1:]) {
		t.Fatal("write disturbed pending plaintext")
	}
	in, out := c.in.scratch[:cap(c.in.scratch)], c.out.scratch[:cap(c.out.scratch)]
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if c.in.scratch != nil || c.out.scratch != nil || !bytes.Equal(in, make([]byte, len(in))) || !bytes.Equal(out, make([]byte, len(out))) {
		t.Fatal("close retained record storage or data")
	}
	if !bytes.Equal(owned, testID) || !bytes.Equal(first, oldKey) || !bytes.Equal(input, testKey) {
		t.Fatalf("caller-owned bytes changed for suite %04x EtM %t", s.id, etm)
	}
}

func TestPostHandshakeHelloRequest(t *testing.T) {
	s, c := handshakePair(t, serverConfig(testKey), clientConfig(testKey))
	done := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); done <- err }()
	if err := s.writeRecord(recordHandshake, handshakeMessage(typeHelloRequest, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(make([]byte, 1)); !errors.Is(err, unexpectedMessage) {
		t.Fatalf("peer alert: %v", err)
	}
	if err := <-done; !errors.Is(err, unexpectedMessage) {
		t.Fatalf("client: %v", err)
	}
}

func TestLookupCancellationSource(t *testing.T) {
	for _, tc := range []struct {
		name      string
		transport time.Duration
		want      error
	}{
		{"caller cause", 0, context.Canceled},
		{"caller deadline", 2 * time.Second, context.DeadlineExceeded},
		{"transport deadline", time.Second / 2, os.ErrDeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				deadline := start.Add(time.Second)
				parent, stop := context.WithDeadline(t.Context(), deadline)
				defer stop()
				ctx, cancel := context.WithCancelCause(parent)
				defer cancel(nil)
				started := make(chan context.Context, 1)
				sc := &Config{LookupPSK: func(lookup context.Context, _ []byte) (PSKResult, error) {
					started <- lookup
					<-lookup.Done()
					return PSKResult{}, lookup.Err()
				}}
				s, c := pipePair(t, sc, clientConfig(testKey))
				go func() { _ = c.Handshake() }()
				done := make(chan error, 1)
				go func() { done <- s.HandshakeContext(ctx) }()
				lookup := <-started
				if tc.transport == 0 {
					cancel(os.ErrDeadlineExceeded)
				} else if err := s.SetReadDeadline(start.Add(tc.transport)); err != nil {
					t.Fatal(err)
				}
				if got, ok := lookup.Deadline(); !ok || !got.Equal(deadline) {
					t.Fatalf("lookup deadline %v, want %v", got, deadline)
				}
				if err := <-done; !errors.Is(err, tc.want) || time.Since(start) != min(time.Second, tc.transport) {
					t.Fatalf("handshake returned %v after %v, want %v", err, time.Since(start), tc.want)
				}
			})
		})
	}
}

type handshakeEOFWriter struct {
	*scriptedConn
	partialErr error
	writes     int
}

func (w *handshakeEOFWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.partialErr != nil {
		return len(p) - 1, w.partialErr
	}
	return 0, io.EOF
}

func TestHandshakeWriteEOF(t *testing.T) {
	for _, writeErr := range []error{io.EOF, &net.OpError{Op: "write", Err: io.EOF}} {
		raw := &handshakeEOFWriter{scriptedConn: script(nil), partialErr: writeErr}
		c := Client(raw, clientConfig(testKey))
		if err := c.Handshake(); !errors.Is(err, io.ErrUnexpectedEOF) || raw.writes != 1 {
			t.Fatalf("partial ClientHello (%v): %v, %d writes", writeErr, err, raw.writes)
		}
	}
}

func TestReadAllHandshakeWriteEOF(t *testing.T) {
	for _, tc := range []struct {
		name string
		wrap func(net.Conn, *Config) *Conn
		cfg  *Config
		in   []byte
	}{
		{"client", Client, clientConfig(testKey), nil},
		{"server", Server, serverConfig(testKey), exchange(typeClientHello, bareClient())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &handshakeEOFWriter{scriptedConn: script(tc.in)}
			c := tc.wrap(raw, tc.cfg)
			p, err := io.ReadAll(c)
			complete := c.ConnectionState().HandshakeComplete
			if len(p) != 0 || !errors.Is(err, io.ErrUnexpectedEOF) || complete || raw.writes != 1 {
				t.Fatalf("ReadAll: %d bytes, %v, complete %t, %d writes", len(p), err, complete, raw.writes)
			}
		})
	}
}
