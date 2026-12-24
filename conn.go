package tlspsk

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Conn is a TLS 1.2 PSK connection. Multiple goroutines may use it
// concurrently. Handshake I/O has a single owner until state is published.
type Conn struct {
	raw    net.Conn
	server bool
	reader *bufio.Reader

	hsMu          sync.Mutex
	cfg           *Config
	done          chan struct{}
	cancel        context.CancelCauseFunc
	readDeadline  time.Time
	writeDeadline time.Time
	hsTimer       *time.Timer
	hsErr         error
	negotiated    bool
	state         atomic.Pointer[ConnectionState]
	closed        atomic.Bool
	closeOnce     sync.Once
	closeErr      error

	readMu       sync.Mutex
	in           direction
	pending      []byte
	readErr      error
	emptyRecords int
	alertLevel   byte
	warnings     int
	peerClosed   atomic.Bool

	writeMu     sync.Mutex
	out         direction
	writeErr    error
	writeClosed bool
}

var _ net.Conn = (*Conn)(nil)

// Server wraps a connected transport. The first Read or Write handshakes
// automatically unless HandshakeContext is called first.
func Server(conn net.Conn, cfg *Config) *Conn { return newConn(conn, cfg, true) }

// Client wraps a connected transport as a TLS client.
func Client(conn net.Conn, cfg *Config) *Conn { return newConn(conn, cfg, false) }

func newConn(conn net.Conn, cfg *Config, server bool) *Conn {
	return &Conn{raw: conn, server: server, cfg: cfg, reader: bufio.NewReaderSize(conn, headerSize+maxCiphertext)}
}

// ConnectionState returns a snapshot, including a private identity copy.
func (c *Conn) ConnectionState() ConnectionState {
	st := c.state.Load()
	if st == nil {
		return ConnectionState{}
	}
	result := *st
	result.Identity = slices.Clone(st.Identity)
	return result
}

// Handshake runs HandshakeContext with a background context.
func (c *Conn) Handshake() error { return c.HandshakeContext(context.Background()) }

// Keep the transport timer distinguishable from a caller's cancellation
// cause, while preserving errors.Is(context.Cause(ctx), os.ErrDeadlineExceeded).
var errTransportDeadline = fmt.Errorf("tlspsk: transport deadline: %w", os.ErrDeadlineExceeded)

// HandshakeContext performs at most one handshake. Canceling the initiating
// context interrupts transport I/O and closes the connection. A concurrent
// waiter can abandon its own wait without canceling the initiating caller.
// Either transport deadline can interrupt the handshake, including LookupPSK.
// The lookup context's Deadline reports the initiating context's deadline.
// A transport deadline can change during lookup. Its expiry closes Done
// with a context.Cause that matches os.ErrDeadlineExceeded via errors.Is.
func (c *Conn) HandshakeContext(ctx context.Context) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.state.Load() != nil {
		return nil
	}
	c.hsMu.Lock()
	if c.closed.Load() {
		c.hsMu.Unlock()
		return net.ErrClosed
	}
	if c.done != nil {
		done := c.done
		c.hsMu.Unlock()
		select {
		case <-done:
			return c.hsErr
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	c.done = make(chan struct{})
	ctx, c.cancel = context.WithCancelCause(ctx)
	c.armHandshakeDeadline()
	c.hsMu.Unlock()

	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = c.closeTransport()
		close(interrupted)
	})
	var st ConnectionState
	err := ctx.Err()
	if err == nil {
		err = c.cfg.validate(c.server)
	}
	if err == nil {
		st, err = c.handshake(ctx)
		if err != nil {
			c.sendFatal(err)
		}
	}
	if !stop() {
		<-interrupted
	}
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	if c.hsTimer != nil {
		c.hsTimer.Stop()
		c.hsTimer = nil
	}
	if ctx.Err() != nil {
		err = ctx.Err()
		if errors.Is(context.Cause(ctx), errTransportDeadline) {
			err = os.ErrDeadlineExceeded
		}
	}
	c.cancel(nil)
	c.cancel = nil
	c.cfg = nil
	if c.closed.Load() {
		err = net.ErrClosed
	}
	if err == nil {
		st.HandshakeComplete = true
		c.state.Store(&st)
	} else {
		c.erase()
		_ = c.closeTransport()
	}
	c.hsErr = err
	close(c.done)
	return err
}

// Cancellation, a terminal I/O error and Close can all race to close
// the same transport. Preserve the result of the first close.
func (c *Conn) closeTransport() error {
	c.closeOnce.Do(func() { c.closeErr = c.raw.Close() })
	return c.closeErr
}

// A final alert is always followed by transport closure. Bound the write
// without replacing an earlier deadline set on either Conn or its transport.
func (c *Conn) alertTimer() *time.Timer {
	return time.AfterFunc(time.Second, func() { _ = c.closeTransport() })
}

// Only locally generated protocol errors elicit alerts. Never answer a
// peer's fatal alert. Bound final writes even when the peer stops reading.
func (c *Conn) sendFatal(err error) {
	var a AlertError
	if errors.As(err, &a) && errors.Unwrap(err) == nil {
		defer c.alertTimer().Stop()
		_ = c.writeRecord(recordAlert, []byte{2, byte(a)})
	}
}

const maxEmptyRecords = 16

// Read returns authenticated application data. A clean close_notify
// produces io.EOF and a truncated transport yields io.ErrUnexpectedEOF.
func (c *Conn) Read(p []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.pending) == 0 {
		typ, data, err := c.readRecordInto(c.in.scratch, maxPlaintext)
		if c.closed.Load() {
			clear(data)
			return 0, net.ErrClosed
		}
		if err == nil {
			switch {
			case typ != recordApplication:
				// No post-handshake ClientHello, HelloRequest or second CCS.
				clear(data)
				err = unexpectedMessage
			case len(data) == 0:
				// Keep the count across recoverable read timeouts.
				c.emptyRecords++
				if c.emptyRecords > maxEmptyRecords {
					err = unexpectedMessage
				}
			default:
				c.emptyRecords = 0
			}
		}
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				return 0, err
			}
			c.readErr = err
			c.abortRead(err)
			return 0, err
		}
		c.in.scratch = data[:0]
		c.pending = data
	}
	n := copy(p, c.pending)
	clear(c.pending[:n])
	c.pending = c.pending[n:]
	if len(c.pending) == 0 {
		c.pending = nil
	}
	return n, nil
}

// RFC 9846 §6.1 describes the immediate response required before TLS 1.3.
// Interrupt a blocked writer before taking its lock. A potentially partial
// record makes appending any alert unsafe.
func (c *Conn) abortRead(err error) {
	closing := c.peerClosed.Load()
	if !c.writeMu.TryLock() {
		_ = c.closeTransport()
		c.writeMu.Lock()
	} else if c.writeErr == nil && !c.writeClosed {
		if closing {
			c.finalCloseNotify()
		} else {
			c.sendFatal(err)
		}
	}
	if closing {
		c.writeClosed = true
	} else if c.writeErr == nil {
		c.writeErr = err
	}
	_ = c.closeTransport()
	c.erase()
	c.writeMu.Unlock()
}

// Write splits application data at the peer's record limit. After a
// transport write fails the sequence cannot be safely resumed.
func (c *Conn) Write(p []byte) (int, error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}
	failed := false
	defer func() {
		if failed {
			_ = c.shutdown() // Takes readMu, so writeMu must be free.
		}
	}()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() || c.writeClosed || c.peerClosed.Load() {
		return 0, net.ErrClosed
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	n, err := c.writeFragments(recordApplication, p)
	if err != nil {
		if errors.Is(err, internalError) && c.out.keys.suite.gcm() && c.out.keys.seq == gcmWriteLimit {
			c.finalCloseNotify()
		}
		c.writeErr = err
		failed = true
	}
	return n, err
}

// CloseWrite sends close_notify after a completed handshake. Reads remain
// available, even if the alert cannot be sent. Use a write deadline to
// bound the exchange.
func (c *Conn) CloseWrite() error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.state.Load() == nil {
		return errors.New("tlspsk: handshake incomplete")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.closeWrite()
}

func (c *Conn) closeWrite() error {
	if c.writeClosed || c.writeErr != nil {
		return c.writeErr
	}
	c.writeClosed = true
	c.writeErr = c.writeRecord(recordAlert, []byte{1, byte(closeNotify)})
	// Historical RFC 5246 §7.2.1 and RFC 9846 §6.1. No further
	// messages can be sent, even while the read side remains open.
	c.out.erase()
	return c.writeErr
}

func (c *Conn) finalCloseNotify() {
	defer c.alertTimer().Stop()
	_ = c.closeWrite()
}

func (d *direction) erase() {
	d.keys.erase()
	d.keys = nil
	clear(d.scratch[:cap(d.scratch)])
	d.scratch = nil
}

func (c *Conn) erase() {
	c.reader = nil
	c.alertLevel, c.warnings, c.emptyRecords = 0, 0, 0
	clear(c.pending)
	c.pending = nil
	c.in.erase()
	c.out.erase()
}

// Close the stream before waiting for a blocked reader. Like abortRead,
// take the read lock first. A failed record write is terminal even if
// the caller never invokes Close (historical RFC 5246 §§6.1, 7.2.1).
func (c *Conn) shutdown() error {
	err := c.closeTransport()
	c.readMu.Lock()
	c.writeMu.Lock()
	if c.readErr == nil {
		c.readErr = net.ErrClosed
	}
	c.erase()
	c.writeMu.Unlock()
	c.readMu.Unlock()
	return err
}

// Close interrupts outstanding operations, attempts close_notify on an
// idle writer, and releases the connection's key material.
func (c *Conn) Close() error {
	if c.closed.Swap(true) {
		return net.ErrClosed
	}
	c.hsMu.Lock()
	if c.cancel != nil {
		c.cancel(nil)
	}
	done := c.done
	complete := c.state.Load() != nil
	if done == nil && !complete {
		c.cfg = nil
		c.erase()
	}
	c.hsMu.Unlock()
	if !complete {
		err := c.closeTransport()
		if done != nil {
			<-done // Handshake has dropped its config and erased any keys.
		}
		return err
	}
	if c.writeMu.TryLock() {
		if !c.writeClosed && c.writeErr == nil {
			// Interrupt blocked reads before a potentially blocking alert.
			_ = c.raw.SetReadDeadline(time.Unix(1, 0))
			c.finalCloseNotify()
		}
		c.writeMu.Unlock()
	}
	return c.shutdown()
}

func (c *Conn) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	if err := c.raw.SetDeadline(t); err != nil {
		return err
	}
	c.readDeadline, c.writeDeadline = t, t
	c.armHandshakeDeadline()
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	if err := c.raw.SetReadDeadline(t); err != nil {
		return err
	}
	c.readDeadline = t
	c.armHandshakeDeadline()
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	if err := c.raw.SetWriteDeadline(t); err != nil {
		return err
	}
	c.writeDeadline = t
	c.armHandshakeDeadline()
	return nil
}

// The handshake needs both directions, even when initiated by Read or
// Write. The transport alone cannot interrupt LookupPSK. Called with hsMu.
func (c *Conn) armHandshakeDeadline() {
	if c.cancel == nil {
		return
	}
	if c.hsTimer != nil {
		c.hsTimer.Stop()
		c.hsTimer = nil
	}
	d := c.readDeadline
	if d.IsZero() || (!c.writeDeadline.IsZero() && c.writeDeadline.Before(d)) {
		d = c.writeDeadline
	}
	if d.IsZero() {
		return
	}
	delay := time.Until(d)
	if delay <= 0 {
		c.cancel(errTransportDeadline)
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(delay, func() {
		c.hsMu.Lock()
		defer c.hsMu.Unlock()
		// Stop cannot retract a callback that was already started.
		if c.hsTimer == timer {
			c.cancel(errTransportDeadline)
		}
	})
	c.hsTimer = timer
}

type listener struct {
	net.Listener
	cfg *Config
}

func (l *listener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return Server(raw, l.cfg), nil
}

// Listen returns a listener whose accepted connections handshake lazily.
func Listen(network, laddr string, cfg *Config) (net.Listener, error) {
	if err := cfg.validate(true); err != nil {
		return nil, err
	}
	l, err := net.Listen(network, laddr)
	if err != nil {
		return nil, err
	}
	return &listener{l, cfg}, nil
}

// Dial establishes a transport and completes the PSK handshake.
func Dial(network, addr string, cfg *Config) (*Conn, error) {
	return DialContext(context.Background(), network, addr, cfg)
}

// DialContext applies ctx to both dialing and handshaking.
func DialContext(ctx context.Context, network, addr string, cfg *Config) (*Conn, error) {
	if err := cfg.validate(false); err != nil {
		return nil, err
	}
	raw, err := new(net.Dialer).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	c := Client(raw, cfg)
	if err = c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return c, nil
}
