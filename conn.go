package tlspsk

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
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

	hsMu       sync.Mutex
	cfg        *Config
	done       chan struct{}
	cancel     context.CancelFunc
	hsErr      error
	negotiated bool
	state      atomic.Pointer[ConnectionState]
	closed     atomic.Bool
	closeOnce  sync.Once
	closeErr   error

	readMu       sync.Mutex
	in           direction
	pending      []byte
	readErr      error
	emptyRecords int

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
	return &Conn{raw: conn, server: server, cfg: cfg, reader: bufio.NewReaderSize(conn, headerSize+maxPlaintext+2048)}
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

// HandshakeContext performs at most one handshake. Canceling the initiating
// context interrupts transport I/O and closes the connection. A concurrent
// waiter can abandon its own wait without canceling the initiating caller.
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
	ctx, c.cancel = context.WithCancel(ctx)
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
		err = ctx.Err()
	}
	c.hsMu.Lock()
	defer c.hsMu.Unlock()
	c.cancel()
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
		typ, data, err := c.readRecord(maxPlaintext)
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
			if !errors.Is(err, io.EOF) {
				c.abortRead(err)
			}
			return 0, err
		}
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

func (c *Conn) abortRead(err error) {
	// A blocked writer must be interrupted before waiting for its lock.
	if !c.writeMu.TryLock() {
		_ = c.closeTransport()
		c.writeMu.Lock()
	} else if c.writeErr == nil && !c.writeClosed {
		c.sendFatal(err)
	}
	c.writeErr = err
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
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() || c.writeClosed {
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
		_ = c.closeTransport()
	}
	return n, err
}

// CloseWrite sends close_notify after a completed handshake. Reads remain
// available. Use a write deadline to bound the exchange.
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
	return c.writeErr
}

func (c *Conn) finalCloseNotify() {
	defer c.alertTimer().Stop()
	_ = c.closeWrite()
}

func (c *Conn) erase() {
	c.in.keys.erase()
	c.out.keys.erase()
	c.in.keys, c.out.keys = nil, nil
	clear(c.pending)
	c.pending = nil
}

// Close interrupts outstanding operations, attempts close_notify on an
// idle writer, and releases the connection's key material.
func (c *Conn) Close() error {
	if c.closed.Swap(true) {
		return net.ErrClosed
	}
	c.hsMu.Lock()
	if c.cancel != nil {
		c.cancel()
	}
	done := c.done
	if done == nil {
		c.cfg = nil
	}
	complete := c.state.Load() != nil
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
	err := c.closeTransport()
	c.readMu.Lock()
	c.writeMu.Lock()
	c.erase()
	c.writeMu.Unlock()
	c.readMu.Unlock()
	return err
}

func (c *Conn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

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
