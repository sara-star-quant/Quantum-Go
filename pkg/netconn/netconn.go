// Package netconn gives a tunnel the net.Conn and net.Listener interfaces, so net/http,
// database drivers and other stream code run over it unchanged.
//
//	ln, err := netconn.Listen("tcp", ":8443", cfg)
//	go http.Serve(ln, handler)
//
//	client := &http.Client{Transport: &http.Transport{DialContext: netconn.Dialer(cfg)}}
//
// The URL scheme stays http: the tunnel does the encryption. Deadlines replace the
// ReadTimeout and WriteTimeout of the configuration. As with crypto/tls, a write that
// times out once it has begun breaks the connection. There is no half-close. A stream from a 6.0 peer
// ends in io.ErrUnexpectedEOF, since that peer proves no close.
package netconn

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

// maxRecord is the most plaintext one record carries: Send counts the tag against its limit.
const maxRecord = constants.MaxPayloadSize - constants.AESTagSize

type conn struct {
	t           *tunnel.Tunnel
	sealedClose bool // the peer speaks 6.1 or later
	closed      chan struct{}
	once        sync.Once

	// A goroutine receives, so that a read deadline can give up on a read without
	// cutting a record in half. recv is unbuffered: it reads one record ahead at most.
	recv     chan received
	readMu   sync.Mutex
	buf      []byte
	readErr  error
	deadline deadline

	writeMu  sync.Mutex
	writeErr error

	// The socket carries the write deadline only while a Write runs, so that it never
	// fails what the receive goroutine writes: rekey answers and pongs.
	mu            sync.Mutex
	writeDeadline time.Time
	writing       bool
	closing       bool
}

type received struct {
	data []byte
	err  error
}

// Wrap returns t as a net.Conn and starts receiving. Call it before the first Send or
// Receive on t, and use only the returned connection afterwards. A caller that only
// writes still answers the peer's rekeys and pings, until the peer sends data that
// nobody reads.
func Wrap(t *tunnel.Tunnel) net.Conn {
	t.SetReadTimeout(0)
	t.SetWriteTimeout(0)
	c := &conn{t: t, sealedClose: t.Session().Version.Minor >= 1, closed: make(chan struct{}), recv: make(chan received), deadline: deadline{passed: make(chan struct{})}}
	go c.pump()
	return c
}

// Dialer returns a dial function for http.Transport.DialContext and the like. A
// canceled context ends the wait. The abandoned dial ends at HandshakeTimeout, so
// keep that above zero.
func Dialer(cfg tunnel.TransportConfig) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		type dialed struct {
			t   *tunnel.Tunnel
			err error
		}
		done := make(chan dialed)
		go func() {
			t, err := tunnel.DialWithConfig(network, address, cfg)
			select {
			case done <- dialed{t, err}:
			case <-ctx.Done():
				if err == nil {
					_ = t.Close()
				}
			}
		}()
		select {
		case d := <-done:
			if d.err != nil {
				return nil, d.err
			}
			return Wrap(d.t), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *conn) pump() {
	for {
		data, err := c.t.Receive()
		select {
		case c.recv <- received{data, err}:
		case <-c.closed:
			return
		}
		if err != nil {
			return
		}
	}
}

func (c *conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		passed := c.deadline.wait()
		select {
		case <-c.closed:
			return 0, net.ErrClosed
		case <-passed:
			return 0, os.ErrDeadlineExceeded
		default:
		}
		if len(p) == 0 {
			return 0, nil
		}
		if len(c.buf) > 0 {
			n := copy(p, c.buf)
			c.buf = c.buf[n:]
			return n, nil
		}
		if c.readErr != nil {
			return 0, c.readErr
		}
		select {
		case r := <-c.recv:
			c.buf, c.readErr = r.data, readError(r.err, c.sealedClose)
		case <-passed:
			return 0, os.ErrDeadlineExceeded
		case <-c.closed:
			return 0, net.ErrClosed
		}
	}
}

// readError maps the end of a tunnel to what stream code expects: io.EOF only for a
// close the peer sealed. A cut stream stays an io.ErrUnexpectedEOF, and so does every
// end from a 6.0 peer, which seals no close.
func readError(err error, sealedClose bool) error {
	if errors.Is(err, tunnel.ErrTunnelClosed) && !errors.Is(err, io.ErrUnexpectedEOF) {
		if !sealedClose {
			return io.ErrUnexpectedEOF
		}
		return io.EOF
	}
	return err
}

func (c *conn) Write(p []byte) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr == nil {
		if err := c.startWrite(); err != nil {
			return 0, err // nothing was sent, so the connection stays good
		}
		defer c.endWrite()
	}
	for c.writeErr == nil && n < len(p) {
		chunk := p[n:min(len(p), n+maxRecord)]
		if c.writeErr = c.t.Send(chunk); c.writeErr == nil {
			n += len(chunk)
		}
	}
	select {
	case <-c.closed:
		return n, net.ErrClosed
	default:
		return n, c.writeErr
	}
}

func (c *conn) startWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.closing:
		return net.ErrClosed
	case !c.writeDeadline.IsZero() && !c.writeDeadline.After(time.Now()):
		return os.ErrDeadlineExceeded
	}
	c.writing = true
	return c.t.SetWriteDeadline(c.writeDeadline)
}

func (c *conn) endWrite() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writing = false
	if !c.closing {
		_ = c.t.SetWriteDeadline(time.Time{})
	}
}

// Close also ends a Write that is running, blocked or not. The peer then gets no
// close record and reads the stream as cut.
func (c *conn) Close() error {
	err := net.ErrClosed
	c.once.Do(func() {
		close(c.closed)
		c.mu.Lock()
		c.closing = true
		if c.writing {
			_ = c.t.SetWriteDeadline(time.Unix(1, 0))
		}
		c.mu.Unlock()
		// Let that Write return before Tunnel.Close moves the deadline forward again.
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		err = c.t.Close()
	})
	return err
}

func (c *conn) LocalAddr() net.Addr  { return c.t.LocalAddr() }
func (c *conn) RemoteAddr() net.Addr { return c.t.RemoteAddr() }

func (c *conn) SetReadDeadline(t time.Time) error {
	c.deadline.set(t)
	return nil
}

// SetWriteDeadline reaches the socket while a Write runs, so it also ends a blocked one.
func (c *conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return net.ErrClosed
	}
	c.writeDeadline = t
	if c.writing {
		return c.t.SetWriteDeadline(t)
	}
	return nil
}

func (c *conn) SetDeadline(t time.Time) error {
	c.deadline.set(t)
	return c.SetWriteDeadline(t)
}

// deadline closes passed once the set time is reached, and replaces the channel when
// the time moves into the future again.
type deadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	passed chan struct{}
}

func (d *deadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.passed
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.passed // the timer fired: let it finish closing
	}
	d.timer = nil
	expired := false
	select {
	case <-d.passed:
		expired = true
	default:
	}
	if !t.IsZero() && time.Until(t) <= 0 {
		if !expired {
			close(d.passed)
		}
		return
	}
	if expired {
		d.passed = make(chan struct{})
	}
	if !t.IsZero() {
		passed := d.passed
		d.timer = time.AfterFunc(time.Until(t), func() { close(passed) })
	}
}

type listener struct{ *tunnel.Listener }

// Listen announces on the address and returns a net.Listener of tunnel connections.
func Listen(network, address string, cfg tunnel.TransportConfig) (net.Listener, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	l, err := tunnel.Listen(network, address)
	if err != nil {
		return nil, err
	}
	l.SetConfig(cfg)
	return listener{l}, nil
}

// Accept returns the next established connection. A peer that fails its handshake is
// skipped, because servers stop on an Accept error; observers still see it.
func (l listener) Accept() (net.Conn, error) {
	for {
		t, err := l.Listener.Accept()
		if err == nil {
			return Wrap(t), nil
		}
		if l.Err() != nil {
			return nil, err
		}
	}
}
