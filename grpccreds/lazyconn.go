package grpccreds

import (
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/sara-star-quant/quantum-go/pkg/netconn"
	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

// lazyConn is a client's tunnel as a net.Conn that starts receiving on first use. gRPC drops a
// connection it rejects after the handshake by closing only the socket it dialed, so a receive
// goroutine started here would never end.
type lazyConn struct {
	tunnel *tunnel.Tunnel
	once   sync.Once
	conn   net.Conn
	unused runtime.Cleanup // ends the session of a connection nobody used
}

func newLazyConn(t *tunnel.Tunnel) *lazyConn {
	c := &lazyConn{tunnel: t}
	// Close can wait on the socket, so it does not run on the cleanup goroutine.
	c.unused = runtime.AddCleanup(c, func(t *tunnel.Tunnel) { go func() { _ = t.Close() }() }, t)
	return c
}

func (c *lazyConn) use() net.Conn {
	c.once.Do(func() {
		c.unused.Stop()
		c.conn = netconn.Wrap(c.tunnel)
	})
	return c.conn
}

func (c *lazyConn) Read(p []byte) (int, error)         { return c.use().Read(p) }
func (c *lazyConn) Write(p []byte) (int, error)        { return c.use().Write(p) }
func (c *lazyConn) Close() error                       { return c.use().Close() }
func (c *lazyConn) SetDeadline(t time.Time) error      { return c.use().SetDeadline(t) }
func (c *lazyConn) SetReadDeadline(t time.Time) error  { return c.use().SetReadDeadline(t) }
func (c *lazyConn) SetWriteDeadline(t time.Time) error { return c.use().SetWriteDeadline(t) }
func (c *lazyConn) LocalAddr() net.Addr                { return c.tunnel.LocalAddr() }
func (c *lazyConn) RemoteAddr() net.Addr               { return c.tunnel.RemoteAddr() }
