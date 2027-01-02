// Handshakes over a connection the caller already holds, for transports such as gRPC that
// dial and accept on their own.

package tunnel

import (
	"context"
	"net"
)

// Client runs the initiator handshake over conn and returns the tunnel on it, like
// DialWithConfig without the dial. It ends when ctx does or after HandshakeTimeout. A
// nonzero HandshakeTimeout replaces any deadline on conn; with zero, that deadline stays on the
// tunnel. It closes conn on failure.
func Client(ctx context.Context, conn net.Conn, config TransportConfig) (*Tunnel, error) {
	session, err := initiatorSession(config)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	t, err := handshakeOver(conn, session, config)
	if !stop() { // the context ended and closed conn
		if t != nil {
			_ = t.Close()
		}
		return nil, ctx.Err()
	}
	return t, err
}

// Server runs responder handshakes over connections the caller accepted. It applies what a
// Listener does: the rate limits, MaxPendingHandshakes, HandshakeTimeout and Authorize.
// One Server serves any number of connections, and its limits count across them.
type Server struct{ l Listener }

// NewServer returns a Server, or the error that a Listener with this configuration would
// report from its first Accept.
func NewServer(config TransportConfig) (*Server, error) {
	s := &Server{}
	s.l.SetConfig(config)
	if err := s.l.prepare(); err != nil {
		return nil, err
	}
	return s, nil
}

// Handshake runs the responder handshake over conn and returns the tunnel on it. It closes
// conn on failure, and at once when MaxPendingHandshakes are already running. A nonzero
// HandshakeTimeout replaces any deadline on conn; with zero, that deadline stays on the tunnel.
func (s *Server) Handshake(conn net.Conn) (*Tunnel, error) {
	if !s.l.admit(conn) {
		return nil, newRateLimitError("too many handshakes in flight")
	}
	defer s.l.release()
	return s.l.handshakeConn(conn)
}
