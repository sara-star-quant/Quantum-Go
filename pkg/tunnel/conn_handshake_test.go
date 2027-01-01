package tunnel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
)

// socketPair returns the two ends of one loopback TCP connection.
func socketPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

func pskConfig() TransportConfig {
	cfg := DefaultTransportConfig()
	cfg.PSK, cfg.PSKIdentity = bytes.Repeat([]byte{7}, constants.PSKSize), []byte("svc-a")
	return cfg
}

// handshakeOnPair runs both sides and returns what each got.
func handshakeOnPair(t *testing.T, s *Server, cfg TransportConfig) (ct, st *Tunnel, cerr, serr error) {
	t.Helper()
	cc, sc := socketPair(t)
	done := make(chan struct{})
	go func() { st, serr = s.Handshake(sc); close(done) }()
	ct, cerr = Client(context.Background(), cc, cfg)
	<-done
	return ct, st, cerr, serr
}

func TestClientAndServerHandshakeOverAnExistingConn(t *testing.T) {
	s, err := NewServer(pskConfig())
	if err != nil {
		t.Fatal(err)
	}
	ct, st, cerr, serr := handshakeOnPair(t, s, pskConfig())
	if cerr != nil || serr != nil {
		t.Fatalf("client %v, server %v", cerr, serr)
	}
	defer func() { _ = ct.Close(); _ = st.Close() }()
	if got := string(st.Peer().Identity); got != "svc-a" {
		t.Fatalf("server saw identity %q", got)
	}
	if err := ct.Send([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Receive(); err != nil || string(got) != "ping" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestClientAndServerRefuseAnUnauthenticatedConfig(t *testing.T) {
	if _, err := NewServer(DefaultTransportConfig()); !errors.Is(err, qerrors.ErrAuthenticationRequired) {
		t.Fatalf("NewServer: %v", err)
	}
	cc, sc := socketPair(t)
	if _, err := Client(context.Background(), cc, DefaultTransportConfig()); !errors.Is(err, qerrors.ErrAuthenticationRequired) {
		t.Fatalf("Client: %v", err)
	}
	assertClosed(t, sc)
}

// assertClosed fails unless the peer of c has closed the connection.
func assertClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var ne net.Error
	if _, err := c.Read(make([]byte, 1)); err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("connection still open: %v", err)
	}
}

func TestClientEndsWithItsContext(t *testing.T) {
	cc, _ := socketPair(t) // the peer never answers
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	cfg := pskConfig()
	cfg.HandshakeTimeout = 0
	err := within(t, "handshake", func() error { _, err := Client(ctx, cc, cfg); return err })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}

func TestServerAppliesTheListenerLimits(t *testing.T) {
	t.Run("pending cap", func(t *testing.T) {
		cfg := pskConfig()
		cfg.MaxPendingHandshakes = 1
		s, err := NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		stalledClient, stalledServer := socketPair(t)
		stalled := make(chan struct{})
		go func() { _, _ = s.Handshake(stalledServer); close(stalled) }()
		for len(s.l.pending) == 0 {
			time.Sleep(time.Millisecond)
		}
		cc, sc := socketPair(t)
		if err := within(t, "shed", func() error { _, err := s.Handshake(sc); return err }); err == nil {
			t.Fatal("a second handshake ran past the cap")
		}
		assertClosed(t, cc)
		_ = stalledClient.Close()
		<-stalled
		if len(s.l.pending) != 0 {
			t.Fatal("the slot was not freed")
		}
	})
	t.Run("authorize", func(t *testing.T) {
		cfg := pskConfig()
		cfg.Authorize = func(PeerInfo) error { return errors.New("no") }
		s, err := NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, serr := handshakeOnPair(t, s, pskConfig())
		if !errors.Is(serr, qerrors.ErrPeerNotAuthorized) {
			t.Fatalf("got %v", serr)
		}
	})
	t.Run("connections per address", func(t *testing.T) {
		cfg := pskConfig()
		cfg.RateLimit.MaxConnectionsPerIP = 1
		s, err := NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, first, _, serr := handshakeOnPair(t, s, pskConfig())
		if serr != nil {
			t.Fatal(serr)
		}
		if _, _, _, serr = handshakeOnPair(t, s, pskConfig()); serr == nil {
			t.Fatal("a second connection passed the limit")
		}
		_ = first.Close()
		// A close may hand the socket to the linger goroutine, which frees the slot when done.
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, _, _, serr = handshakeOnPair(t, s, pskConfig()); serr == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the slot did not come back: %v", serr)
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}
