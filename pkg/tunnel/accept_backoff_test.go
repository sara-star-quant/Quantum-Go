package tunnel

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// flakyListener fails its first accepts the way a process out of descriptors does.
type flakyListener struct {
	net.Listener
	failures int
}

func (f *flakyListener) Accept() (net.Conn, error) {
	if f.failures > 0 {
		f.failures--
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
	return f.Listener.Accept()
}

func TestListenerOutlivesATemporaryAcceptError(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultTransportConfig()
	cfg.AllowUnauthenticated = true
	l := &Listener{listener: &flakyListener{Listener: inner, failures: 3}}
	l.SetConfig(cfg)
	defer func() { _ = l.Close() }()

	accepted := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err == nil {
			_ = conn.Close()
		}
		accepted <- err
	}()
	go func() {
		if c, err := DialInsecure("tcp", inner.Addr().String()); err == nil {
			_ = c.Close()
		}
	}()
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatalf("Accept = %v, want the connection made after the errors", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no connection accepted")
	}
}

type retryRecorder struct {
	countingObserver
	retries chan error
}

func (r *retryRecorder) OnAcceptRetry(err error) { r.retries <- err }

// A server that stops taking connections for want of a descriptor has to say so, once.
func TestListenerReportsAShortageOnce(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := &retryRecorder{retries: make(chan error, 8)}
	cfg := DefaultTransportConfig()
	cfg.AllowUnauthenticated = true
	cfg.RateLimitObserver = rec
	l := &Listener{listener: &flakyListener{Listener: inner, failures: 3}}
	l.SetConfig(cfg)
	defer func() { _ = l.Close() }()
	go func() {
		if c, err := DialInsecure("tcp", inner.Addr().String()); err == nil {
			_ = c.Close()
		}
	}()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if n := len(rec.retries); n != 1 {
		t.Fatalf("OnAcceptRetry ran %d times for one shortage", n)
	}
	if err := <-rec.retries; !errors.Is(err, syscall.EMFILE) {
		t.Fatalf("OnAcceptRetry got %v", err)
	}
}

type countingObserver struct{}

func (countingObserver) OnConnectionRateLimit(string) {}
func (countingObserver) OnHandshakeRateLimit(string)  {}
