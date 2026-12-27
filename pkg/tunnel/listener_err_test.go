package tunnel

import (
	"testing"
	"time"
)

// Run under -race: a health check may call Err while the first Accept starts the listener.
func TestListenerErrBesideTheFirstAccept(t *testing.T) {
	cfg := DefaultTransportConfig()
	cfg.AllowUnauthenticated = true
	l, err := Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.SetConfig(cfg)
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		_, _ = l.Accept()
	}()
	for end := time.Now().Add(20 * time.Millisecond); time.Now().Before(end); {
		if err := l.Err(); err != nil {
			t.Fatalf("Err on a live listener = %v", err)
		}
	}
	_ = l.Close()
	<-accepted
	if l.Err() == nil {
		t.Error("Err on a closed listener = nil")
	}
}

// Err only reports: a health check that runs before SetConfig must not fix the configuration.
func TestListenerErrDoesNotStartTheListener(t *testing.T) {
	l, err := Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if err := l.Err(); err != nil {
		t.Fatalf("Err before the first Accept = %v", err)
	}
	cfg := DefaultTransportConfig()
	cfg.AllowUnauthenticated = true
	l.SetConfig(cfg)
	go func() {
		if c, err := DialInsecure("tcp", l.Addr().String()); err == nil {
			_ = c.Close()
		}
	}()
	conn, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept = %v", err)
	}
	_ = conn.Close()
}

// A server whose configuration can never complete a handshake must say so, not refuse
// every client one by one while Err stays nil.
func TestListenerStopsOnAnUnusableConfig(t *testing.T) {
	for name, spoil := range map[string]func(*TransportConfig){
		"short PSK":           func(c *TransportConfig) { c.PSK, c.PSKIdentity = []byte("short"), []byte("x") },
		"static auth, no key": func(c *TransportConfig) { c.RequireStaticAuth, c.AllowUnauthenticated = true, true },
		"require PSK, no PSK": func(c *TransportConfig) { c.RequirePSK, c.AllowUnauthenticated = true, true },
	} {
		l, err := Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cfg := DefaultTransportConfig()
		spoil(&cfg)
		l.SetConfig(cfg)
		done := make(chan error, 1)
		go func() {
			_, err := l.Accept()
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || l.Err() == nil {
				t.Errorf("%s: Accept = %v, Err = %v", name, err, l.Err())
			}
		case <-time.After(2 * time.Second):
			t.Errorf("%s: Accept waits for a client it can only refuse", name)
		}
		_ = l.Close()
	}
}
