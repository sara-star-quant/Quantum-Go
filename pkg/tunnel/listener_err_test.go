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
