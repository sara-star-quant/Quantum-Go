package netconn

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

func wrapped(t *testing.T) (client, server *conn) {
	t.Helper()
	cfg := tunnel.DefaultTransportConfig()
	cfg.PSK, cfg.PSKIdentity = bytes.Repeat([]byte{7}, 32), []byte("test")
	ln, err := Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan *conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
			close(accepted)
			return
		}
		accepted <- c.(*conn)
	}()
	c, err := Dialer(cfg)(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, server = c.(*conn), <-accepted
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

// rekeyed reports whether a rekey that c starts gets its answer.
func rekeyed(t *testing.T, c *conn) bool {
	t.Helper()
	if err := c.t.SendRekey(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); c.t.Session().IsRekeyInProgress(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}

// A side that only writes must still answer the peer's rekey.
func TestRekeyCompletesAgainstASideThatNeverReads(t *testing.T) {
	client, _ := wrapped(t) // neither side calls Read
	if !rekeyed(t, client) {
		t.Fatal("the rekey got no answer")
	}
}

// A write deadline belongs to writes. The answer to a rekey is not one of them.
func TestPastWriteDeadlineLeavesARekeyAlone(t *testing.T) {
	client, server := wrapped(t)
	_ = server.SetWriteDeadline(time.Unix(1, 0))
	if !rekeyed(t, client) {
		t.Fatal("the rekey got no answer from a side with an expired write deadline")
	}
	_ = server.SetWriteDeadline(time.Time{})
	if _, err := server.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2)
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatal(err)
	}
}

func TestCloseEndsAStalledWriteAtOnce(t *testing.T) {
	client, _ := wrapped(t) // the server reads nothing, so the writes back up
	progress := make(chan struct{}, 1)
	failed := make(chan error, 1)
	go func() {
		chunk := make([]byte, 1<<20)
		for {
			if _, err := client.Write(chunk); err != nil {
				failed <- err
				return
			}
			select {
			case progress <- struct{}{}:
			default:
			}
		}
	}()
	for stalled := false; !stalled; {
		select {
		case <-progress:
		case <-time.After(300 * time.Millisecond):
			stalled = true
		}
	}
	go func() { // a caller that clears its deadlines must not unbound the Close
		for range 100 {
			_ = client.SetDeadline(time.Time{})
			time.Sleep(time.Millisecond)
		}
	}()
	closed := make(chan struct{})
	go func() { _ = client.Close(); close(closed) }()
	for _, done := range []<-chan struct{}{closed, gone(failed)} {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Close and the stalled write did not both end within 2s")
		}
	}
}

func gone(failed <-chan error) <-chan struct{} {
	done := make(chan struct{})
	go func() { <-failed; close(done) }() //nolint:errcheck // only that it failed matters
	return done
}

func TestEmptyReadReturnsAtOnce(t *testing.T) {
	client, _ := wrapped(t)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := client.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil) = %d, %v", n, err)
	}
}
