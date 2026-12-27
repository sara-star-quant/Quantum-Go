package netconn_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/sara-star-quant/quantum-go/pkg/netconn"
	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

func config() tunnel.TransportConfig {
	cfg := tunnel.DefaultTransportConfig()
	cfg.PSK, cfg.PSKIdentity = bytes.Repeat([]byte{7}, 32), []byte("test")
	return cfg
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := netconn.Listen("tcp", "127.0.0.1:0", config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func pair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln := listen(t)
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
		}
		accepted <- c
	}()
	client, err := netconn.Dialer(config())(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-accepted
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

// A body larger than one record, twice on one connection: keep-alive makes net/http set a
// past read deadline and clear it again between requests.
func TestHTTPRunsOverTheTunnel(t *testing.T) {
	ln := listen(t)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body) // read first: HTTP/1.1 is not full duplex
			if err != nil {
				t.Error(err)
			}
			_, _ = w.Write(body)
		})}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	dials := 0
	dial := netconn.Dialer(config())
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials++
			return dial(ctx, network, addr)
		}}}
	body := bytes.Repeat([]byte("quantum"), 40000) // 280 kB
	for range 2 {
		resp, err := client.Post("http://"+ln.Addr().String(), "text/plain", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("echo: %d bytes, %v", len(got), err)
		}
	}
	if dials != 1 {
		t.Fatalf("dialed %d times, want the connection reused", dials)
	}
}

func TestReadDeadlineEndsAReadAndLeavesTheConnUsable(t *testing.T) {
	client, server := pair(t)
	read := make(chan error, 1)
	go func() {
		_, err := client.Read(make([]byte, 8))
		read <- err
	}()
	time.Sleep(20 * time.Millisecond) // let the read block; the deadline must wake it
	_ = client.SetReadDeadline(time.Unix(1, 0))
	select {
	case err := <-read:
		var ne net.Error
		if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("Read = %v, want a timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a past deadline did not end the blocked read")
	}
	_ = client.SetReadDeadline(time.Time{})
	if _, err := server.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(client, got); err != nil || string(got) != "hello" {
		t.Fatalf("read after the deadline: %q, %v", got, err)
	}
}

func TestCloseReadsAsEOFAtThePeer(t *testing.T) {
	client, server := pair(t)
	if _, err := client.Write([]byte("bye")); err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	got, err := io.ReadAll(server) // ReadAll returns nil only for a plain io.EOF
	if err != nil || string(got) != "bye" {
		t.Fatalf("ReadAll = %q, %v", got, err)
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read after Close = %v, want net.ErrClosed", err)
	}
	if _, err := client.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close = %v, want net.ErrClosed", err)
	}
}

func TestPastWriteDeadlineFailsTheWrite(t *testing.T) {
	client, _ := pair(t)
	_ = client.SetWriteDeadline(time.Unix(1, 0))
	_, err := client.Write([]byte("x"))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("Write = %v, want a timeout", err)
	}
}

// net/http stops serving on an Accept error, so a peer's failed handshake must not be one.
func TestAcceptSkipsAFailedHandshake(t *testing.T) {
	ln := listen(t)
	accepted := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
		accepted <- err
	}()
	junk, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = junk.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	_, _ = io.ReadAll(junk) // the listener has refused it once this returns
	_ = junk.Close()
	c, err := netconn.Dialer(config())(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := <-accepted; err != nil {
		t.Fatalf("Accept = %v", err)
	}
	_ = ln.Close()
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
}
