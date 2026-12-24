package main

import (
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// startPairLimits is startPair with separate limits, so only one side cuts.
func startPairLimits(t *testing.T, upstream string, srvLim, cliLim forwardLimits) string {
	t.Helper()
	auth := forwardAuth{pskFile: writeSecret(t, "psk.hex", randomPSK(t)+"\n", 0o600)}
	srvCfg, err := buildForwardConfig(true, auth)
	if err != nil {
		t.Fatal(err)
	}
	cliCfg, err := buildForwardConfig(false, auth)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := startForwardServer("127.0.0.1:0", upstream, srvCfg, srvLim, nopLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	cli, err := startForwardClient("127.0.0.1:0", srv.Addr().String(), cliCfg, cliLim, nopLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli.Addr().String()
}

// A connection the forwarder cuts must reach the far application as an error. A clean EOF would
// pass off what arrived so far as the whole message.
func TestForwardLifetimeCutResetsTheApplication(t *testing.T) {
	short := testLimits
	short.maxLifetime = time.Second

	t.Run("server", func(t *testing.T) {
		readErr := make(chan error, 1)
		up, _ := startUpstream(t, func(c net.Conn) {
			_, err := io.ReadAll(c)
			readErr <- err
		})
		c := dial(t, startPairLimits(t, up, short, testLimits))
		if _, err := c.Write([]byte("partial")); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-readErr:
			if err == nil {
				t.Fatal("the upstream read a cut upload as a finished one")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the connection was not cut")
		}
	})
	t.Run("client", func(t *testing.T) {
		up, _ := startUpstream(t, func(c net.Conn) {
			_, _ = c.Write([]byte("partial"))
			_, _ = io.ReadAll(c)
		})
		c := dial(t, startPairLimits(t, up, testLimits, short))
		if _, err := io.ReadAll(c); err == nil {
			t.Fatal("the application read a cut download as a finished one")
		}
	})
}

// A half-close reaches an upstream on a Unix socket too.
func TestForwardHalfCloseToUnixUpstream(t *testing.T) {
	sock := filepath.Join(shortDir(t), "up.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		data, _ := io.ReadAll(c)
		_, _ = c.Write(append([]byte("got:"), data...))
	}()
	c := dial(t, sharedPSKPair(t, unixPrefix+sock, testLimits))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "got:hello" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// A stream that finishes on both sides closes cleanly: an application that reads late still gets
// every byte and then EOF.
func TestForwardFinishedStreamDeliversItsTail(t *testing.T) {
	const size = 4 << 20
	up, _ := startUpstream(t, func(c net.Conn) {
		_, _ = io.ReadAll(c)
		_, _ = c.Write(make([]byte, size))
	})
	c := dial(t, sharedPSKPair(t, up, testLimits))
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // let the response queue up behind a reader that has not started
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || len(got) != size {
		t.Fatalf("read %d of %d bytes: %v", len(got), size, err)
	}
}

// A connection the client cannot carry must not end cleanly either: the application would read it
// as an empty answer.
func TestForwardResetsWhenItCannotDialTheTunnel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := ln.Addr().String()
	_ = ln.Close() // nothing listens here now
	cfg, err := buildForwardConfig(false, forwardAuth{insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := startForwardClient("127.0.0.1:0", gone, cfg, testLimits, nopLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	c, err := net.DialTimeout("tcp", cli.Addr().String(), 5*time.Second)
	if err != nil {
		return // the reset beat the dial
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadAll(c); err == nil {
		t.Fatal("the application read a failed connection as an empty answer")
	}
}
