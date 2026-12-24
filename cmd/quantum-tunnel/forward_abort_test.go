package main

import (
	"io"
	"net"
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
