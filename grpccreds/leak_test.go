package grpccreds_test

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/sara-star-quant/quantum-go/grpccreds"
	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

// sessions counts the sessions an endpoint opened and ended.
type sessions struct{ started, ended atomic.Int32 }

func (s *sessions) OnSessionStart()       { s.started.Add(1) }
func (s *sessions) OnSessionEnd()         { s.ended.Add(1) }
func (s *sessions) OnSessionFailed(error) {}
func (s *sessions) OnHandshakeStart(ctx context.Context) (context.Context, func(error)) {
	return ctx, func(error) {}
}
func (s *sessions) OnEncrypt(int, time.Duration, error) {}
func (s *sessions) OnDecrypt(int, time.Duration, error) {}
func (s *sessions) OnReplayDetected()                   {}
func (s *sessions) OnAuthFailure()                      {}
func (s *sessions) OnRekeyStart(ctx context.Context) (context.Context, func(error)) {
	return ctx, func(error) {}
}
func (s *sessions) OnProtocolError(error) {}

// readers counts the goroutines netconn runs to receive from a tunnel.
func readers() int {
	buf := make([]byte, 1<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "netconn.(*conn).pump(")
}

// eventually collects garbage until ok reports true.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}

// gRPC drops a connection it rejects after the handshake by closing only the socket it dialed,
// never the one the credentials returned.
func TestRejectedConnectionLeavesNothingBehind(t *testing.T) {
	cfg := tunnel.DefaultTransportConfig()
	cfg.AllowUnauthenticated = true
	address, srv, _ := serve(t, cfg)
	counted := &sessions{}
	cfg.Observer = counted
	conn, client := dial(t, address, cfg, grpc.WithPerRPCCredentials(token{}))
	if err := check(client); err == nil {
		t.Fatal("the token was sent")
	}
	_ = conn.Close()
	srv.Stop()
	eventually(t, "a reader goroutine outlived the connection", func() bool { return readers() == 0 })
	eventually(t, "a client session never ended", func() bool {
		return counted.started.Load() > 0 && counted.started.Load() == counted.ended.Load()
	})
}

// The connect deadline can pass after the tunnel is up and before the server speaks HTTP/2.
func TestConnectTimeoutLeavesNothingBehind(t *testing.T) {
	server, err := tunnel.NewServer(pskConfig())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				silent, err := server.Handshake(raw)
				if err != nil {
					return
				}
				for { // say nothing until the client gives up
					if _, err := silent.Receive(); err != nil {
						_ = silent.Close()
						return
					}
				}
			}()
		}
	}()
	counted := &sessions{}
	cfg := pskConfig()
	cfg.Observer = counted
	conn, client := dial(t, ln.Addr().String(), cfg, grpc.WithConnectParams(grpc.ConnectParams{
		Backoff: backoff.Config{BaseDelay: time.Hour, MaxDelay: time.Hour}, MinConnectTimeout: time.Second}))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := client.Check(ctx, &healthpb.HealthCheckRequest{}); err == nil {
		t.Fatal("a silent server answered")
	}
	_ = conn.Close()
	eventually(t, "a reader goroutine outlived the connection", func() bool { return readers() == 0 })
	eventually(t, "a client session never ended", func() bool {
		return counted.started.Load() > 0 && counted.started.Load() == counted.ended.Load()
	})
}

func TestUnusablePSKIsRefusedAtStartup(t *testing.T) {
	short, unnamed := pskConfig(), pskConfig()
	short.PSK = short.PSK[:5]
	unnamed.PSKIdentity = nil
	for name, cfg := range map[string]tunnel.TransportConfig{"short key": short, "no identity": unnamed} {
		if _, err := grpccreds.NewClient(cfg); !errors.Is(err, tunnel.ErrInvalidPSK) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
