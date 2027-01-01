package grpccreds_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/sara-star-quant/quantum-go/grpccreds"
	"github.com/sara-star-quant/quantum-go/pkg/chkem"
	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

// wait bounds a step that hangs when the code under test is wrong.
const wait = 20 * time.Second

func pskConfig() tunnel.TransportConfig {
	cfg := tunnel.DefaultTransportConfig()
	cfg.PSK, cfg.PSKIdentity = bytes.Repeat([]byte{7}, 32), []byte("billing")
	return cfg
}

// serve starts a health server behind the tunnel and reports who each unary call came from.
func serve(t *testing.T, cfg tunnel.TransportConfig) (string, *grpc.Server, <-chan grpccreds.AuthInfo) {
	t.Helper()
	creds, err := grpccreds.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan grpccreds.AuthInfo, 16)
	srv := grpc.NewServer(grpc.Creds(creds), grpc.UnaryInterceptor(
		func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
			if p, ok := peer.FromContext(ctx); ok {
				if info, ok := p.AuthInfo.(grpccreds.AuthInfo); ok {
					seen <- info
				}
			}
			return next(ctx, req)
		}))
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return ln.Addr().String(), srv, seen
}

func dial(t *testing.T, address string, cfg tunnel.TransportConfig, opts ...grpc.DialOption) (*grpc.ClientConn, healthpb.HealthClient) {
	t.Helper()
	creds, err := grpccreds.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(address, append(opts, grpc.WithTransportCredentials(creds))...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, healthpb.NewHealthClient(conn)
}

func check(client healthpb.HealthClient, opts ...grpc.CallOption) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	_, err := client.Check(ctx, &healthpb.HealthCheckRequest{}, opts...)
	return err
}

func TestCallCarriesThePeerIdentity(t *testing.T) {
	address, _, seen := serve(t, pskConfig())
	_, client := dial(t, address, pskConfig())
	if err := check(client); err != nil {
		t.Fatal(err)
	}
	info := <-seen
	if string(info.Peer.Identity) != "billing" || info.SecurityLevel.String() != "PrivacyAndIntegrity" {
		t.Fatalf("identity %q, level %v", info.Peer.Identity, info.SecurityLevel)
	}
}

// A message far larger than a tunnel record crosses in pieces and arrives whole.
func TestLargeMessageCrossesRecords(t *testing.T) {
	address, _, _ := serve(t, pskConfig())
	_, client := dial(t, address, pskConfig())
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	_, err := client.Check(ctx, &healthpb.HealthCheckRequest{Service: strings.Repeat("s", 1<<20)})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("got %v", err)
	}
}

func TestWrongKeyIsRefused(t *testing.T) {
	address, _, _ := serve(t, pskConfig())
	cfg := pskConfig()
	cfg.PSK = bytes.Repeat([]byte{8}, 32)
	_, client := dial(t, address, cfg)
	if err := check(client); status.Code(err) != codes.Unavailable {
		t.Fatalf("got %v", err)
	}
}

func TestUnauthenticatedConfigIsRefusedAtStartup(t *testing.T) {
	cfg := tunnel.DefaultTransportConfig()
	if _, err := grpccreds.NewClient(cfg); !errors.Is(err, tunnel.ErrAuthenticationRequired) {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := grpccreds.NewServer(cfg); !errors.Is(err, tunnel.ErrAuthenticationRequired) {
		t.Fatalf("NewServer: %v", err)
	}
}

type token struct{}

func (token) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer t"}, nil
}
func (token) RequireTransportSecurity() bool { return true }

// gRPC must not send a token to a server nothing has proven.
func TestTokenStaysOffAnUnauthenticatedChannel(t *testing.T) {
	cfg := tunnel.DefaultTransportConfig()
	cfg.AllowUnauthenticated = true
	address, _, seen := serve(t, cfg)
	_, plain := dial(t, address, cfg)
	if err := check(plain); err != nil {
		t.Fatal(err)
	}
	if info := <-seen; info.SecurityLevel.String() != "NoSecurity" {
		t.Fatalf("level %v", info.SecurityLevel)
	}
	_, withToken := dial(t, address, cfg, grpc.WithPerRPCCredentials(token{}))
	if err := check(withToken); err == nil {
		t.Fatal("the token was sent")
	}
	select {
	case <-seen:
		t.Fatal("the call reached the server")
	default:
	}
}

// A server reports protection only for what its handshake proved: a static key alone admits
// callers who proved nothing, unless it requires them to have pinned it.
func TestServerLevelFollowsWhatTheCallerProved(t *testing.T) {
	key, _, err := chkem.GenerateStaticKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	unpinned := tunnel.DefaultTransportConfig()
	unpinned.AllowUnauthenticated = true
	pinned := tunnel.DefaultTransportConfig()
	pinned.PinnedServerKey = key.PublicKey()
	for _, c := range []struct {
		name    string
		require bool
		client  tunnel.TransportConfig
		want    string
	}{
		{"anonymous caller", false, unpinned, "NoSecurity"},
		{"pin optional", false, pinned, "NoSecurity"},
		{"pin required", true, pinned, "PrivacyAndIntegrity"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := tunnel.DefaultTransportConfig()
			cfg.StaticKeyPair, cfg.RequireStaticAuth = key, c.require
			address, _, seen := serve(t, cfg)
			_, client := dial(t, address, c.client)
			if err := check(client); err != nil {
				t.Fatal(err)
			}
			if got := (<-seen).SecurityLevel.String(); got != c.want {
				t.Fatalf("level %s, want %s", got, c.want)
			}
		})
	}
}

// A client that holds a key or a pin never settles for a server that cannot prove it, even
// with AllowUnauthenticated set.
func TestClientProofIsNotOptional(t *testing.T) {
	key, _, err := chkem.GenerateStaticKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	open := tunnel.DefaultTransportConfig()
	open.AllowUnauthenticated = true
	address, _, seen := serve(t, open)
	withKey, withPin := pskConfig(), open
	withKey.AllowUnauthenticated, withPin.PinnedServerKey = true, key.PublicKey()
	for name, cfg := range map[string]tunnel.TransportConfig{"pre-shared key": withKey, "pinned key": withPin} {
		_, client := dial(t, address, cfg)
		if err := check(client); status.Code(err) != codes.Unavailable {
			t.Fatalf("%s: got %v", name, err)
		}
	}
	if len(seen) != 0 {
		t.Fatal("a call reached the server")
	}
}

// watch opens a stream, reads the first answer and leaves a Recv blocked on the second.
func watch(t *testing.T, client healthpb.HealthClient) <-chan error {
	t.Helper()
	stream, err := client.Watch(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() { _, err := stream.Recv(); got <- err }()
	return got
}

func TestCloseWakesABlockedCall(t *testing.T) {
	for _, side := range []string{"client", "server"} {
		t.Run(side, func(t *testing.T) {
			address, srv, _ := serve(t, pskConfig())
			conn, client := dial(t, address, pskConfig())
			got := watch(t, client)
			if side == "client" {
				_ = conn.Close()
			} else {
				srv.Stop()
			}
			select {
			case err := <-got:
				if err == nil {
					t.Fatal("Recv returned a message")
				}
			case <-time.After(wait):
				t.Fatal("Recv still blocked")
			}
		})
	}
}

// A peer that finishes the handshake and then says nothing is dropped.
func TestSilentPeerAfterHandshakeIsDropped(t *testing.T) {
	cfg := pskConfig()
	cfg.HandshakeTimeout = 2 * time.Second
	address, _, _ := serve(t, cfg)
	raw, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	tun, err := tunnel.Client(context.Background(), raw, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tun.Close() }()
	tun.SetReadTimeout(wait)
	for {
		// The server's own HTTP/2 settings arrive first; then the connection must end.
		if _, err := tun.Receive(); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && !errors.Is(err, io.EOF) {
				t.Fatal("the server kept a silent connection")
			}
			return
		}
	}
}
