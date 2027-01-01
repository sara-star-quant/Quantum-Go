package grpccreds_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/sara-star-quant/quantum-go/grpccreds"
	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

// A gRPC server and client talking over the tunnel, authenticated by a pre-shared key.
func Example() {
	cfg := tunnel.DefaultTransportConfig()
	cfg.PSK, cfg.PSKIdentity = make([]byte, 32), []byte("billing")
	if _, err := rand.Read(cfg.PSK); err != nil { // in a deployment, load the key both sides hold
		log.Fatal(err)
	}

	serverCreds, err := grpccreds.NewServer(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	srv := grpc.NewServer(grpc.Creds(serverCreds))
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	clientCreds, err := grpccreds.NewClient(cfg)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(clientCreds))
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	resp, err := healthpb.NewHealthClient(conn).Check(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(resp.Status)
	// Output: SERVING
}
