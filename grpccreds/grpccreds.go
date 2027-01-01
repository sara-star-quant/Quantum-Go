// Package grpccreds runs gRPC over a Quantum-Go tunnel, so a channel gets the tunnel's hybrid
// post-quantum key exchange and its PSK or pinned-key authentication instead of TLS.
//
//	creds, err := grpccreds.NewServer(cfg)
//	srv := grpc.NewServer(grpc.Creds(creds))
//
//	creds, err := grpccreds.NewClient(cfg)
//	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(creds))
//
// A handler reads who called from peer.FromContext: its AuthInfo is an AuthInfo of this
// package. The tunnel has no server names, so the channel's authority is not checked and a
// per-call authority override is refused. Use gRPC keepalive to notice a peer that went away.
package grpccreds

import (
	"context"
	"errors"
	"net"
	"time"

	"google.golang.org/grpc/credentials"

	"github.com/sara-star-quant/quantum-go/pkg/netconn"
	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

const (
	protocolName = "quantum-go"
	// The sizes tunnel takes for a PSK and its identity.
	pskSize         = 32
	maxIdentitySize = 255
)

// AuthInfo describes an established channel.
//
// On a client, SecurityLevel is PrivacyAndIntegrity when the server proved a PSK or the pinned
// key, and NoSecurity otherwise, so gRPC refuses to send per-call credentials that require a
// secure transport. On a server it is PrivacyAndIntegrity when the caller proved a PSK or
// RequireStaticAuth made it use the server's key. The level never says who called: read
// Peer.Identity for that.
type AuthInfo struct {
	credentials.CommonAuthInfo
	// Peer is what the tunnel learned about the other side. Only a server learns an identity.
	Peer tunnel.PeerInfo
}

// AuthType names the protocol.
func (AuthInfo) AuthType() string { return protocolName }

type creds struct {
	client *tunnel.TransportConfig // set on a client
	server *tunnel.Server          // set on a server
	config tunnel.TransportConfig
}

// NewClient returns credentials for grpc.WithTransportCredentials. It needs a PSK, a pinned
// server key or an explicit AllowUnauthenticated.
func NewClient(config tunnel.TransportConfig) (credentials.TransportCredentials, error) {
	if config.PSK == nil && config.PinnedServerKey == nil && !config.AllowUnauthenticated {
		return nil, tunnel.ErrAuthenticationRequired
	}
	// The rule tunnel applies at the handshake, so a key that can never work fails here.
	if (config.PSK != nil || config.PSKIdentity != nil) && (len(config.PSK) != pskSize || len(config.PSKIdentity) == 0 || len(config.PSKIdentity) > maxIdentitySize) {
		return nil, tunnel.ErrInvalidPSK
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	return &creds{client: &config, config: config}, nil
}

// NewServer returns credentials for grpc.Creds, with the checks and limits of tunnel.NewServer.
// The limits count across every server these credentials serve.
//
// HandshakeTimeout bounds the tunnel handshake, then again the HTTP/2 setup that follows it. It
// takes the place of grpc.ConnectionTimeout.
func NewServer(config tunnel.TransportConfig) (credentials.TransportCredentials, error) {
	server, err := tunnel.NewServer(config)
	if err != nil {
		return nil, err
	}
	return &creds{server: server, config: config}, nil
}

func (c *creds) ClientHandshake(ctx context.Context, _ string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	if c.client == nil {
		_ = raw.Close()
		return nil, nil, errors.New("grpccreds: server credentials used by a client")
	}
	t, err := tunnel.Client(ctx, raw, *c.client)
	if err != nil {
		return nil, nil, err
	}
	proven := c.config.PSK != nil || c.config.PinnedServerKey != nil
	return newLazyConn(t), authInfo(t, proven), nil
}

func (c *creds) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	if c.server == nil {
		_ = raw.Close()
		return nil, nil, errors.New("grpccreds: client credentials used by a server")
	}
	t, err := c.server.Handshake(raw)
	if err != nil {
		return nil, nil, err
	}
	// The handshake cleared the deadline gRPC set, and HTTP/2 setup is still to come. Without
	// one a peer could finish the handshake and hold the connection by sending nothing. gRPC
	// clears this once the setup is done.
	if c.config.HandshakeTimeout > 0 {
		_ = raw.SetDeadline(time.Now().Add(c.config.HandshakeTimeout))
	}
	proven := t.Peer().Identity != nil || c.config.RequireStaticAuth
	return serverConn{netconn.Wrap(t)}, authInfo(t, proven), nil
}

// serverConn closes itself when a write fails. gRPC's first write can fail before it has
// arranged to close the connection, and it then closes only the socket, which would leave the
// receive goroutine and the session behind.
type serverConn struct{ net.Conn }

func (c serverConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		_ = c.Close()
	}
	return n, err
}

func authInfo(t *tunnel.Tunnel, proven bool) AuthInfo {
	level := credentials.NoSecurity
	if proven {
		level = credentials.PrivacyAndIntegrity
	}
	return AuthInfo{CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: level}, Peer: t.Peer()}
}

func (c *creds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: protocolName}
}

// Clone shares a server's limits, which belong to the credentials and not to a copy.
func (c *creds) Clone() credentials.TransportCredentials {
	clone := *c
	return &clone
}

// OverrideServerName does nothing: the tunnel has no server names.
func (c *creds) OverrideServerName(string) error { return nil }
