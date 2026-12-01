// Package tunnel is a post-quantum encrypted tunnel for Go over TCP and UDP.
//
// A hybrid ML-KEM-1024 and X25519 handshake (the Cascaded Hybrid KEM) completes in one
// round trip, so the first byte of application data can follow the handshake without
// a second wait. The key stays secret if either algorithm holds, but a quantum computer
// breaks X25519, so against one the protection rests on ML-KEM.
//
// # Stream transport
//
// Dial and Listen give a length-prefixed, encrypted stream. Authentication is mandatory: set a PSK, a
// pinned or static key, or AllowUnauthenticated (DialInsecure, ListenInsecure). Each accepted
// connection handshakes in its own goroutine, so one slow peer does not block the
// others.
//
//	cfg := tunnel.DefaultTransportConfig()
//	cfg.PSK, cfg.PSKIdentity = psk, []byte("client-1")
//	ln, _ := tunnel.Listen("tcp", ":8443")
//	ln.SetConfig(cfg)
//	conn, _ := ln.Accept()
//	msg, _ := conn.Receive()
//
//	c, _ := tunnel.DialWithConfig("tcp", "server:8443", cfg)
//	_ = c.Send([]byte("hello"))
//
// # Datagram transport
//
// ListenDatagram and DialDatagram run a connectionless UDP transport with a
// fragmented handshake, retransmission, reliable rekey, anti-DoS cookies and
// authenticated roaming across address changes. DatagramConn.SendBatch sends
// several datagrams at once; with WithDatagramOffload on Linux, runs of equal-size
// datagrams go out in a single system call.
//
//	ep, _ := tunnel.ListenDatagram("udp", ":51820", tunnel.WithDatagramOffload(),
//		tunnel.WithPSK([]byte("client-1"), psk))
//	go ep.Serve()
//	conn, _ := ep.Accept()
//	pkt, _ := conn.Recv()
//
// # Authentication
//
// Authentication is required since v0.0.29: pin a server's static key
// (TransportConfig.PinnedServerKey, WithPinnedServerKey), require it on the server
// (RequireStaticAuth), or give each client its own pre-shared key (PSKLookup,
// RequirePSK). The cryptography is fixed at NIST Category 5; a build with the fips
// tag restricts it to AES-GCM and runs power-on self-tests.
//
// # Scope
//
// This package encrypts and authenticates bytes. It does not create a TUN device,
// route traffic, handle DNS or provide a kill-switch; see docs/SCOPE.md in the
// repository. It is pre-1.0 and has not had a third-party audit.
package tunnel
