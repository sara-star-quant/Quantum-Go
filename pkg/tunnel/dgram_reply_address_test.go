package tunnel

import (
	"net"
	"testing"
	"time"

	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// repliesElsewhere sends from a second socket, as a multihomed server or a load balancer does.
type repliesElsewhere struct {
	net.PacketConn
	out net.PacketConn
}

func (c repliesElsewhere) WriteTo(p []byte, a net.Addr) (int, error) { return c.out.WriteTo(p, a) }

// The client dials one address and the server's flight arrives from another. The handshake has to
// complete on both ends, not only return on the dialing one.
func TestDialCompletesWhenTheServerRepliesFromAnotherAddress(t *testing.T) {
	listen := func() net.PacketConn {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	in, out, cc := listen(), listen(), listen()
	server, err := NewDatagramEndpoint(repliesElsewhere{PacketConn: in, out: out}, WithAllowUnauthenticated())
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewDatagramEndpoint(cc, WithAllowUnauthenticated())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close(); _ = server.Close(); _ = out.Close() }()
	go server.Serve()
	go client.Serve()

	accepted := make(chan error, 1)
	go func() { _, err := server.Accept(); accepted <- err }()
	if _, err := DialDatagram(client, in.LocalAddr()); err != nil {
		t.Fatalf("DialDatagram: %v", err)
	}
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dial returned but the server never got a session")
	}
}

// The index a responder session sends to moves only on a message from the peer's own address.
func TestForeignMessageDoesNotMoveThePeerIndex(t *testing.T) {
	l := &handshakeLoop{peerIndex: 7}
	l.notePeerIndex(inboundMsg{sender: 9, foreign: true})
	if l.peerIndex != 7 {
		t.Fatalf("a foreign message moved the peer index to %d", l.peerIndex)
	}
	l.notePeerIndex(inboundMsg{sender: 9})
	if l.peerIndex != 9 {
		t.Fatalf("peer index = %d, want 9", l.peerIndex)
	}
}

// A second reply address seen during the handshake still passes when cookie pressure starts later.
func TestReplyAddressSeenBeforePressureStaysKnown(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ep, err := NewDatagramEndpoint(pc, WithAllowUnauthenticated())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ep.Close() }()
	ds := &datagramSession{retryCh: make(chan []byte, 1), closed: make(chan struct{})}
	ds.setPeerAddr(pc.LocalAddr())
	idx, err := ep.registry.add(ds)
	if err != nil {
		t.Fatal(err)
	}
	other := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 9}
	h := protocol.DatagramHandshakeHeader{DatagramHeader: protocol.DatagramHeader{RecvIndex: idx}}
	if ep.cookieGateRejects(other, h, nil) {
		t.Fatal("rejected with no pressure")
	}
	ours, _ := datagramSessionPair(t)
	ds.setSession(ours)
	ep.cookiePressureHighWater = 0
	if ep.cookieGateRejects(other, h, nil) {
		t.Fatal("the address the flight came from is challenged once pressure starts")
	}
}
