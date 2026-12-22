package tunnel

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// alteredFirstHello changes the sender index of the first ClientHello flight, as a copy from
// someone who spoofs the client and arrives first would.
type alteredFirstHello struct {
	net.PacketConn
	done bool
}

func (c *alteredFirstHello) WriteTo(p []byte, a net.Addr) (int, error) {
	if h, _, err := protocol.ParseDatagramHandshake(p); err == nil && !c.done {
		p = append([]byte(nil), p...)
		binary.BigEndian.PutUint32(p[protocol.DatagramHeaderSize:], h.SenderIndex+1000)
		c.done = h.FragOffset+h.FragLength == h.TotalLength
	}
	return c.PacketConn.WriteTo(p, a)
}

// The genuine hello is a retransmit to the responder, which has already answered. Its answer
// has to go to the index that asked, or the dial never completes.
func TestHandshakeSurvivesAFirstHelloWithAWrongSenderIndex(t *testing.T) {
	listen := func() net.PacketConn {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	sc := listen()
	server, err := NewDatagramEndpoint(sc, WithAllowUnauthenticated())
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewDatagramEndpoint(&alteredFirstHello{PacketConn: listen()}, WithAllowUnauthenticated())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close(); _ = server.Close() }()
	go server.Serve()
	go client.Serve()

	if _, err := DialDatagram(client, sc.LocalAddr()); err != nil {
		t.Fatalf("DialDatagram: %v", err)
	}
}

// A replayed or dropped message is answered where it asks and changes nothing that is stored.
func TestOnlyAnAdvancingMessageSetsThePeerIndex(t *testing.T) {
	initiator, responder := newDriverPair(t)
	hello, err := initiator.start()
	if err != nil {
		t.Fatal(err)
	}
	cc := &captureConn{}
	l := &handshakeLoop{ep: mustEndpoint(t, cc), ds: &datagramSession{}, src: udp("198.51.100.1", 4000), driver: responder}
	deliver := func(sender uint32, body []byte) (sentTo uint32) {
		before := len(cc.writes())
		l.deliver(inboundMsg{typ: protocol.MessageTypeClientHello, body: body, sender: sender})
		if w := cc.writes(); len(w) > before {
			h, _, err := protocol.ParseDatagramHandshake(w[len(w)-1])
			if err != nil {
				t.Fatal(err)
			}
			return h.RecvIndex
		}
		return 0
	}
	if to := deliver(7, hello[0].body); to != 7 || l.peerIndex != 7 {
		t.Fatalf("first hello: sent to %d, stored %d, want 7 and 7", to, l.peerIndex)
	}
	if to := deliver(9, hello[0].body); to != 9 || l.peerIndex != 7 {
		t.Fatalf("replayed hello: sent to %d, stored %d, want 9 and 7", to, l.peerIndex)
	}
	if deliver(5, []byte("junk")); l.peerIndex != 7 {
		t.Fatalf("a dropped message moved the peer index to %d", l.peerIndex)
	}
}
