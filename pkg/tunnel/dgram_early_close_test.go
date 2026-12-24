package tunnel

import (
	"net"
	"testing"

	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// A server may close as soon as it has ClientFinished, before the client has published its session.
func TestCloseThatArrivesBeforeTheSessionIsPublishedTakesEffect(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ep, err := NewDatagramEndpoint(pc, WithAllowUnauthenticated())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ep.Close() }()
	ours, peer := datagramSessionPair(t)
	ds := &datagramSession{inbox: make(chan inboundMsg, 1), closed: make(chan struct{})}
	ds.setPeerAddr(pc.LocalAddr())
	idx, err := ep.registry.add(ds)
	if err != nil {
		t.Fatal(err)
	}
	header := protocol.EncodeDatagramHeader(protocol.DatagramHeader{
		Type: protocol.DatagramFrameClose, Epoch: peer.datagramSendEpoch(), RecvIndex: idx, Seq: 1,
	})
	tag, err := peer.DatagramSeal(header, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ep.routeDatagram(pc.LocalAddr(), append(header, tag...)); err != nil {
		t.Fatal(err)
	}

	ds.setSession(ours)
	ep.flushEarly(ds)
	if got := ours.State(); got != SessionStateClosed {
		t.Fatalf("session state = %v, want Closed", got)
	}
}
