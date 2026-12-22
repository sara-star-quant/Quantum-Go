package tunnel

import (
	"errors"
	"testing"

	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// The connection index travels in the clear and ServerHello hands it to any peer before
// authentication. It must not let other source addresses skip the cookie gate, or one hello is
// enough to fill the reassembler from spoofed sources.
func TestLiveIndexFromAnotherSourceDoesNotSkipTheCookieGate(t *testing.T) {
	e := mustEndpoint(t, &captureConn{})
	e.cookiePressureHighWater = 1
	ds := &datagramSession{inbox: make(chan inboundMsg, inboxCap), closed: make(chan struct{})}
	ds.setPeerAddr(udp("198.51.100.1", 4000))
	idx, err := e.registry.add(ds)
	if err != nil {
		t.Fatal(err)
	}
	e.registry.tryAddHalfOpen("198.51.100.1:4000") // puts the endpoint under cookie pressure
	for p := range 50 {
		_ = e.routeDatagram(udp("203.0.113.9", 5000+p), clientHelloFrame(t, 9, idx, 1, 200, nil))
	}
	if n := e.reasm.sourceCount(); n != 0 {
		t.Fatalf("spoofed sources holding a live index created %d reassembly entries, want 0", n)
	}
	_ = e.routeDatagram(udp("198.51.100.1", 4000), clientHelloFrame(t, 1, idx, 1, 200, nil))
	if n := e.reasm.sourceCount(); n != 1 {
		t.Fatalf("the session's own address created %d reassembly entries, want 1", n)
	}
}

// The send ceiling counts bytes from the peer's address. A message another address sends to the
// same index earns nothing and cannot move the index the session sends to.
func TestMessageFromAnotherSourceIsMarkedForeign(t *testing.T) {
	e := mustEndpoint(t, &captureConn{})
	ds := &datagramSession{inbox: make(chan inboundMsg, inboxCap), closed: make(chan struct{})}
	ds.setPeerAddr(udp("198.51.100.1", 4000))
	idx, err := e.registry.add(ds)
	if err != nil {
		t.Fatal(err)
	}
	h := protocol.DatagramHandshakeHeader{DatagramHeader: protocol.DatagramHeader{RecvIndex: idx}, MsgType: protocol.MessageTypeClientFinished}
	e.deliverHandshake(udp("203.0.113.9", 5000), h, []byte("x"))
	e.deliverHandshake(udp("198.51.100.1", 4000), h, []byte("x"))
	if first, second := <-ds.inbox, <-ds.inbox; !first.foreign || second.foreign {
		t.Fatalf("foreign = %v then %v, want true then false", first.foreign, second.foreign)
	}
}

func TestForeignBytesEarnNoSendBudget(t *testing.T) {
	initiator, responder := newDriverPair(t)
	hello, err := initiator.start()
	if err != nil {
		t.Fatal(err)
	}
	if out := feed(responder, hello); len(out) != 2 {
		t.Fatalf("first answer has %d messages, want the flight", len(out))
	}
	spent := 0
	for range 10 {
		if out := responder.onInboundFrom(hello[0].typ, hello[0].body, true); out != nil {
			spent++
		}
	}
	if spent > 1 {
		t.Fatalf("hellos from another address drew %d flights, want at most the one the own address paid for", spent)
	}
}

// An endpoint configured only to check inbound peers has nothing to check a server with.
func TestDialDatagramNeedsSomethingThatAuthenticatesTheServer(t *testing.T) {
	ep, err := NewDatagramEndpoint(&captureConn{}, WithPSKLookup(func([]byte) []byte { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DialDatagram(ep, udp("198.51.100.1", 4000)); !errors.Is(err, qerrors.ErrAuthenticationRequired) {
		t.Fatalf("DialDatagram: %v, want ErrAuthenticationRequired", err)
	}
}
