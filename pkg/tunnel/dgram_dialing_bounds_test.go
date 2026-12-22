package tunnel

import (
	"testing"

	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// A dialing session takes its index from another address, since a server may answer from one. That
// has to stay a handful of addresses: an observer of the index could otherwise spray the reassembler
// from any number of spoofed sources while the handshake runs.
func TestDialingIndexSkipsTheGateFromFewAddressesOnly(t *testing.T) {
	e := mustEndpoint(t, &captureConn{})
	e.cookiePressureHighWater = 1
	ds := &datagramSession{inbox: make(chan inboundMsg, inboxCap), closed: make(chan struct{}), retryCh: make(chan []byte, 1)}
	ds.setPeerAddr(udp("198.51.100.1", 4000))
	idx, err := e.registry.add(ds)
	if err != nil {
		t.Fatal(err)
	}
	e.registry.tryAddHalfOpen("192.0.2.1:1") // puts the endpoint under cookie pressure
	for p := range 50 {
		_ = e.routeDatagram(udp("203.0.113.9", 5000+p), clientHelloFrame(t, 9, idx, 1, 200, nil))
	}
	if n := e.reasm.sourceCount(); n < 1 || n > maxAltSources {
		t.Fatalf("spoofed sources holding a dialing index created %d reassembly entries, want 1 to %d", n, maxAltSources)
	}
	if !e.registry.knownSource(idx, "198.51.100.1:4000") {
		t.Fatal("the dialed address must pass with every other slot taken")
	}
	ds.setSession(&Session{})
	if !e.registry.knownSource(idx, "203.0.113.9:5000") {
		t.Fatal("an address admitted during the handshake must still pass once the session is up")
	}
	if e.registry.knownSource(idx, "203.0.113.200:5000") {
		t.Fatal("no new address is admitted once the session is up")
	}
}

// A message the state machine drops must not choose where the session sends.
func TestDroppedMessageIsNotAccepted(t *testing.T) {
	initiator, responder := newDriverPair(t)
	hello, err := initiator.start()
	if err != nil {
		t.Fatal(err)
	}
	responder.onInbound(protocol.MessageTypeClientHello, []byte("junk"))
	if responder.advanced {
		t.Fatal("a junk hello counted as an advance")
	}
	responder.onInbound(hello[0].typ, hello[0].body)
	if !responder.advanced {
		t.Fatal("a real hello did not count as an advance")
	}
	responder.onInbound(hello[0].typ, hello[0].body)
	if responder.advanced {
		t.Fatal("a replayed hello counted as an advance")
	}
}
