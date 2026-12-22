package tunnel

import (
	"testing"

	"github.com/sara-star-quant/quantum-go/pkg/chkem"
	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// wireBytes is what the messages cost on the wire once split into datagrams.
func wireBytes(msgs []hsMessage, pad bool) int {
	n := 0
	for _, m := range msgs {
		n += handshakeWireSize(len(m.body), pad)
	}
	return n
}

// answerUntilItGivesUp feeds a hello to a responder driver and runs its timer until it gives up. It returns the
// wire bytes the hello cost, the wire bytes the responder sent back, and the first answer.
func answerUntilItGivesUp(t *testing.T, responder *dgramDriver, hello []hsMessage) (received, sent int, first []hsMessage) {
	t.Helper()
	clk := &fakeClock{t: epoch}
	responder.now = clk.now
	first = feed(responder, hello)
	received = wireBytes(hello, false)
	sent = wireBytes(first, responder.pad)
	responder.armRetransmit()
	for steps := 0; !responder.failed(); steps++ {
		if steps > 1000 {
			t.Fatal("the responder never gave up")
		}
		clk.set(responder.nextWake())
		sent += wireBytes(responder.onTimeout(), responder.pad)
	}
	return received, sent, first
}

// A responder answers a ClientHello from an address it has not verified. A forged source address
// must not make it send more than three times what that address sent, the ceiling QUIC applies
// before address validation. The count is wire bytes, with or without handshake padding.
func TestResponderSendsAtMostThreeTimesWhatAnUnverifiedAddressSent(t *testing.T) {
	for _, pad := range []bool{false, true} {
		initiator, responder := newDriverPair(t)
		responder.pad = pad
		hello, err := initiator.start()
		if err != nil {
			t.Fatal(err)
		}
		received, sent, first := answerUntilItGivesUp(t, responder, hello)
		if len(first) != 2 {
			t.Fatalf("pad=%v: the first answer has %d messages, want the flight", pad, len(first))
		}
		if sent > 3*received {
			t.Errorf("pad=%v: the responder sent %d wire bytes to an unverified address that sent %d (%.1fx), want at most 3x",
				pad, sent, received, float64(sent)/float64(received))
		}
		if flight := wireBytes(first, pad); sent < flight {
			t.Errorf("pad=%v: the responder sent %d bytes, less than its first flight of %d", pad, sent, flight)
		}
	}
}

// The first answer to a hello that draws a HelloRetryRequest is a single small message, so the
// body count alone never reaches the ceiling. Padding makes each copy cost a full datagram, and the
// ceiling has to hold on that cost.
func TestResponderHelloRetryRequestStaysWithinTheCeilingWhenPadded(t *testing.T) {
	ci, err := NewSession(RoleInitiator)
	if err != nil {
		t.Fatal(err)
	}
	ri, err := NewSession(RoleResponder)
	if err != nil {
		t.Fatal(err)
	}
	ri.AllowedKEMSuites = []chkem.SuiteID{chkem.SuiteXWing} // the initiator leads with CH-KEM-v1
	initiator := newDgramDriver(ci, (&fakeClock{t: epoch}).now)
	responder := newDgramDriver(ri, (&fakeClock{t: epoch}).now)
	responder.pad = true
	hello, err := initiator.start()
	if err != nil {
		t.Fatal(err)
	}
	received, sent, first := answerUntilItGivesUp(t, responder, hello)
	if len(first) != 1 || first[0].typ != protocol.MessageTypeHelloRetryRequest {
		t.Fatalf("the first answer is %v, want one HelloRetryRequest", first)
	}
	if sent > 3*received {
		t.Fatalf("the responder sent %d wire bytes to an unverified address that sent %d (%.1fx), want at most 3x",
			sent, received, float64(sent)/float64(received))
	}
}

// The responder's own timer cannot recover a lost ClientFinished beyond that ceiling, so the
// initiator sends it again by itself. Without the resends the dial returns, the responder never
// surfaces a session, and nothing on the initiator's side notices.
func TestInitiatorResendsClientFinishedWithoutBeingPrompted(t *testing.T) {
	initiator, responder := newDriverPair(t)
	clk := &fakeClock{t: epoch}
	initiator.now = clk.now
	hello, err := initiator.start()
	if err != nil {
		t.Fatal(err)
	}
	cf := feed(initiator, feed(responder, hello))
	if len(cf) != 1 || cf[0].typ != protocol.MessageTypeClientFinished {
		t.Fatalf("initiator emitted %v, want one ClientFinished", cf)
	}
	resent := 0
	for steps := 0; initiator.lingering() && steps < 100; steps++ {
		clk.set(initiator.nextWake())
		for _, m := range initiator.onTimeout() {
			if m.typ != protocol.MessageTypeClientFinished {
				t.Fatalf("lingering initiator sent %v, want only ClientFinished", m.typ)
			}
			// A responder that never saw the first copy completes on any of the resends.
			if resent == 0 {
				feed(responder, []hsMessage{m})
				if !responder.established() {
					t.Fatal("the responder did not complete on a resent ClientFinished")
				}
			}
			resent++
		}
	}
	if resent != finishedResends {
		t.Fatalf("the initiator resent ClientFinished %d times, want %d", resent, finishedResends)
	}
}

// The cap must not cost reliability: a hello the initiator retransmits after losing the flight is
// fresh input from the address, so the responder answers it again.
func TestResponderAnswersEveryRetransmittedHello(t *testing.T) {
	initiator, responder := newDriverPair(t)
	hello, err := initiator.start()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		out := feed(responder, hello)
		if len(out) != 2 || out[0].typ != protocol.MessageTypeServerHello {
			t.Fatalf("hello %d drew %d messages, want the cached flight", i, len(out))
		}
	}
}
