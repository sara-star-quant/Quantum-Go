package tunnel

import (
	"bytes"
	"testing"
)

// A hello the responder cannot answer must leave nothing behind, so the genuine one that follows
// still completes. A zeroed X25519 share parses and fails only when the responder encapsulates.
func TestFailedClientHelloLeavesNoTrace(t *testing.T) {
	initiator, responder := newFSMPair(t)
	chs, err := initiator.start()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := initiator.hs.codec.DecodeClientHello(chs[0].body)
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(chs[0].body)
	at := bytes.Index(bad, msg.CHKEMPublicKey)
	clear(bad[at : at+32])
	if out, _ := responder.onMessage(chs[0].typ, bad); out != nil {
		t.Fatalf("a zeroed key share was answered: %v", out)
	}

	flight, _ := responder.onMessage(chs[0].typ, chs[0].body)
	sh, sf := serverFlight(t, flight)
	initiator.onMessage(sh.typ, sh.body)
	if _, done := initiator.onMessage(sf.typ, sf.body); !done {
		t.Fatal("the initiator rejected the flight that answers its genuine hello")
	}
}
