package tunnel

import (
	"testing"
	"time"
)

// A session the accept queue has no room for reaches no caller. The endpoint must drop it and tell
// the peer, or the peer keeps sending and the traffic keeps the idle reaper away.
func TestFullAcceptQueueClosesTheSession(t *testing.T) {
	client, server, _, ep := dgramPair(t, 1, 0, 0, 0)
	for len(ep.acceptCh) < cap(ep.acceptCh) {
		ep.acceptCh <- server.ds
	}

	ep.surface(server.ds)

	if n := ep.registry.count(); n != 0 {
		t.Fatalf("server keeps %d sessions no caller can reach, want 0", n)
	}
	deadline := time.Now().Add(10 * time.Second)
	for client.Session().State() != SessionStateClosed {
		if time.Now().After(deadline) {
			t.Fatal("client never learned that the server dropped the session")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
