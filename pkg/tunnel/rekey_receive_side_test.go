package tunnel

import (
	"testing"
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	"github.com/sara-star-quant/quantum-go/pkg/crypto"
)

func sendKey(s *Session) *crypto.AEAD {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sendCipher
}

// The peer's key wears with what the peer sends, which the initiator sees only as received
// records. A flow that goes one way must still rekey, or the sender's key outlives its limits.
func TestInitiatorCountsReceivedTrafficAgainstThePeersKeyLimits(t *testing.T) {
	wears := map[string]func(*Session){
		"bytes":   func(s *Session) { s.BytesReceived.Add(constants.MaxBytesBeforeRekey) },
		"records": func(s *Session) { s.PacketsRecv.Add(datagramRekeyHighWater) },
	}
	for name, wear := range wears {
		t.Run(name, func(t *testing.T) {
			s := initStreamSession(t, RoleInitiator, 0x71)
			if s.NeedsRekey() {
				t.Fatal("fresh session reports a rekey due")
			}
			wear(s)
			if !s.NeedsRekey() {
				t.Fatal("received traffic at the peer's key limit does not make a rekey due")
			}
			// The peer's next key starts counting again once the new receive key takes over.
			s.startRecvKeyEpoch()
			if s.NeedsRekey() {
				t.Fatal("a new receive key still counts the old key's traffic")
			}
		})
	}
}

// A download never makes the initiator send, so only its receive path can start the rekey.
func TestOneWayDownloadRekeysAndKeepsFlowing(t *testing.T) {
	ct, rt, _, _, ci, _ := rekeyPair(t)
	errs := make(chan error, 2)
	for _, tr := range []*Transport{ct, rt} {
		go func() {
			for {
				if _, err := tr.Receive(); err != nil {
					errs <- err
					return
				}
			}
		}()
	}

	// Pretend the session has run past its lifetime. The initiator has sent nothing.
	ci.mu.Lock()
	ci.EstablishedAt = time.Now().Add(-time.Duration(constants.MaxSessionDurationSeconds+1) * time.Second)
	ci.mu.Unlock()
	before := sendKey(ci)

	deadline := time.Now().Add(10 * time.Second)
	for sendKey(ci) == before {
		if time.Now().After(deadline) {
			t.Fatal("the initiator never rekeyed while receiving a one-way flow")
		}
		if err := rt.Send([]byte("download")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond) // pacing a producer, not ordering events
	}
	rotated := sendKey(ci)
	for range 300 {
		if err := rt.Send([]byte("after the rekey")); err != nil {
			t.Fatalf("send after the rekey: %v", err)
		}
		time.Sleep(time.Millisecond) // pacing a producer, not ordering events
	}
	if sendKey(ci) != rotated {
		t.Fatal("a second rekey started right after the first, before the new key counted")
	}
	select {
	case err := <-errs:
		t.Fatalf("a reader ended: %v", err)
	default:
	}
}

// Once the initiator has the responder's answer, the responder seals under the new key. Whatever the
// old key received no longer counts, even before the first new-key record arrives. Otherwise a send in
// that gap finds the rekey still due and starts a second one.
func TestNoSecondRekeyIsDueBetweenTheResponseAndTheFirstNewKeyRecord(t *testing.T) {
	st := startRekey(t, "requested")
	st.initiator.BytesReceived.Add(constants.MaxBytesBeforeRekey)
	ct, err := st.responder.PrepareRekeyResponse(st.pub, st.activation)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.initiator.ProcessRekeyResponse(ct); err != nil {
		t.Fatal(err)
	}
	if st.initiator.NeedsRekey() {
		t.Fatal("a rekey is due right after one finished, because the old receive key's traffic still counts")
	}
}
