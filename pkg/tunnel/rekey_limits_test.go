package tunnel

import (
	"bytes"
	"testing"

	"github.com/sara-star-quant/quantum-go/internal/constants"
)

// The byte and record limits bound what one key seals. Once new keys take over, the traffic of the
// old key must stop counting. Otherwise every later send finds a rekey due.
func TestRekeyLimitsStartOverWithTheNewSendKey(t *testing.T) {
	swaps := map[string]func(t *testing.T, wear func(*Session)) *Session{
		"rekey exchange": func(t *testing.T, wear func(*Session)) *Session {
			st := startRekey(t, "requested")
			wear(st.initiator)
			ct, err := st.responder.PrepareRekeyResponse(st.pub, st.activation)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.initiator.ProcessRekeyResponse(ct); err != nil {
				t.Fatal(err)
			}
			return st.initiator
		},
		"eager swap": func(t *testing.T, wear func(*Session)) *Session {
			s := initStreamSession(t, RoleInitiator, 0x66)
			wear(s)
			if err := s.Rekey(bytes.Repeat([]byte{0x67}, constants.CHKEMSharedSecretSize)); err != nil {
				t.Fatal(err)
			}
			return s
		},
	}
	wears := map[string]func(*Session){
		"bytes": func(s *Session) { s.BytesSent.Add(constants.MaxBytesBeforeRekey) },
		"records": func(s *Session) {
			s.sendSeq.Add(constants.MaxPacketsBeforeRekey)
			s.PacketsSent.Add(constants.MaxPacketsBeforeRekey)
		},
	}
	for swapName, swap := range swaps {
		for wearName, wear := range wears {
			t.Run(swapName+"/"+wearName, func(t *testing.T) {
				s := swap(t, wear)
				if s.NeedsRekey() {
					t.Fatal("a fresh send key reports a rekey due because of what the old key sent")
				}
			})
		}
	}

	t.Run("the new key has its own byte limit", func(t *testing.T) {
		s := swaps["eager swap"](t, wears["bytes"])
		s.BytesSent.Add(constants.MaxBytesBeforeRekey - 1)
		if s.NeedsRekey() {
			t.Fatal("rekey due one byte below the limit")
		}
		s.BytesSent.Add(1)
		if !s.NeedsRekey() {
			t.Fatal("no rekey due at the limit")
		}
		if got := s.Stats().BytesSent; got != 2*constants.MaxBytesBeforeRekey {
			t.Fatalf("Stats().BytesSent = %d, want the session total", got)
		}
	})
}
