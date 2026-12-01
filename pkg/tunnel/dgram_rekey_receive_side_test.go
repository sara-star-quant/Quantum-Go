package tunnel

import (
	"testing"
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
)

// The responder's key wears with what the responder sends. The initiator starts every rekey and
// sees that traffic only as received datagrams, so it counts them against the epoch.
func TestDatagramRekeyDueOnReceivedTraffic(t *testing.T) {
	s, err := NewSession(RoleInitiator)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InitializeDatagramKeys(make([]byte, constants.CHKEMSharedSecretSize), constants.CipherSuiteAES256GCM); err != nil {
		t.Fatal(err)
	}
	if s.datagramRekeyDueOnRecv() {
		t.Fatal("fresh epoch reported due")
	}
	s.PacketsRecv.Add(datagramRekeyHighWater)
	if !s.datagramRekeyDueOnRecv() {
		t.Fatal("received datagrams at the epoch's wear limit do not make a rekey due")
	}
	if _, err := s.AdvanceDatagramEpoch(make([]byte, constants.CHKEMSharedSecretSize)); err != nil {
		t.Fatal(err)
	}
	if s.datagramRekeyDueOnRecv() {
		t.Fatal("a new epoch still counts the old epoch's datagrams")
	}
}

// A download never makes the initiator send, so only its receive path can start the rekey.
func TestDatagramOneWayDownloadRekeys(t *testing.T) {
	client, server, _, _ := dgramPair(t, 1, 0, 0, 0)
	go func() {
		for {
			if _, err := client.Recv(); err != nil {
				return
			}
		}
	}()

	cs := client.Session()
	cs.mu.Lock()
	cs.dgramEpochs.cur.startedAt = time.Now().Add(-time.Duration(constants.MaxSessionDurationSeconds+1) * time.Second)
	cs.mu.Unlock()
	before := cs.datagramSendEpoch()

	deadline := time.Now().Add(15 * time.Second)
	for cs.datagramSendEpoch() == before {
		if time.Now().After(deadline) {
			t.Fatal("the initiator never rekeyed while receiving a one-way flow")
		}
		for range 256 {
			if err := server.Send([]byte("download")); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(2 * time.Millisecond) // pacing a producer, not ordering events
	}
}

// A datagram numbered just before a rekey advances the epoch is sealed after it, so its number is
// below the new epoch's start. That is not an exhausted key: the count under the new key is zero.
func TestDatagramSealJustBeforeTheEpochStartIsNotNonceExhaustion(t *testing.T) {
	s, err := NewSession(RoleInitiator)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InitializeDatagramKeys(make([]byte, constants.CHKEMSharedSecretSize), constants.CipherSuiteAES256GCM); err != nil {
		t.Fatal(err)
	}
	s.sendSeq.Store(10)
	if _, err := s.AdvanceDatagramEpoch(make([]byte, constants.CHKEMSharedSecretSize)); err != nil {
		t.Fatal(err)
	}
	aad := make([]byte, 14)
	if _, err := s.DatagramSeal(aad, 9, []byte("x")); err != nil {
		t.Errorf("DatagramSeal below the epoch start: %v", err)
	}
	if _, err := s.DatagramSealTo(nil, aad, 9, []byte("x"), nil); err != nil {
		t.Errorf("DatagramSealTo below the epoch start: %v", err)
	}
}
