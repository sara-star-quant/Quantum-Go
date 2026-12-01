package tunnel

import (
	"errors"
	"testing"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
)

// A stream is ordered, so every record must carry the next sequence number. A receiver that
// accepts any fresh number inside its replay window lets an attacker who relays the connection
// delete or reorder records without being noticed.
func TestStreamReceiverRefusesADeletedRecord(t *testing.T) {
	ct, rt := streamPair(t)
	t.Cleanup(func() { _ = ct.Close(); _ = rt.Close() })

	if _, _, err := ct.session.Encrypt([]byte("never sent")); err != nil { // takes sequence number 0
		t.Fatal(err)
	}
	if err := ct.Send([]byte("sent as number 1")); err != nil {
		t.Fatal(err)
	}

	data, err := receiveResult(t, rt)
	if err == nil {
		t.Fatalf("a record after a deleted one was delivered: %q", data)
	}
	if !errors.Is(err, qerrors.ErrInvalidMessage) {
		t.Fatalf("error = %v, want ErrInvalidMessage", err)
	}
	if _, err := rt.Receive(); !errors.Is(err, qerrors.ErrTunnelClosed) {
		t.Fatalf("after the refused record the tunnel is open: %v", err)
	}
}

func TestStreamReceiverRefusesReorderedRecords(t *testing.T) {
	ct, rt := streamPair(t)
	t.Cleanup(func() { _ = ct.Close(); _ = rt.Close() })

	first, seq0, err := ct.session.Encrypt([]byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	second, seq1, err := ct.session.Encrypt([]byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		seq uint64
		ct  []byte
	}{{seq1, second}, {seq0, first}} { // the second record goes first
		msg, err := ct.codec.EncodeData(r.seq, r.ct)
		if err != nil {
			t.Fatal(err)
		}
		if err := ct.writeFrame(msg); err != nil {
			t.Fatal(err)
		}
	}

	if data, err := receiveResult(t, rt); err == nil {
		t.Fatalf("a record that arrived out of order was delivered: %q", data)
	}
}

// A seal that fails writes nothing, so it must not use up a sequence number. A gap would end a
// healthy tunnel at the receiver.
func TestFailedSealDoesNotConsumeASequenceNumber(t *testing.T) {
	s := initStreamSession(t, RoleInitiator, 0x61)
	s.sendEpochStartSeq.Store(0)
	s.sendSeq.Store(constants.MaxPacketsBeforeRekey)

	if _, _, err := s.Encrypt([]byte("over the cap")); !errors.Is(err, qerrors.ErrNonceExhausted) {
		t.Fatalf("Encrypt at the cap: %v, want ErrNonceExhausted", err)
	}
	if got := s.sendSeq.Load(); got != constants.MaxPacketsBeforeRekey {
		t.Fatalf("a refused seal moved the sequence number to %d", got)
	}

	s.sendEpochStartSeq.Store(constants.MaxPacketsBeforeRekey) // a rekey took over
	_, seq, err := s.Encrypt([]byte("after the rekey"))
	if err != nil {
		t.Fatal(err)
	}
	if seq != constants.MaxPacketsBeforeRekey {
		t.Fatalf("first record after the refusal has number %d, want %d with no gap", seq, constants.MaxPacketsBeforeRekey)
	}
}
