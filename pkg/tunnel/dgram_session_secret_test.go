package tunnel

import (
	"bytes"
	"testing"
)

// An epoch advance zeroizes the master secret it replaces, as a stream rekey does.
func TestDatagramEpochAdvanceZeroizesTheOldMasterSecret(t *testing.T) {
	ci, _ := datagramSessionPair(t)
	ci.mu.RLock()
	old := ci.masterSecret
	ci.mu.RUnlock()
	next, err := ci.deriveNextDatagramSecret(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ci.AdvanceDatagramEpoch(next); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(old, make([]byte, len(old))) {
		t.Error("the replaced master secret was left in memory")
	}
}
