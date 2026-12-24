package tunnel

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
)

// The session drops the previous epoch's key when its retain window ends, without waiting for the
// next rekey.
func TestPreviousEpochIsDroppedAfterRetainWindow(t *testing.T) {
	a, _ := datagramSessionPair(t)
	synctest.Test(t, func(t *testing.T) {
		if _, err := a.AdvanceDatagramEpoch(make([]byte, constants.CHKEMSharedSecretSize)); err != nil {
			t.Fatalf("advance: %v", err)
		}
		held := func() bool {
			a.mu.RLock()
			defer a.mu.RUnlock()
			return a.dgramEpochs.prev != nil
		}
		window := constants.DatagramPrevEpochRetainSeconds * time.Second
		time.Sleep(window - time.Second)
		synctest.Wait()
		if !held() {
			t.Fatal("previous epoch dropped inside its retain window")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if held() {
			t.Fatal("previous epoch still referenced after its retain window")
		}
	})
}
