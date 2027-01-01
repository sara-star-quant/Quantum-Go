package tunnel

import (
	"testing"
	"time"
)

// Close while Rekey is completing: teardown releases the pending key pair, which Rekey may be
// decapsulating with at that moment.
func TestCloseDuringRekeyDoesNotTouchTheKeyInUse(t *testing.T) {
	var finished, cut int
	defer func() { t.Logf("rekey finished first %d times, close cut it %d times", finished, cut) }()
	for i := range 400 {
		client, server, a, b := dgramPair(t, uint64(i)+1, 0, 0, 0)
		done := make(chan struct{})
		var rerr error
		go func() { defer close(done); rerr = client.Rekey() }()
		for start := time.Now(); time.Since(start) < time.Duration(i%200)*75*time.Microsecond; {
		}
		_ = client.Close()
		<-done
		if rerr == nil {
			finished++
		} else {
			cut++
		}
		_, _, _ = server, a, b
		_ = server.Close()
		_ = a.Close()
		_ = b.Close()
	}
}

// The same guarantee without timing: while the key is in use, releasing it waits.
func TestClearPendingRekeyWaitsForTheKeyInUse(t *testing.T) {
	ds := &datagramSession{closed: make(chan struct{})}
	p := newPending(t)
	ds.setPendingRekey(p)
	p.use.Lock()
	cleared := make(chan struct{})
	go func() { defer close(cleared); ds.clearPendingRekey() }()
	select {
	case <-cleared:
		t.Fatal("cleared a key pair that was in use")
	case <-time.After(50 * time.Millisecond):
	}
	p.use.Unlock()
	<-cleared
}
