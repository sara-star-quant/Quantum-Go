package tunnel

import (
	"errors"
	"sync/atomic"
	"testing"

	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
)

type protocolErrorCounter struct {
	quietObserver
	n atomic.Int64
}

func (c *protocolErrorCounter) OnProtocolError(error) { c.n.Add(1) }

// A Close from this side that races a receive leaves the receive without a cipher. That is the
// close, not a refused record, so it must not count as a protocol error.
func TestLocalCloseRacingAReceiveIsNotAProtocolError(t *testing.T) {
	ct, rt := streamPair(t)
	t.Cleanup(func() { _ = ct.Close() })
	obs := &protocolErrorCounter{}
	rt.session.SetObserver(obs)

	_ = rt.Close()
	err := rt.failRecord(qerrors.ErrInvalidState) // what the receive returns once Close took the cipher
	if !errors.Is(err, qerrors.ErrTunnelClosed) {
		t.Fatalf("error after a local close = %v, want ErrTunnelClosed", err)
	}
	if n := obs.n.Load(); n != 0 {
		t.Fatalf("a local close counted %d protocol errors", n)
	}
}
