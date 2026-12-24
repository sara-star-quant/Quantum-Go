package tunnel

import (
	"testing"
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// A rekey that lands while a send is in progress must not leave the frame labeled with one epoch
// and sealed under another: the peer drops it as a forgery.
func TestSendDuringRekeyLabelsFramesWithTheSealingEpoch(t *testing.T) {
	const rekeys = 200
	secret := func(i int) []byte {
		b := make([]byte, constants.CHKEMSharedSecretSize)
		b[0] = byte(i + 1)
		return b
	}

	conn := &captureConn{}
	e := mustEndpoint(t, conn)
	t.Cleanup(func() { _ = e.Close() })
	_, peer, ds := registerEstablished(t, e, udp("198.51.100.1", 4000))
	c := &DatagramConn{ep: e, ds: ds}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range rekeys {
			if _, err := ds.getSession().AdvanceDatagramEpoch(secret(i)); err != nil {
				t.Errorf("advance: %v", err)
				return
			}
			time.Sleep(50 * time.Microsecond)
		}
	}()
	for running := true; running; {
		if err := c.Send([]byte("one")); err != nil {
			t.Fatalf("Send: %v", err)
		}
		if err := c.SendBatch([][]byte{[]byte("two")}); err != nil {
			t.Fatalf("SendBatch: %v", err)
		}
		select {
		case <-done:
			running = false
		default:
		}
	}

	// Frames are in send order, so the peer catches up one epoch at a time.
	next, bad := 0, 0
	frames := conn.writes()
	for _, f := range frames {
		hdr, body, err := protocol.ParseDatagramHeader(f)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		for peer.datagramSendEpoch() != hdr.Epoch && next < rekeys {
			if _, err := peer.AdvanceDatagramEpoch(secret(next)); err != nil {
				t.Fatalf("peer advance: %v", err)
			}
			next++
		}
		if _, err := peer.DatagramOpen(hdr.Epoch, hdr.Seq, body, protocol.DatagramAAD(f)); err != nil {
			bad++
		}
	}
	if bad != 0 {
		t.Fatalf("%d of %d frames did not open under the epoch in their header", bad, len(frames))
	}
}
