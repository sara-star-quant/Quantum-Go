package tunnel

import (
	"testing"
	"time"
)

// lateConn holds the reader back on its way into one socket call, as a loaded scheduler does.
type lateConn struct {
	*watchedConn
	read, deadline time.Duration
	entered        chan struct{}
}

func (c *lateConn) SetReadDeadline(at time.Time) error {
	if c.deadline > 0 && time.Until(at) > time.Minute {
		close(c.entered)
		time.Sleep(c.deadline)
	}
	return c.watchedConn.SetReadDeadline(at)
}

func (c *lateConn) Read(b []byte) (int, error) {
	if c.read > 0 {
		close(c.entered)
		time.Sleep(c.read)
		c.read = 0
	}
	return c.watchedConn.Read(b)
}

func TestStreamCloseWakesAReceiveOnItsWayToTheSocket(t *testing.T) {
	for name, late := range map[string]*lateConn{
		"before the read":     {read: 200 * time.Millisecond},
		"before the deadline": {deadline: 200 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			ct, _, cs, _ := watchedPair(t)
			ct.linger = 3 * time.Second
			if late.deadline > 0 {
				ct.readTimeout = time.Hour
			}
			if err := ct.SendPing(); err != nil {
				t.Fatal(err)
			}
			late.watchedConn, late.entered = cs, make(chan struct{})
			ct.conn = late
			got := make(chan struct{})
			go func() { _, _ = ct.Receive(); close(got) }()
			<-late.entered
			_ = ct.Close()
			select {
			case <-got:
			case <-time.After(time.Second):
				t.Fatal("Receive still blocked after Close")
			}
		})
	}
}
