package tunnel

import (
	"testing"
	"time"

	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// Long enough that a loaded runner does not miss every probe in one window.
const testIdle = 800 * time.Millisecond

func shortIdlePair(t *testing.T) (client, server *DatagramConn, a, b *memPacketConn) {
	t.Helper()
	client, server, epA, epB := dgramPairOn(t, func(x, y *memPacketConn) { a, b = x, y }, 1, 0, 0, 0,
		func(ep *DatagramEndpoint) { ep.idleTimeout = testIdle })
	t.Cleanup(func() { _ = epA.Close(); _ = epB.Close() })
	return client, server, a, b
}

// cut loses every datagram written on c from now on.
func cut(c *memPacketConn) {
	c.fault.mu.Lock()
	defer c.fault.mu.Unlock()
	c.fault.dropP = 1
}

func TestSenderToAVanishedPeerIsReaped(t *testing.T) {
	client, _, a, b := shortIdlePair(t)
	cut(a)
	cut(b)
	deadline := time.Now().Add(5 * testIdle)
	for client.Send([]byte("x")) == nil {
		if time.Now().After(deadline) {
			t.Fatal("a session whose peer is gone outlived five idle periods")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestListenOnlyPeerKeepsTheSession(t *testing.T) {
	client, server, _, _ := shortIdlePair(t)
	go func() {
		for {
			if _, err := server.Recv(); err != nil {
				return
			}
		}
	}()
	for end := time.Now().Add(5 * testIdle); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if err := client.Send([]byte("x")); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	if client.isClosed() || server.isClosed() {
		t.Fatalf("closed under one-way traffic: client %v, server %v", client.isClosed(), server.isClosed())
	}
}

// Probes and their answers are not traffic, so two quiet peers still time out.
func TestQuietPeersStillTimeOut(t *testing.T) {
	client, server, _, _ := shortIdlePair(t)
	if err := client.Send([]byte("x")); err != nil {
		t.Fatalf("send: %v", err)
	}
	for _, c := range []*DatagramConn{client, server} {
		select {
		case <-c.ds.closed:
		case <-time.After(5 * testIdle):
			t.Fatal("a quiet session was never reaped")
		}
	}
}

// One answer per fresh probe: a replayed or forged PING gets none and a PONG gets none.
func TestOnlyAFreshPingIsAnswered(t *testing.T) {
	a, b := memPipe(1, 0, 0, 0)
	ep := mustEndpoint(t, a)
	defer func() { _ = ep.Close() }()
	ours, peer := datagramSessionPair(t)
	ds := &datagramSession{closed: make(chan struct{})}
	ds.setPeerAddr(b.addr)
	ds.setSession(ours)
	idx, err := ep.registry.add(ds)
	if err != nil {
		t.Fatal(err)
	}
	frame := func(ft protocol.DatagramFrameType, seq uint64) []byte {
		header := protocol.EncodeDatagramHeader(protocol.DatagramHeader{
			Type: ft, Epoch: peer.datagramSendEpoch(), RecvIndex: idx, Seq: seq,
		})
		tag, err := peer.DatagramSeal(header, seq, nil)
		if err != nil {
			t.Fatal(err)
		}
		return append(header, tag...)
	}
	answers := func(data []byte) int {
		before := len(b.in)
		if err := ep.routeDatagram(b.addr, data); err != nil {
			t.Fatal(err)
		}
		return len(b.in) - before
	}

	forged := frame(protocol.DatagramFramePing, 1)
	forged[len(forged)-1] ^= 1
	if n := answers(forged); n != 0 {
		t.Fatalf("a forged PING drew %d answers", n)
	}
	ping := frame(protocol.DatagramFramePing, 1)
	if n := answers(ping); n != 1 {
		t.Fatalf("a PING drew %d answers, want 1", n)
	}
	ours.lastHeardNanos.Store(0)
	if n := answers(ping); n != 0 || ours.lastHeardNanos.Load() != 0 {
		t.Fatalf("a replayed PING drew %d answers or counted as a sign of life", n)
	}
	if n := answers(frame(protocol.DatagramFramePong, 2)); n != 0 {
		t.Fatalf("a PONG drew %d answers", n)
	}
	if ours.lastHeardNanos.Load() == 0 {
		t.Fatal("a fresh PONG did not count as a sign of life")
	}
}

// A sender's clock starts at its first unanswered send, so a send after a long quiet spell
// still gets probed. A 6.2 peer answers no probe, so what we send it keeps the session.
func TestWhichSessionsAreReapedOrProbed(t *testing.T) {
	const idleBefore, quietBefore = 50, 60
	var r connRegistry
	s, _ := datagramSessionPair(t)
	ds := &datagramSession{closed: make(chan struct{})}
	ds.setSession(s)
	r.byIndex = map[uint32]*datagramSession{1: ds}
	for name, tc := range map[string]struct {
		minor                   uint8
		activity, heard, sentAt int64
		reap, probe             int
	}{
		"older peer, still sending":   {2, 100, 1, 100, 0, 0},
		"silent, nothing waiting":     {3, 1, 1, 0, 1, 0},
		"sent just now after silence": {3, 55, 1, 55, 0, 1},
		"waited too long":             {3, 100, 1, 40, 1, 0},
		"waiting, not yet overdue":    {3, 70, 55, 70, 0, 1},
		"answered":                    {3, 70, 70, 55, 0, 0},
	} {
		s.Version = protocol.Version{Major: 6, Minor: tc.minor}
		s.lastActivityNanos.Store(tc.activity)
		s.lastHeardNanos.Store(tc.heard)
		s.waitingNanos.Store(tc.sentAt)
		if reap, probe := r.overdue(idleBefore, quietBefore); len(reap) != tc.reap || len(probe) != tc.probe {
			t.Errorf("%s: reap %d probe %d, want %d %d", name, len(reap), len(probe), tc.reap, tc.probe)
		}
	}
}
