package tunnel

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
)

// watchedConn reports when the socket under a transport is really closed.
type watchedConn struct {
	*net.TCPConn
	once   sync.Once
	closed chan struct{}
}

func (c *watchedConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.TCPConn.Close()
}

func (c *watchedConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// watchedPair is pipePair over loopback TCP, which has the buffers and the resets a pipe lacks.
func watchedPair(t *testing.T) (client, server *Transport, cs, ss *watchedConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	acc := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); acc <- c }()
	ca, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	spy := func(c net.Conn) *watchedConn {
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		return &watchedConn{TCPConn: c.(*net.TCPConn), closed: make(chan struct{})}
	}
	cs, ss = spy(ca), spy(<-acc)
	ci, _ := NewSession(RoleInitiator)
	ri, _ := NewSession(RoleResponder)
	errs := make(chan error, 1)
	go func() { errs <- ResponderHandshake(ri, ss) }()
	if err := InitiatorHandshake(ci, cs); err != nil {
		t.Fatal(err)
	}
	if err := within(t, "handshake", func() error { return <-errs }); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultTransportConfig()
	cfg.ReadTimeout, cfg.WriteTimeout = 0, 0
	if client, err = NewTransport(ci, cs, cfg); err != nil {
		t.Fatal(err)
	}
	if server, err = NewTransport(ri, ss, cfg); err != nil {
		t.Fatal(err)
	}
	return client, server, cs, ss
}

func age(tr *Transport, by time.Duration) {
	tr.session.mu.Lock()
	tr.session.EstablishedAt = time.Now().Add(-by)
	tr.session.mu.Unlock()
}

const queued, record = 8 << 20, 32 << 10

// sendThenClose sends queued bytes and closes without ever reading, as a forwarder does once
// both directions have finished.
func sendThenClose(from *Transport) <-chan error {
	done := make(chan error, 1)
	go func() {
		for range queued / record {
			if err := from.Send(make([]byte, record)); err != nil {
				done <- err
				return
			}
		}
		done <- from.Close()
	}()
	return done
}

// receiveAll reads slowly, so the sender has closed while data is still queued.
func receiveAll(t *testing.T, at *Transport, sent <-chan error) {
	t.Helper()
	var got int
	for {
		data, err := at.Receive()
		if err != nil {
			if got != queued || !errors.Is(err, qerrors.ErrTunnelClosed) || errors.Is(err, qerrors.ErrTruncated) {
				t.Fatalf("received %d of %d bytes, then: %v", got, queued, err)
			}
			break
		}
		time.Sleep(2 * time.Millisecond) // the sender stays a buffer ahead, up to its close
		got += len(data)
	}
	if err := within(t, "send and close", func() error { return <-sent }); err != nil {
		t.Fatal(err)
	}
}

// The response to our own rekey is on its way when we close. Closing the socket on it would
// reset the connection and drop what the peer has not received yet.
func TestStreamCloseKeepsDataWhileItsRekeyIsUnanswered(t *testing.T) {
	ct, st, _, _ := watchedPair(t)
	if err := ct.SendRekey(); err != nil {
		t.Fatal(err)
	}
	receiveAll(t, st, sendThenClose(ct))
}

// The peer of an old session starts a rekey when it reads our data, possibly after we closed.
func TestStreamCloseKeepsDataWhenThePeerIsDueToRekey(t *testing.T) {
	for _, wrapped := range []bool{false, true} {
		ct, st, _, ss := watchedPair(t)
		if wrapped { // a listener with per-IP limits wraps the socket
			st.conn = &rateLimitedConn{Conn: ss}
		}
		age(ct, 2*time.Hour)
		age(st, 2*time.Hour)
		receiveAll(t, ct, sendThenClose(st))
	}
}

// An ordinary close lets go of the socket before it returns, on both roles.
func TestStreamCloseReleasesTheSocketAtOnce(t *testing.T) {
	ct, _, cs, _ := watchedPair(t)
	_ = ct.Close()
	if !cs.isClosed() {
		t.Error("the initiator kept its socket")
	}
	_, st, _, ss := watchedPair(t)
	_ = st.Close()
	if !ss.isClosed() {
		t.Error("the responder kept its socket")
	}
}

// A peer that never closes cannot hold the socket past the bound, and Close does not wait.
func TestStreamCloseBoundsTheWaitForThePeer(t *testing.T) {
	ct, _, cs, _ := watchedPair(t)
	ct.linger = 300 * time.Millisecond
	if err := ct.SendRekey(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = ct.Close()
	if took := time.Since(start); took > ct.linger/2 || cs.isClosed() {
		t.Fatalf("Close took %v, socket closed: %v", took, cs.isClosed())
	}
	select {
	case <-cs.closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the socket outlived the bound")
	}
}

// A pong that reaches a closed socket resets the connection like a late rekey record does.
func TestStreamCloseKeepsDataWhileAPingIsUnanswered(t *testing.T) {
	ct, st, _, _ := watchedPair(t)
	if err := ct.SendPing(); err != nil {
		t.Fatal(err)
	}
	receiveAll(t, st, sendThenClose(ct))
}

// Sockets waiting out their peer are bounded: a caller frees its own connection slot when Close
// returns, so past the cap a close lets go at once.
func TestStreamCloseStopsLingeringPastTheCap(t *testing.T) {
	held := lingering.Add(maxLingering)
	defer lingering.Add(-maxLingering)
	ct, _, cs, _ := watchedPair(t)
	if err := ct.SendRekey(); err != nil {
		t.Fatal(err)
	}
	_ = ct.Close()
	if !cs.isClosed() {
		t.Fatalf("socket kept with %d already lingering", held)
	}
}

// A reader blocked in Receive returns when its own side closes, even while the close waits for
// the peer: the connection slot of a forwarder is held until the reader is gone.
func TestStreamCloseWakesABlockedReceive(t *testing.T) {
	ct, _, _, _ := watchedPair(t)
	ct.linger = 3 * time.Second
	if err := ct.SendPing(); err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{})
	go func() { _, _ = ct.Receive(); close(got) }()
	time.Sleep(100 * time.Millisecond) // let the reader block
	_ = ct.Close()
	select {
	case <-got:
	case <-time.After(time.Second):
		t.Fatal("Receive still blocked after Close")
	}
}
