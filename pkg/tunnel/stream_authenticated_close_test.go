package tunnel

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// endsTruncated requires the receive and every later one to report a cut stream, so a caller
// that reads again does not mistake it for a clean end.
func endsTruncated(t *testing.T, tr *Transport) {
	t.Helper()
	for i := range 2 {
		data, err := receiveResult(t, tr)
		if !errors.Is(err, qerrors.ErrTruncated) {
			t.Fatalf("receive %d = %q, %v, want ErrTruncated", i, data, err)
		}
		if !errors.Is(err, qerrors.ErrTunnelClosed) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("receive %d: %v must match ErrTunnelClosed and io.ErrUnexpectedEOF", i, err)
		}
	}
}

func endsClean(t *testing.T, tr *Transport) {
	t.Helper()
	for i := range 2 {
		data, err := receiveResult(t, tr)
		if !errors.Is(err, qerrors.ErrTunnelClosed) || errors.Is(err, qerrors.ErrTruncated) {
			t.Fatalf("receive %d = %q, %v, want a clean ErrTunnelClosed", i, data, err)
		}
	}
}

func closePair(t *testing.T) (client, server *Transport) {
	t.Helper()
	client, server = streamPair(t)
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

func closeAlert() []byte {
	return protocol.NewCodec().EncodeAlert(protocol.AlertLevelWarning, protocol.AlertCodeCloseNotify, "connection closed")
}

func TestStreamCloseByThePeerIsClean(t *testing.T) {
	ct, rt := closePair(t)
	if err := ct.Send([]byte("last")); err != nil {
		t.Fatal(err)
	}
	_ = ct.Close()
	if data, err := receiveResult(t, rt); err != nil || string(data) != "last" {
		t.Fatalf("last record = %q, %v", data, err)
	}
	endsClean(t, rt)
}

func TestStreamCloseRecordLayout(t *testing.T) {
	ct, _ := closePair(t)
	frame, err := ct.session.sealCloseFrame()
	if err != nil {
		t.Fatal(err)
	}
	if want := protocol.HeaderSize + 8 + 16; len(frame) != want || frame[0] != byte(protocol.MessageTypeClose) {
		t.Fatalf("close record = %x, want %d bytes of type 0x14", frame, want)
	}
}

// A failed rekey closes this side by itself. The peer sealed nothing, so what follows is a cut.
func TestStreamEndAfterAFailedRekeyIsTruncation(t *testing.T) {
	for name, then := range map[string]func(t *testing.T, ct, rt *Transport){
		"next receive": func(*testing.T, *Transport, *Transport) {},
		"refused record": func(t *testing.T, _, rt *Transport) {
			if err := rt.failRecord(qerrors.ErrInvalidState); errors.Is(err, qerrors.ErrTunnelClosed) && !errors.Is(err, qerrors.ErrTruncated) {
				t.Fatalf("the failing receive reported a clean close: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ct, rt := closePair(t)
			rt.failRekey()
			then(t, ct, rt)
			endsTruncated(t, rt)
		})
	}
}

// A receiver that is slow to drain must still get the close record of a peer that did close.
// The pipe has no buffer, so the record waits for the reader, as it does behind a full socket.
func TestStreamCloseWaitsForASlowReceiver(t *testing.T) {
	ct, rt := pipePair(t)

	closed := make(chan struct{})
	go func() { defer close(closed); _ = ct.Close() }()
	time.Sleep(400 * time.Millisecond) // the condition under test: a reader that is behind
	endsClean(t, rt)
	within(t, "Close", func() bool { <-closed; return true })
}

// pipePair is a stream pair with no buffer between the ends: a write waits for the reader.
func pipePair(t *testing.T) (client, server *Transport) {
	t.Helper()
	ca, cb := net.Pipe()
	t.Cleanup(func() { _ = ca.Close(); _ = cb.Close() })
	ci, _ := NewSession(RoleInitiator)
	ri, _ := NewSession(RoleResponder)
	errs := make(chan error, 1)
	go func() { errs <- ResponderHandshake(ri, cb) }()
	if err := InitiatorHandshake(ci, ca); err != nil {
		t.Fatal(err)
	}
	if err := within(t, "handshake", func() error { return <-errs }); err != nil {
		t.Fatal(err)
	}
	client, err := NewTransport(ci, ca, DefaultTransportConfig())
	if err != nil {
		t.Fatal(err)
	}
	server, err = NewTransport(ri, cb, DefaultTransportConfig())
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

// A Send stuck on a peer that stopped reading must not give Close a second full wait.
func TestStreamCloseWaitsOnceBehindAStuckSend(t *testing.T) {
	ct, _ := pipePair(t)
	sent := make(chan error, 1)
	go func() { sent <- ct.Send([]byte("never read")) }()
	time.Sleep(100 * time.Millisecond) // let the Send block in its write
	start := time.Now()
	_ = within(t, "Close", ct.Close)
	if took, limit := time.Since(start), ct.closeWait()*3/2; took > limit {
		t.Fatalf("Close took %v, want about %v", took, ct.closeWait())
	}
	_ = within(t, "Send", func() error { return <-sent })
}

// A Send that lost the race with Close must not put a record after the close notice and report
// success: the peer has already ended the stream.
func TestStreamSendBehindACloseIsRefused(t *testing.T) {
	ct, _ := closePair(t)
	ct.markClosed()
	for name, send := range map[string]func() error{
		"send":  func() error { return ct.sealAndWrite([]byte("late")) },
		"batch": func() error { return ct.sealAndWriteBatch([][]byte{[]byte("late")}) },
	} {
		if err := send(); !errors.Is(err, qerrors.ErrTunnelClosed) {
			t.Errorf("%s = %v, want ErrTunnelClosed", name, err)
		}
	}
}

// Closing a pool must not add up the close wait of every stalled connection.
func TestPoolCloseDoesNotWaitForConnectionsOneByOne(t *testing.T) {
	pool := &Pool{}
	var wait time.Duration
	for range 3 {
		ct, _ := pipePair(t)
		wait = ct.closeWait()
		pool.conns = append(pool.conns, &pooledConn{tunnel: &Tunnel{Transport: ct}})
	}
	start := time.Now()
	_ = within(t, "Pool.Close", pool.Close)
	if took := time.Since(start); took > 2*wait {
		t.Fatalf("Pool.Close took %v for three stalled connections, want about %v", took, wait)
	}
}

// A rekey in flight leaves the session in a state other than established. The close must
// still go out, or the peer reports a cut.
func TestStreamCloseDuringARekeyIsClean(t *testing.T) {
	ct, rt := closePair(t)
	ct.session.SetState(SessionStateRekeying)
	_ = ct.Close()
	endsClean(t, rt)
}

func TestStreamForgedCloseAlertIsTruncation(t *testing.T) {
	ct, rt := closePair(t)
	if err := ct.writeFrame(closeAlert()); err != nil {
		t.Fatal(err)
	}
	endsTruncated(t, rt)
}

func TestStreamForgedCloseRecordIsTruncation(t *testing.T) {
	ct, rt := closePair(t)
	if err := ct.writeFrame([]byte{byte(protocol.MessageTypeClose), 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	endsTruncated(t, rt)
}

func TestStreamBareEOFIsTruncation(t *testing.T) {
	ct, rt := closePair(t)
	_ = ct.conn.Close()
	endsTruncated(t, rt)
}

func TestStreamCutInsideARecordIsTruncation(t *testing.T) {
	ct, rt := closePair(t)
	if err := ct.writeFrame([]byte{byte(protocol.MessageTypeData), 0, 0, 0, 40, 1, 2}); err != nil {
		t.Fatal(err)
	}
	_ = ct.conn.Close()
	endsTruncated(t, rt)
}

// A data record's additional data is its number alone, so the close record must bind its type:
// otherwise an attacker retypes an empty data record into a close.
func TestStreamRetypedDataRecordDoesNotClose(t *testing.T) {
	ct, rt := closePair(t)
	sealed, seq, err := ct.session.Encrypt(nil)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := ct.codec.EncodeData(seq, sealed)
	if err != nil {
		t.Fatal(err)
	}
	msg[0] = byte(protocol.MessageTypeClose)
	if err := ct.writeFrame(msg); err != nil {
		t.Fatal(err)
	}
	if _, err := receiveResult(t, rt); err == nil || errors.Is(err, qerrors.ErrTunnelClosed) {
		t.Fatalf("a retyped data record gave %v, want the authentication failure", err)
	}
	endsTruncated(t, rt)
}

// A 6.0 peer has no close record. It must get the alert it knows, and its alert or bare EOF
// keeps meaning a close.
func TestStreamCloseWithAnOlderPeerKeepsItsMeaning(t *testing.T) {
	for name, end := range map[string]func(*Transport){
		"alert": func(ct *Transport) { _ = ct.writeFrame(closeAlert()) },
		"eof":   func(ct *Transport) { _ = ct.conn.Close() },
		"close": func(ct *Transport) { ct.session.Version.Minor = 0; _ = ct.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			ct, rt := closePair(t)
			rt.session.Version.Minor = 0
			end(ct)
			endsClean(t, rt)
		})
	}
}

func TestStreamLocalCloseIsNotTruncation(t *testing.T) {
	ct, rt := closePair(t)
	_ = rt.Close()
	_ = ct.conn.Close()
	endsClean(t, rt)
}
