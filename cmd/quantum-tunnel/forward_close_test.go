package main

import (
	"errors"
	"io"
	"testing"
	"time"

	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
)

// A client that reads slowly can still send a rekey or a ping while it takes the tail of a
// download. The server finishes first, so it keeps the tunnel open until the client closes it.
func TestPipeServerWaitsForTheClientToClose(t *testing.T) {
	cli, srv := tunnelPair(t)
	b, up := tcpConnPair(t)
	srvDone := make(chan struct{})
	go func() { defer close(srvDone); pipe(b, srv, 0) }()

	// The client has nothing to send and says so; the upstream answers and finishes.
	if err := cli.Send([]byte{frameEOF}); err != nil {
		t.Fatal(err)
	}
	if _, err := up.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if _, err := up.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	_ = up.CloseWrite()
	for {
		msg, err := cli.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if msg[0] == frameEOF {
			break
		}
	}

	select {
	case <-srvDone:
		t.Fatal("the server closed before the client did")
	case <-time.After(500 * time.Millisecond):
	}
	_ = cli.Close()
	select {
	case <-srvDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the server kept waiting after the client closed")
	}
}

// An upload ends while the client's rekey is still unanswered, because the server has not read
// that far. A close now would let the answer reset the connection and drop what the server has
// not read, so the client keeps the tunnel open until the answer has arrived.
func TestPipeClientWaitsForItsRekeyToBeAnswered(t *testing.T) {
	cli, srv := tunnelPair(t)
	app, a := tcpConnPair(t)
	cliDone := make(chan struct{})
	go func() { defer close(cliDone); pipe(a, cli, 0) }()

	if err := srv.Send([]byte{frameEOF}); err != nil { // the upstream had nothing to say
		t.Fatal(err)
	}
	if err := cli.SendRekey(); err != nil { // the answer waits until the server reads
		t.Fatal(err)
	}
	if _, err := app.Write([]byte("upload")); err != nil {
		t.Fatal(err)
	}
	_ = app.CloseWrite()

	time.Sleep(500 * time.Millisecond) // the server is slow
	if err := cli.SendPing(); errors.Is(err, qerrors.ErrTunnelClosed) {
		t.Fatal("the client closed its tunnel while its rekey was unanswered")
	}

	var got []byte
	for {
		msg, err := srv.Receive()
		if err != nil {
			if !errors.Is(err, qerrors.ErrTunnelClosed) || errors.Is(err, qerrors.ErrTruncated) {
				t.Fatalf("the server got %q, then: %v", got, err)
			}
			break
		}
		if msg[0] == frameData {
			got = append(got, msg[1:]...)
		}
	}
	if string(got) != "upload" {
		t.Fatalf("the server got %q", got)
	}
	select {
	case <-cliDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the client kept waiting after its rekey was answered")
	}
}

// An empty data record carries nothing, so it does not count as activity: a peer cannot hold the
// connection slot past --idle-timeout by sending one every so often.
func TestPipeIdleTimeoutIgnoresEmptyRecords(t *testing.T) {
	cli, srv := tunnelPair(t)
	b, _ := tcpConnPair(t)
	done := make(chan struct{})
	go func() { defer close(done); pipe(b, srv, 300*time.Millisecond) }()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				if cli.Send([]byte{frameData}) != nil {
					return
				}
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("empty records kept the connection alive past the idle timeout")
	}
}
