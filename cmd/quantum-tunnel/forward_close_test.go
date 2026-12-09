package main

import (
	"errors"
	"io"
	"testing"
	"time"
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
