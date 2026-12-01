package main

import (
	"errors"
	"io"
	"testing"
)

// A tunnel that ends without the far side's EOF frame has cut the stream short. The app must see
// an error, not the clean EOF of a finished one, or it takes a truncated message for a whole one.
func TestPipeResetsTheAppWhenTheTunnelEndsBeforeEOF(t *testing.T) {
	cli, srv := tunnelPair(t)
	app, pipeSide := tcpConnPair(t)

	done := make(chan struct{})
	go func() { defer close(done); pipe(pipeSide, cli, 0) }()

	if err := srv.Send(append([]byte{frameData}, "partial message"...)); err != nil {
		t.Fatal(err)
	}
	_ = srv.Close() // the tunnel ends here, with no EOF frame

	buf := make([]byte, 64)
	for {
		if _, err := app.Read(buf); err != nil {
			if errors.Is(err, io.EOF) {
				t.Fatal("the app saw a clean EOF after a tunnel that ended without one")
			}
			break
		}
	}
	<-done
}
