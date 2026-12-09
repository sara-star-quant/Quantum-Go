package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
)

// FuzzForwardFrames plays a peer that sends any frames it likes into pipe. The application gets
// only the data sent before the first other frame, and a clean end only after an EOF frame, with
// every byte of that data.
func FuzzForwardFrames(f *testing.F) {
	f.Add([]byte{3, frameData, 'h', 'i', 1, frameEOF})        // a finished stream
	f.Add([]byte{3, frameData, 'h', 'i'})                     // cut before its EOF frame
	f.Add([]byte{2, frameData, 'a', 1, 7, 2, frameData, 'b'}) // an unknown frame type
	f.Add([]byte{2, frameData, 'a', 1, 7})                    // an unknown frame type last
	f.Add([]byte{1, frameEOF, 2, frameData, 'x'})             // data after the EOF frame
	f.Add([]byte{0, 2, frameData, 'x'})                       // an empty record
	f.Fuzz(func(t *testing.T, script []byte) {
		cli, srv := tunnelPair(t)
		app, conn := tcpConnPair(t)
		done := make(chan struct{})
		go func() { defer close(done); pipe(conn, cli, 0) }()
		// The application reads as the data arrives; a late reader would only see the final reset.
		var got []byte
		var err error
		read := make(chan struct{})
		go func() { defer close(read); got, err = io.ReadAll(app) }() // nil means a clean end

		var want []byte
		var ended, eof bool
		for len(script) > 0 {
			n := min(int(script[0]), len(script)-1)
			frame := script[1 : 1+n]
			script = script[1+n:]
			switch {
			case ended:
			case n > 0 && frame[0] == frameData:
				want = append(want, frame[1:]...)
			default:
				ended, eof = true, n > 0 && frame[0] == frameEOF
			}
			if err := srv.Send(frame); err != nil {
				break // pipe has already given up on this peer
			}
		}
		_ = srv.Close()

		<-read
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("pipe left the application waiting: %v", err)
		}
		if !bytes.HasPrefix(want, got) {
			t.Fatalf("application got %q, the peer sent %q before it stopped", got, want)
		}
		if err == nil && (!eof || !bytes.Equal(got, want)) {
			t.Fatalf("clean end with %d of %d bytes, EOF frame sent: %v", len(got), len(want), eof)
		}
		_ = app.Close()
		<-done
	})
}
