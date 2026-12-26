package main

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// The upstream socket resets from the moment it exists: a cut that lands before the copy starts
// must not reach the upstream as an empty, complete request.
func TestDialUpstreamResetsOnClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	up, err := dialUpstream(ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	_ = up.Close()
	_ = peer.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("the upstream read a clean end: %v", err)
	}
}
