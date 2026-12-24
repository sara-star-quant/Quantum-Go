package main

import (
	"net"
	"testing"
)

func TestDemoObservabilityDefaultsToLoopback(t *testing.T) {
	host, _, err := net.SplitHostPort(defaultObsAddr)
	if err != nil || host != "localhost" {
		t.Fatalf("default --obs-addr is %q, want a loopback address", defaultObsAddr)
	}
}
