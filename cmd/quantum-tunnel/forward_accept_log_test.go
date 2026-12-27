package main

import (
	"syscall"
	"testing"
)

// At the descriptor limit successes and failures alternate, so each failure starts a new run.
func TestAcceptRetryLogIsThrottled(t *testing.T) {
	lines := 0
	a := acceptLogger{logf: func(string, ...any) { lines++ }, throttle: &logThrottle{}}
	for range 1000 {
		a.OnAcceptRetry(syscall.EMFILE)
	}
	if lines != 1 {
		t.Fatalf("%d lines for 1000 shortages within a second", lines)
	}
}
