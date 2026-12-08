package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

// A peer that left without a word must not be reported as a likely wrong key: that sends the
// operator after the key files when the cause is a stalled link or a port probe.
func TestRefusalLogTellsAPeerThatLeftFromARefusal(t *testing.T) {
	for _, tc := range []struct {
		err  error
		left bool
	}{
		{io.EOF, true},
		{io.ErrUnexpectedEOF, true},
		{&net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}, true},
		{&net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.EPIPE)}, true},
		{errors.New("protocol handshake: the peer rejected the handshake with an alert; check the key and identity"), false},
		{os.ErrDeadlineExceeded, false},
	} {
		var r refusalLog
		var line string
		r.note(func(f string, a ...any) { line = fmt.Sprintf(f, a...) }, tc.err)
		if got := !strings.Contains(line, "wrong PSK"); got != tc.left {
			t.Errorf("%v: logged %q", tc.err, line)
		}
	}
}

// The two kinds are throttled apart, so a burst of probes cannot swallow a wrong key.
func TestRefusalLogDoesNotLetAPeerThatLeftHideARefusal(t *testing.T) {
	var r refusalLog
	var lines []string
	logf := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	r.note(logf, io.EOF)
	r.note(logf, io.EOF)
	r.note(logf, errors.New("bad key"))
	if len(lines) != 2 || !strings.Contains(lines[1], "bad key") {
		t.Fatalf("lines: %q", lines)
	}
}
