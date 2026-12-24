package tunnel

import (
	"net"
	"strconv"
	"strings"
	"testing"
)

type fromConn struct {
	net.Conn
	from net.Addr
}

func (c fromConn) RemoteAddr() net.Addr { return c.from }

// One address over its own rate is refused without spending the global allowance, so it cannot
// lock other sources out.
func TestHandshakeRatePerIP(t *testing.T) {
	l := &Listener{}
	cfg := DefaultTransportConfig()
	cfg.RateLimit = RateLimitConfig{HandshakeRateLimit: 0.001, HandshakeBurst: 3, HandshakeRateLimitPerIP: 0.001}
	l.SetConfig(cfg)

	refused := func(ip string) bool {
		t.Helper()
		session, err := NewSession(RoleResponder)
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		_ = b.Close() // an admitted handshake fails at once
		conn := fromConn{Conn: a, from: &net.TCPAddr{IP: net.ParseIP(ip), Port: 4000}}
		err = l.performHandshake(session, conn, ip)
		return err != nil && strings.Contains(err.Error(), "handshake rate limit exceeded")
	}

	for _, step := range []struct {
		ip   string
		want bool
	}{
		{"198.51.100.1", false},
		{"198.51.100.1", true},
		{"198.51.100.1", true},
		{"2001:db8:0:1::1", false},
		{"2001:db8:0:1::2", true}, // same /64
		{"198.51.100.2", false},   // the refusals above spent no global token
		{"198.51.100.3", true},    // the global limit still holds
	} {
		if got := refused(step.ip); got != step.want {
			t.Fatalf("%s: refused = %v, want %v", step.ip, got, step.want)
		}
	}
}

// The table of addresses stays bounded. Once it is full of addresses still being limited, a new
// one falls through to the global limit instead of being locked out.
func TestHandshakeRatePerIPTableIsBounded(t *testing.T) {
	l := newSourceLimiter(0.001)
	for i := range maxHandshakeSources + 10 {
		if !l.allow("source-" + strconv.Itoa(i)) {
			t.Fatalf("source %d refused on its first handshake", i)
		}
	}
	if len(l.buckets) != maxHandshakeSources {
		t.Fatalf("table holds %d addresses, want %d", len(l.buckets), maxHandshakeSources)
	}
	// Refilled buckets carry no state and make room.
	for _, b := range l.buckets {
		b.tokens = float64(b.burst)
	}
	if !l.allow("late") || l.allow("late") || len(l.buckets) != 1 {
		t.Fatalf("after the sweep the table holds %d addresses and \"late\" must be limited", len(l.buckets))
	}
}
