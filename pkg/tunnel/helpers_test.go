package tunnel

import (
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// Wrappers that only tests call.

// count returns the number of registered sessions (test/metrics helper).
func (r *connRegistry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byIndex)
}

// tryAddHalfOpen increments the half-open count for source and returns false if
// the global half-open ceiling is already reached (the caller must then drop the
// new handshake attempt). Pair every successful call with releaseHalfOpen.
func (r *connRegistry) tryAddHalfOpen(source string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.addHalfOpenLocked(source)
}

// releaseHalfOpen decrements the half-open count for source (on establishment or
// teardown of a half-open session). It never goes negative.
func (r *connRegistry) releaseHalfOpen(source string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.releaseHalfOpenLocked(source)
}

// addSource registers an in-progress responder handshake under its source. The
// production bootstrap path installs the session atomically via reserveSource; this
// remains as a direct primitive for tests that set up registry state.
func (r *connRegistry) addSource(source string, s *datagramSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bySource[source] = s
}

func initialRTO() time.Duration {
	return time.Duration(constants.DatagramHandshakeInitialTimeoutMillis) * time.Millisecond
}

func maxRTO() time.Duration {
	return time.Duration(constants.DatagramHandshakeMaxTimeoutMillis) * time.Millisecond
}

// newDgramDriver builds a driver for session with the default backoff. now may be
// nil for the real clock.
func newDgramDriver(session *Session, now func() time.Time) *dgramDriver {
	return newDgramDriverWithRTO(session, now, initialRTO(), maxRTO())
}

// onInbound feeds one reassembled handshake message and returns the messages to
// send in response (a freshly advanced flight, or a replayed cached flight). It
// distinguishes advance from replay by whether the FSM state moved, so it knows
// when to reset the backoff and when to charge the linger replay cap.
func (d *dgramDriver) onInbound(typ protocol.MessageType, body []byte) []hsMessage {
	return d.onInboundFrom(typ, body, false)
}

// isComplete reports whether the handshake completed successfully.
func (d *dgramHandshake) isComplete() bool { return d.hs.IsComplete() }

// handleData processes an encrypted data message.
func (t *Transport) handleData(msg []byte) ([]byte, error) {
	return t.handleDataTo(nil, msg)
}

// sendAlert sends an alert message to the peer.
func (t *Transport) sendAlert(level protocol.AlertLevel, code protocol.AlertCode, desc string) error {
	msg := t.codec.EncodeAlert(level, code, desc)

	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	// Use a short timeout for alerts
	_ = t.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := t.conn.Write(msg)
	return err
}
