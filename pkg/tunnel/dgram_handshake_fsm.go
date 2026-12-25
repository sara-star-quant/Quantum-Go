// Package tunnel - dgram_handshake_fsm.go is the transport-agnostic handshake
// state machine for the datagram path. It drives the existing CH-KEM flight
// builders (handshake.go) over an unreliable transport: it classifies each
// inbound handshake message as advance / replay / drop and caches its last
// outbound message so a peer retransmit is answered from bytes, never by
// re-invoking a builder (the builders zeroize their secrets via cleanup() on
// completion, so re-invocation is neither correct nor possible).
//
// This file holds no sockets, timers, fragmentation, or sequence numbers; those
// belong to the driver (dgram_handshake_driver.go) and the endpoint wiring
// (datagram.go). A transition produces zero, one, or (the responder's
// ServerHello + ServerFinished) two handshake messages: the flight.

package tunnel

import (
	"bytes"

	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// hsMessage is one serialized handshake message plus its type. The bytes are the
// verbatim output of a flight builder (a plaintext codec frame for the Hellos, or
// self-contained ciphertext for the Finished messages).
type hsMessage struct {
	typ  protocol.MessageType
	body []byte
}

// dgramHandshake is the per-handshake state machine. It wraps a *Handshake (the
// crypto building blocks) and tracks, for the datagram transport, which inbound
// message advances the handshake, which one is a retransmit to replay, and the
// last outbound message to replay.
type dgramHandshake struct {
	hs   *Handshake
	role Role

	// expecting is the inbound message type that advances the handshake from the
	// current state. It is zero (not a valid MessageType) once complete.
	expecting protocol.MessageType
	// prev is the most recently processed inbound type; a repeat of it is a
	// retransmit and replays cached.
	prev protocol.MessageType
	// prevBody is the body of prev. A retransmit replays cached only when it carries the same bytes,
	// because a message of the same type with other bytes is unauthenticated input, not a repeat.
	prevBody []byte
	// processing is the body advance is working on; commit moves it into prevBody.
	processing []byte
	// cached is the last outbound flight produced, replayed on a retransmit.
	cached []hsMessage
	// earlyFinished holds a ServerFinished that arrived before its ServerHello
	// finished reassembling. The two travel as one flight, so a reordered network
	// delivers them swapped; replaying it after ServerHello saves a retransmit
	// timeout. Unauthenticated, so at most one message is held and a bad one is
	// dropped like any other.
	earlyFinished []byte
}

// newDgramHandshake builds an FSM for session. The initiator must call start() to
// emit the ClientHello; the responder waits for one.
func newDgramHandshake(session *Session) *dgramHandshake {
	hs := NewHandshake(session)
	hs.datagram = true // complete via InitializeDatagramKeys (epoch-keyed, derived nonces)
	d := &dgramHandshake{
		hs:   hs,
		role: session.Role,
	}
	if d.role == RoleResponder {
		d.expecting = protocol.MessageTypeClientHello
	}
	return d
}

// start emits the initiator's ClientHello and arms the FSM to expect a
// ServerHello. It is a no-op error for the responder.
func (d *dgramHandshake) start() ([]hsMessage, error) {
	body, err := d.hs.CreateClientHello()
	if err != nil {
		return nil, err
	}
	d.cached = []hsMessage{{typ: protocol.MessageTypeClientHello, body: body}}
	d.expecting = protocol.MessageTypeServerHello
	return d.cached, nil
}

// onMessage feeds one reassembled inbound handshake message to the FSM. It returns
// the outbound message to send (nil if none) and whether the handshake is now
// complete. A single inbound never fails the handshake: an unexpected type, or a
// builder error on the expected type (malformed/forged/decap failure), is dropped
// (nil, false) so the genuine retransmit can still complete it. A repeat of the
// last processed message replays the cached outbound.
func (d *dgramHandshake) onMessage(typ protocol.MessageType, body []byte) (out []hsMessage, complete bool) {
	switch {
	case typ != 0 && typ == d.expecting:
		return d.advance(typ, body)
	case d.role == RoleInitiator && typ == protocol.MessageTypeHelloRetryRequest &&
		d.expecting == protocol.MessageTypeServerHello && !d.hs.hrrDone:
		// First HelloRetryRequest while awaiting ServerHello: adopt the suite and
		// re-send the ClientHello. A duplicate HRR (hrrDone) falls through to the
		// retransmit case below and replays the cached retried ClientHello.
		return d.advance(typ, body)
	case d.role == RoleInitiator && typ == protocol.MessageTypeServerFinished && d.expecting == protocol.MessageTypeServerHello:
		d.earlyFinished = append(d.earlyFinished[:0], body...)
		return nil, false
	case d.role == RoleInitiator && typ == protocol.MessageTypeServerHello && typ == d.prev:
		// A repeated ServerHello while awaiting ServerFinished: the cached flight is
		// still the ClientHello, whose retransmit timer is already armed. Replaying it
		// here would answer every flight replay with another ClientHello.
		return nil, false
	case typ != 0 && typ == d.prev && d.cached != nil:
		if !bytes.Equal(body, d.prevBody) {
			return nil, false // same type, other bytes: not a retransmit, drop
		}
		return d.cached, false // retransmit: replay last flight, no re-invocation
	default:
		return nil, false // stray / out-of-order / post-complete: drop
	}
}

// repeats reports whether the message is byte for byte the one processed last.
func (d *dgramHandshake) repeats(typ protocol.MessageType, body []byte) bool {
	return typ == d.prev && bytes.Equal(body, d.prevBody)
}

// advance runs the builder pair for the expected inbound type. It commits the new
// outbound, prev, and expecting only when every builder call succeeds; on any
// builder error it leaves all FSM state untouched and drops, so a later genuine
// retransmit retries the same transition.
func (d *dgramHandshake) advance(typ protocol.MessageType, body []byte) (out []hsMessage, complete bool) {
	d.processing = body
	switch {
	case d.role == RoleInitiator && typ == protocol.MessageTypeServerHello:
		// No reply yet: ServerFinished follows in the same flight. The cached flight
		// stays the ClientHello so a lost ServerFinished is recovered by resending it.
		if err := d.hs.ProcessServerHello(body); err != nil {
			return nil, false
		}
		d.prev = typ
		d.prevBody = bytes.Clone(body)
		d.expecting = protocol.MessageTypeServerFinished
		if early := d.earlyFinished; early != nil {
			d.earlyFinished = nil
			return d.advance(protocol.MessageTypeServerFinished, early)
		}
		return nil, false

	case d.role == RoleInitiator && typ == protocol.MessageTypeServerFinished:
		if err := d.hs.ProcessServerFinished(body); err != nil {
			return nil, false
		}
		reply, err := d.hs.CreateClientFinished() // keys the initiator
		if err != nil {
			return nil, false
		}
		d.commit(typ, []hsMessage{{typ: protocol.MessageTypeClientFinished, body: reply}}, 0)
		return d.cached, true

	case d.role == RoleInitiator && typ == protocol.MessageTypeHelloRetryRequest:
		if err := d.hs.ProcessHelloRetryRequest(body); err != nil {
			return nil, false
		}
		reply, err := d.hs.CreateClientHello() // retried hello in the server's suite
		if err != nil {
			return nil, false
		}
		d.commit(typ, []hsMessage{{typ: protocol.MessageTypeClientHello, body: reply}}, protocol.MessageTypeServerHello)
		return d.cached, false

	case d.role == RoleResponder && typ == protocol.MessageTypeClientHello:
		// After we have sent a HelloRetryRequest, a repeat of the pre-HRR ClientHello
		// is a retransmit of a lost HRR: replay the cached HRR rather than reprocess
		// (the retransmit and the genuine retried hello share the ClientHello type, so
		// distinguish them by content).
		if d.hs.hrrDone && len(d.cached) == 1 && d.cached[0].typ == protocol.MessageTypeHelloRetryRequest &&
			bytes.Equal(body, d.hs.firstClientHello) {
			return d.cached, false
		}
		saved := *d.hs // a hello that fails leaves nothing in the transcript or the secrets
		out, next, ok := d.answerHello(body)
		if !ok {
			*d.hs = saved
			return nil, false
		}
		d.commit(typ, out, next)
		return d.cached, false

	case d.role == RoleResponder && typ == protocol.MessageTypeClientFinished:
		// Verifying ClientFinished keys the responder. It has nothing left to send.
		if err := d.hs.ProcessClientFinished(body); err != nil {
			return nil, false
		}
		d.prev = typ
		d.prevBody = bytes.Clone(body)
		d.expecting = 0
		return nil, true

	default:
		return nil, false
	}
}

// answerHello builds the responder's reply to a ClientHello and names the message it expects next.
func (d *dgramHandshake) answerHello(body []byte) (out []hsMessage, next protocol.MessageType, ok bool) {
	if err := d.hs.ProcessClientHello(body); err != nil {
		return nil, 0, false
	}
	if d.hs.sendHRR {
		hrr, err := d.hs.CreateHelloRetryRequest()
		if err != nil {
			return nil, 0, false
		}
		// Stay expecting a ClientHello (the client's retried hello in our suite).
		return []hsMessage{{typ: protocol.MessageTypeHelloRetryRequest, body: hrr}}, protocol.MessageTypeClientHello, true
	}
	hello, err := d.hs.CreateServerHello()
	if err != nil {
		return nil, 0, false
	}
	finished, err := d.hs.CreateServerFinished()
	if err != nil {
		return nil, 0, false
	}
	return []hsMessage{
		{typ: protocol.MessageTypeServerHello, body: hello},
		{typ: protocol.MessageTypeServerFinished, body: finished},
	}, protocol.MessageTypeClientFinished, true
}

// commit records a successful transition: the inbound just processed (prev), the
// new outbound to cache and replay, and the next inbound to expect.
func (d *dgramHandshake) commit(processed protocol.MessageType, out []hsMessage, next protocol.MessageType) {
	d.prev = processed
	d.prevBody = bytes.Clone(d.processing)
	d.processing = nil // do not keep a reference to the caller's reassembly buffer
	d.cached = out
	d.expecting = next
}

// state reports the wrapped handshake's state.
func (d *dgramHandshake) state() HandshakeState { return d.hs.State() }

// isComplete reports whether the handshake completed successfully.
func (d *dgramHandshake) isComplete() bool { return d.hs.IsComplete() }
