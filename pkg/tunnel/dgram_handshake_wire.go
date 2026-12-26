// Package tunnel - dgram_handshake_wire.go connects the reliability driver
// (dgram_handshake_driver.go) to a real DatagramEndpoint: it owns one goroutine
// per in-progress handshake, fragments outbound flights onto the PacketConn, and
// demultiplexes reassembled inbound messages from the receive loop to the right
// handshake by connection index (with a source-keyed bootstrap for the first
// ClientHello, which still carries RecvIndex 0).

package tunnel

import (
	"errors"
	"net"
	"slices"
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// inboxCap buffers a handful of reassembled messages per handshake; the receive
// loop forwards non-blocking, so overflow just drops and the peer retransmits.
const inboxCap = 8

var (
	errHandshakeFailed = errors.New("tunnel: datagram handshake failed")
	errEndpointClosed  = errors.New("tunnel: datagram endpoint closed")
)

// inboundMsg is one reassembled handshake message handed from the receive loop to
// a handshake goroutine. sender is the peer's SenderIndex, which the initiator
// uses to learn the responder's connection index.
type inboundMsg struct {
	typ    protocol.MessageType
	body   []byte
	sender uint32
	// foreign marks a message routed by its index from an address other than the peer's. It
	// still reaches the handshake, but earns no send budget and does not move the peer's index.
	foreign bool
}

// trySend forwards without blocking; a full inbox drops (the sender retransmits).
func trySend(ch chan inboundMsg, m inboundMsg) {
	select {
	case ch <- m:
	default:
	}
}

// deliverHandshake routes one fully reassembled handshake message. A frame that
// names our connection index goes to that handshake's inbox; a ClientHello with
// RecvIndex 0 goes to the in-progress responder for its source, or starts one
// (gated by the half-open cap) - the gate precedes any decapsulation, so we never
// do CH-KEM work or emit a ServerHello for an unvalidated source until its full
// ClientHello has arrived.
func (e *DatagramEndpoint) deliverHandshake(src net.Addr, h protocol.DatagramHandshakeHeader, msg []byte) {
	in := inboundMsg{typ: h.MsgType, body: msg, sender: h.SenderIndex}

	if h.RecvIndex != 0 {
		if ds := e.registry.lookup(h.RecvIndex); ds != nil && ds.inbox != nil {
			in.foreign = ds.retryCh == nil && ds.foreign(src.String()) // only a responder pins its peer
			trySend(ds.inbox, in)
		}
		return
	}

	// RecvIndex 0: only a ClientHello bootstraps a responder.
	if h.MsgType != protocol.MessageTypeClientHello || !e.admitsInbound() {
		return
	}
	if e.registry.wasEstablished(src.String(), msg, time.Now()) {
		return // stale duplicate of a handshake that already finished
	}
	// Atomically resolve the bootstrap under one registry lock: route to an existing
	// in-progress responder, or build and install a fresh session and start one, or
	// drop at the cap. reserveSource registers the session in bySource as it claims the
	// half-open slot - BEFORE the slow CH-KEM work in startResponder - so concurrent
	// receive goroutines (the SO_REUSEPORT path) cannot both start a responder for the
	// same new source: the loser sees the winner's session and routes to it. The
	// session is built only when the source is admitted, so a lost retransmit or a
	// capped ClientHello allocates nothing.
	reserved, won := e.registry.reserveSource(src.String(), func() *datagramSession {
		ds := &datagramSession{
			inbox:  make(chan inboundMsg, inboxCap),
			closed: make(chan struct{}),
		}
		ds.setPeerAddr(src)
		return ds
	})
	if !won {
		if reserved != nil { // an existing responder owns this source: route the retransmit
			trySend(reserved.inbox, in)
			// The owner may have finished and drained its inbox between the lookup and
			// the send. Dispatch again so the hello is not stranded; a duplicate lands
			// on the new responder as a retransmit.
			if !e.registry.sourceOwner(src.String(), reserved) {
				e.deliverHandshake(src, h, msg)
			}
		}
		return // reserved == nil means the global half-open ceiling is reached: drop
	}
	e.startResponder(src, reserved, in)
}

// startResponder finishes bootstrapping the responder session ds (already registered
// in bySource and holding a half-open slot, via reserveSource): it keys a session,
// allocates the connection index, and runs the handshake in its own goroutine. On a
// setup error it unwinds the source reservation and the half-open slot.
func (e *DatagramEndpoint) startResponder(src net.Addr, ds *datagramSession, first inboundMsg) {
	session, err := NewSession(RoleResponder)
	if err != nil {
		e.registry.releaseSource(src.String(), ds)
		return
	}
	session.StaticKeyPair = e.staticIdentity
	session.RequireStaticAuth = e.requireStaticAuth
	session.PSK = e.psk
	session.PSKIdentity = e.pskIdentity
	session.PSKLookup = e.pskLookup
	session.RequirePSK = requiresPSK(e.requirePSK, e.psk, e.pskLookup, e.staticIdentity, e.allowUnauthenticated)
	session.AllowedKEMSuites = e.allowedKEMSuites
	idx, err := e.registry.add(ds)
	if err != nil {
		e.registry.releaseSource(src.String(), ds)
		return
	}

	l := &handshakeLoop{
		ep:         e,
		ds:         ds,
		src:        src,
		driver:     e.newDriver(session),
		localIndex: idx,
		peerIndex:  first.sender, // the initiator's index, echoed as RecvIndex in our replies
		established: func() {
			e.registry.noteEstablished(src.String(), first.body, time.Now())
			e.surface(ds)
		},
	}
	trySend(ds.inbox, first)
	go func() {
		_, _ = l.run()
		e.redeliverHellos(src, ds)
	}()
}

// redeliverHellos re-dispatches ClientHellos left in a finished responder's inbox. A
// client that redials from the same address right after establishing can have its
// next ClientHello routed here, to the old session, before that session cleared its
// source entry. Dropping it would cost the client a full retransmit timeout.
func (e *DatagramEndpoint) redeliverHellos(src net.Addr, ds *datagramSession) {
	for {
		select {
		case m := <-ds.inbox:
			if m.typ == protocol.MessageTypeClientHello {
				h := protocol.DatagramHandshakeHeader{MsgType: m.typ}
				h.SenderIndex = m.sender
				e.deliverHandshake(src, h, m.body)
			}
		default:
			return
		}
	}
}

// DialDatagram performs the initiator handshake to dst over ep (whose Serve loop
// must be running) and returns the established session as a DatagramConn.
func DialDatagram(ep *DatagramEndpoint, dst net.Addr) (*DatagramConn, error) {
	suite, err := kemPolicy(ep.allowedKEMSuites).initiator(ep.kemSuite)
	if err != nil {
		return nil, err
	}
	session, err := NewSessionWithSuite(RoleInitiator, suite)
	if err != nil {
		return nil, err
	}
	if ep.psk == nil && ep.pinnedServerKey == nil && !ep.allowUnauthenticated {
		return nil, qerrors.ErrAuthenticationRequired
	}
	session.AllowedKEMSuites = ep.allowedKEMSuites
	session.PinnedServerKey = ep.pinnedServerKey
	session.PSK = ep.psk
	session.PSKIdentity = ep.pskIdentity
	ds := &datagramSession{
		inbox:      make(chan inboundMsg, inboxCap),
		recvCh:     make(chan []byte, dataInboxCap),
		closed:     make(chan struct{}),
		rekeyInbox: make(chan []byte, 4),
		retryCh:    make(chan []byte, 1),
	}
	ds.setPeerAddr(dst)
	idx, err := ep.registry.add(ds)
	if err != nil {
		return nil, err
	}
	l := &handshakeLoop{
		ep:         ep,
		ds:         ds,
		src:        dst,
		driver:     ep.newDriver(session),
		localIndex: idx,
	}
	if _, err := l.run(); err != nil {
		ep.registry.remove(idx)
		// When pinning a server, a failed handshake almost always means the server
		// could not prove the pinned static key, so the keys diverged and it dropped
		// our ClientFinished until the retry ceiling. Report that as ErrServerKeyMismatch
		// for API parity with the stream path. The signal is coarse (a genuine network
		// failure for a pinned client also maps to it) and slow (it waits out the retry
		// ceiling), but it is always fail-closed.
		if ep.pinnedServerKey != nil {
			return nil, qerrors.ErrServerKeyMismatch
		}
		return nil, err
	}
	return newDatagramConn(ep, ds), nil
}

// retryCeiling is how many retransmits a handshake or rekey makes before failing:
// the protocol constant unless a test raised it for a slow runner.
func (e *DatagramEndpoint) retryCeiling() int {
	if e.maxRetries > 0 {
		return e.maxRetries
	}
	return constants.DatagramHandshakeMaxRetries
}

// newDriver builds a handshake driver carrying this endpoint's configured
// retransmission backoff. Both the dial and responder paths go through here so the
// configured RTO cannot be dropped on the way to the driver.
func (e *DatagramEndpoint) newDriver(session *Session) *dgramDriver {
	d := newDgramDriverWithRTO(session, nil, e.rtoInitial, e.rtoMax)
	d.pad = e.padHandshake
	if e.maxRetries > 0 {
		d.maxRetries = e.maxRetries
	}
	return d
}

// surface offers an established inbound session on the accept channel without
// blocking the handshake goroutine. A session the channel has no room for is
// closed, so the peer learns that nobody will read it.
func (e *DatagramEndpoint) surface(ds *datagramSession) {
	select {
	case e.acceptCh <- ds:
	default:
		_ = newDatagramConn(e, ds).Close()
	}
}

// handshakeLoop owns one in-progress handshake: its driver, connection indices,
// the outbound sequence counter, and the socket sends. Exactly one goroutine runs
// it, so its fields need no locking.
type handshakeLoop struct {
	ep         *DatagramEndpoint
	ds         *datagramSession
	src        net.Addr
	driver     *dgramDriver
	localIndex uint32
	peerIndex  uint32
	seq        uint64

	// hellos holds the sender indices of the peer's Hello messages that the handshake accepted.
	// The header index sits outside the handshake's authentication, so a Finished must repeat one
	// while a slot is free. A peer that seals its index into the Finished needs no more than that.
	// With a 6.2 peer the header decides, so copies of a Hello plus a Finished can redirect.
	hellos  [4]uint32
	nHellos int
	// early is the sender of a ServerFinished that arrived before its ServerHello.
	early uint32

	// cookie is the server's anti-DoS cookie echoed on ClientHello resends, set
	// from a RETRY. retriesHonored bounds how many RETRYs we act on, so a forged
	// RETRY stream (the index is guessable) cannot drive unbounded resends.
	cookie         []byte
	retriesHonored int

	// established, if set, is called once when the session is keyed (responders
	// surface it on acceptCh). Initiators leave it nil and take the session from
	// run's return value.
	established func()
	surfaced    bool
}

// maxHonoredRetries bounds RETRY-driven ClientHello resends per handshake.
const maxHonoredRetries = 3

// run drives the handshake to completion or failure. The initiator sends the
// first ClientHello; both roles then loop on {inbound, retransmit timer, close},
// retransmitting on silence. The initiator is keyed as soon as it verifies
// ServerFinished, so run returns then and a background loop keeps answering a
// retransmitted server flight with the cached ClientFinished until the linger ends.
func (l *handshakeLoop) run() (*Session, error) {
	l.driver.fsm.hs.localIndex = l.localIndex // sealed into this side's Finished
	initiator := l.driver.fsm.role == RoleInitiator
	if initiator {
		msgs, err := l.driver.start()
		if err != nil {
			return nil, err
		}
		l.send(msgs)
	}
	return l.loop(initiator)
}

// notePeerIndex records the index the peer asks us to send to.
func (l *handshakeLoop) notePeerIndex(m inboundMsg) {
	if m.sender != 0 && !m.foreign {
		l.peerIndex = m.sender
	}
}

// senderAgrees reports whether m may reach the handshake: a Finished must name an index that an
// accepted Hello named. A refused message is as good as lost, so the peer sends it again. With every
// slot taken the list may not hold the peer's index, so the handshake's own check decides.
func (l *handshakeLoop) senderAgrees(m inboundMsg) bool {
	finished := m.typ == protocol.MessageTypeClientFinished || m.typ == protocol.MessageTypeServerFinished
	if !finished || m.foreign || m.sender == 0 { // foreign and zero never move the peer index
		return true
	}
	if l.nHellos == 0 { // the handshake holds it until its Hello arrives
		l.early = m.sender
		return true
	}
	return l.nHellos == len(l.hellos) || slices.Contains(l.hellos[:l.nHellos], m.sender)
}

// noteHello records the index of a Hello the handshake accepted, now or when it first saw those bytes.
func (l *handshakeLoop) noteHello(m inboundMsg) {
	hello := m.typ == protocol.MessageTypeClientHello || m.typ == protocol.MessageTypeServerHello
	if !hello || m.foreign || m.sender == 0 || l.nHellos == len(l.hellos) {
		return
	}
	if (l.driver.advanced || l.driver.fsm.repeats(m.typ, m.body)) && !slices.Contains(l.hellos[:l.nHellos], m.sender) {
		l.hellos[l.nHellos] = m.sender
		l.nHellos++
	}
}

// deliver feeds one message to the driver and sends what it answers.
func (l *handshakeLoop) deliver(m inboundMsg) {
	if !l.senderAgrees(m) {
		return
	}
	// A held ServerFinished that names another index than this ServerHello is not used.
	if m.typ == protocol.MessageTypeServerHello && l.early != 0 && l.early != m.sender {
		l.driver.fsm.earlyFinished = nil
	}
	out := l.driver.onInboundFrom(m.typ, m.body, m.foreign)
	l.noteHello(m)
	stored := l.peerIndex
	l.notePeerIndex(m) // the answer goes to the index that asked
	if sealed := l.driver.fsm.hs.peerIndex; sealed != 0 {
		l.peerIndex = sealed // outranks every header; a 6.2 peer seals none
	}
	l.send(out)
	if !l.driver.advanced {
		l.peerIndex = stored // a replayed or dropped message proves nothing
	}
}

// loop services the handshake until the driver is done. With earlyReturn it hands the
// remaining linger to a goroutine and returns the session the moment it is established.
func (l *handshakeLoop) loop(earlyReturn bool) (*Session, error) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()

	for !l.driver.done() {
		armTimer(timer, l.driver.nextWake().Sub(l.driver.now()))
		select {
		case m := <-l.ds.inbox:
			l.deliver(m)
		case cookie := <-l.retryCh():
			l.onRetry(cookie)
		case <-timer.C:
			l.send(l.driver.onTimeout())
		case <-l.ep.done:
			return nil, errEndpointClosed
		}
		l.maybeSurface()
		if earlyReturn && l.driver.established() {
			if l.driver.lingering() {
				go func() { _, _ = l.loop(false) }()
			}
			return l.ds.getSession(), nil
		}
	}

	if l.driver.failed() {
		l.ep.registry.releaseSource(l.src.String(), l.ds)
		l.ep.registry.remove(l.localIndex)
		return nil, errHandshakeFailed
	}
	return l.ds.getSession(), nil
}

// retryCh returns the session's RETRY-cookie channel, or nil for a responder
// (which has none). A nil channel makes the run-loop's RETRY select case block
// forever, so only initiators ever react to a RETRY.
func (l *handshakeLoop) retryCh() chan []byte {
	if l.ds == nil {
		return nil
	}
	return l.ds.retryCh
}

// onRetry reacts to a server anti-DoS RETRY: adopt the cookie and re-send the
// cached ClientHello carrying it. It acts only while the cached flight is still
// the ClientHello (a RETRY is meaningless once the handshake has advanced) and is
// bounded by maxHonoredRetries, so a forged RETRY stream (the index is guessable)
// cannot drive unbounded resends.
func (l *handshakeLoop) onRetry(cookie []byte) {
	if l.retriesHonored >= maxHonoredRetries {
		return
	}
	flight := l.driver.cachedFlight()
	if len(flight) == 0 || flight[0].typ != protocol.MessageTypeClientHello {
		return
	}
	l.retriesHonored++
	l.cookie = cookie
	l.send(flight)
}

// maybeSurface publishes the session the instant it is established (so a responder
// surfaces it on acceptCh without waiting out its linger window) and frees the
// half-open slot exactly once.
func (l *handshakeLoop) maybeSurface() {
	if l.surfaced || !l.driver.established() {
		return
	}
	l.surfaced = true
	l.ds.peerIndex = l.peerIndex // before the session is visible: the receive loop reads it once it is
	l.ds.setSession(l.driver.session())
	l.ep.registry.releaseSource(l.src.String(), l.ds)
	l.ep.flushEarly(l.ds)
	if l.established != nil {
		l.established()
	}
}

// send fragments each outbound message onto the PacketConn, advancing the global
// sequence counter across all frames.
func (l *handshakeLoop) send(msgs []hsMessage) {
	for _, m := range msgs {
		base := protocol.DatagramHandshakeHeader{
			DatagramHeader: protocol.DatagramHeader{
				Type:      protocol.DatagramFrameHandshake,
				RecvIndex: l.peerIndex,
				Seq:       l.seq,
			},
			SenderIndex: l.localIndex,
			MsgType:     m.typ,
		}
		// Echo the server's anti-DoS cookie only on the ClientHello; the server
		// only ever demands it on the bootstrap flight, and later flights are
		// already gated through by then (knownSource is true).
		if m.typ == protocol.MessageTypeClientHello {
			base.Cookie = l.cookie
		}
		frames, err := fragmentHandshake(base, m.body, l.ep.padHandshake)
		if err != nil {
			return
		}
		l.ep.batch.writeAll(frames, l.src)
		l.seq += uint64(len(frames))
	}
}

// armTimer resets t to fire after d (clamped to >= 0), draining any stale tick.
func armTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	if d < 0 {
		d = 0
	}
	t.Reset(d)
}
