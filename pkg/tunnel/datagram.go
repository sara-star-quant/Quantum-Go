// Package tunnel — datagram.go is the connectionless UDP/datagram transport
// endpoint. It is a separate transport from the TCP/stream `Transport`: there is
// no per-peer `net.Conn` and no `Accept` in the stream sense. A single
// `net.PacketConn` carries many sessions, which are demultiplexed by a random
// per-session connection index (carried in every frame), not by source address.
//
// Demuxing by index rather than address means a session survives NAT rebind and
// roaming, one address can host many sessions, and the index space resists
// off-path guessing because indices are drawn from the CSPRNG.
//
// This file provides the endpoint shell and the connection-index registry. The
// reliable handshake state machine (dgram_handshake.go) and the epoch-keyed data
// path (Session datagram methods) plug into the routing seams marked below.

package tunnel

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
	"github.com/sara-star-quant/quantum-go/pkg/chkem"
	"github.com/sara-star-quant/quantum-go/pkg/crypto"
	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// errConnIndexExhausted is returned if a free random connection index cannot be
// found after a bounded number of attempts (practically impossible until the
// active-session table is enormous).
var errConnIndexExhausted = errors.New("tunnel: could not allocate a free connection index")

// maxIndexAllocAttempts bounds the retry loop when drawing a random index.
const maxIndexAllocAttempts = 100

// datagramSession is the per-session routing state held by a DatagramEndpoint,
// keyed in the registry by the connection index. index and inbox are immutable
// after creation (the receive loop reads only those), so the owning handshake
// goroutine and the receive loop need no shared lock; session is written once by
// the handshake goroutine and published via acceptCh / the dial return.
type datagramSession struct {
	index uint32                  // the local connection index we assigned (peer echoes it)
	inbox chan inboundMsg         // reassembled handshake messages for this session's goroutine
	sess  atomic.Pointer[Session] // set once the handshake establishes; use getSession and setSession

	// peerIndex is the index the peer assigned to us (we echo it as RecvIndex when
	// sending so the peer demuxes by it); set once at establishment, then read-only.
	// recvCh delivers decrypted application payloads to the DatagramConn.
	peerIndex uint32
	recvCh    chan []byte
	closed    chan struct{}
	closeOnce sync.Once

	// peerAddr is the peer's current address: the data-path send target and the
	// roaming anchor. Unlike peerIndex it is mutable - the receive loop advances it
	// when an AEAD-authenticated, replay-fresh frame arrives from a new source (see
	// routeDatagram), so a session follows a peer across NAT rebind/roaming. It is
	// atomic because the receive loop writes it while the send/rekey goroutines read
	// it. Access only via currentPeerAddr/setPeerAddr.
	peerAddr atomic.Pointer[net.Addr]
	// altSources are the other addresses a dialing index has been taken from, guarded by the
	// registry lock.
	altSources []string

	// early holds a few data datagrams that arrive before the responder has verified
	// ClientFinished (reordering, or a lost ClientFinished that the retransmitted server
	// flight is still recovering). They are unauthenticated until the keys exist, so the
	// buffer is small and bounded; flushEarly replays them through the normal data path.
	earlyMu   sync.Mutex
	early     []earlyDatagram
	earlyDone bool

	// Rekey transport state. The initiator (handshake RoleInitiator) drives rekey
	// from a goroutine and reads RekeyResponse bodies off rekeyInbox; the responder
	// answers reactively on the receive loop and caches its sealed response frames
	// (keyed by the epoch the rekey transitions from) to replay verbatim on a
	// retransmitted RekeyInit, never re-encapsulating. rekeyActive guards a single
	// in-flight initiator rekey.
	rekeyInbox      chan []byte
	rekeyActive     atomic.Bool
	rekeyRespMu     sync.Mutex
	rekeyRespFrom   uint8
	rekeyInitHash   [32]byte // SHA3-256 of the init the cached response answers; only a byte-identical retransmit replays it
	rekeyRespValid  bool
	rekeyRespFrames [][]byte

	// rekeyPend is the initiator's in-flight RekeyInit: its key pair, the epoch it was sealed under and
	// its frames. A later attempt in the same epoch resends the same frames, so the responder can
	// match them to the response it cached, which matters when every response of an earlier attempt was
	// lost. See Rekey.
	rekeyPendMu    sync.Mutex
	rekeyPend      *pendingRekeyInit
	rekeyPendTTL   time.Duration // zero means pendingRekeyTTL
	rekeyPendTimer *time.Timer

	// retryCh delivers a server anti-DoS cookie (from a RETRY frame) to an
	// initiator handshake goroutine so it can re-send its ClientHello carrying the
	// cookie. Only the initiator (DialDatagram) creates it.
	retryCh chan []byte
}

// currentPeerAddr returns the peer's current send address, or nil if unset.
func (ds *datagramSession) currentPeerAddr() net.Addr {
	if p := ds.peerAddr.Load(); p != nil {
		return *p
	}
	return nil
}

// setPeerAddr updates the peer's send address (roaming, or the initial set).
func (ds *datagramSession) setPeerAddr(a net.Addr) { ds.peerAddr.Store(&a) }

// awaitingReply reports a dialing session whose handshake is still running. A server may answer
// from another address than the one dialed, so its index counts from any source until then.
func (ds *datagramSession) awaitingReply() bool { return ds.retryCh != nil && ds.getSession() == nil }

// maxAltSources is how many addresses besides the dialed one a dialing index is taken from.
const maxAltSources = 4

// admitAlt reports whether src is one of a dialing session's other addresses. New ones are
// recorded while the handshake runs, up to maxAltSources. The registry calls it under its lock.
func (ds *datagramSession) admitAlt(src string) bool {
	if slices.Contains(ds.altSources, src) {
		return true
	}
	if !ds.awaitingReply() || len(ds.altSources) >= maxAltSources {
		return false
	}
	ds.altSources = append(ds.altSources, src)
	return true
}

// foreign reports whether src is an address other than the peer's current one.
func (ds *datagramSession) foreign(src string) bool {
	peer := ds.currentPeerAddr()
	return peer == nil || peer.String() != src
}

// admitsInbound reports whether the endpoint has something to authenticate inbound peers with,
// or opts out. A pinned server key only authenticates the servers it dials.
func (e *DatagramEndpoint) admitsInbound() bool {
	return e.psk != nil || e.pskLookup != nil || e.staticIdentity != nil || e.allowUnauthenticated
}

// getSession returns the established session, or nil while the handshake is still
// running. The handshake goroutine publishes it while the receive loop reads it, so
// access goes through an atomic pointer.
func (ds *datagramSession) getSession() *Session { return ds.sess.Load() }

// setSession publishes the established session. A responder session has no inbox
// until now: half-open sessions come from unauthenticated sources, so they should not
// pay for a data inbox. Readers reach recvCh only after loading the session, which
// orders this write before their read.
func (ds *datagramSession) setSession(s *Session) {
	if ds.recvCh == nil {
		ds.recvCh = make(chan []byte, dataInboxCap)
	}
	ds.sess.Store(s)
}

// pendingRekeyInit is a RekeyInit that was sent and not yet answered.
type pendingRekeyInit struct {
	kp     *chkem.KeyPair
	epoch  uint8
	frames [][]byte

	use sync.Mutex // held while kp is in use, so that a close or expiry cannot clear it underneath
}

// zeroize clears the key pair once no decapsulation is using it.
func (p *pendingRekeyInit) zeroize() {
	p.use.Lock()
	defer p.use.Unlock()
	p.kp.Zeroize()
}

// pendingRekeyTTL bounds how long an unanswered init, and the secret key behind it, stays in memory.
// It is long enough to ride out a network outage that outlasts one rekey attempt, and short enough
// that a dead link does not keep the key for the life of the session. If an outage outlasts it with
// every response lost, the next attempt builds a fresh init, which the responder cannot match to
// its cached response; that case is the stall this reuse exists to avoid, so keep the bound generous.
const pendingRekeyTTL = 10 * time.Minute

// pendingRekeyFor returns the unanswered init sealed under epoch, or nil. An init sealed under another
// epoch is stale and is dropped.
func (ds *datagramSession) pendingRekeyFor(epoch uint8) *pendingRekeyInit {
	ds.rekeyPendMu.Lock()
	defer ds.rekeyPendMu.Unlock()
	if p := ds.rekeyPend; p != nil {
		if p.epoch == epoch {
			return p
		}
		p.zeroize()
		ds.rekeyPend = nil
	}
	return nil
}

// setPendingRekey records the init that was just sent.
func (ds *datagramSession) setPendingRekey(p *pendingRekeyInit) {
	ds.rekeyPendMu.Lock()
	defer ds.rekeyPendMu.Unlock()
	// A Rekey racing with teardown can arrive here after the slot was cleared. Do not keep a
	// secret key on a session that is gone. teardown closes the session before it clears.
	select {
	case <-ds.closed:
		p.zeroize()
		return
	default:
	}
	if ds.rekeyPend != nil && ds.rekeyPend != p {
		ds.rekeyPend.zeroize()
	}
	ds.rekeyPend = p
	if ds.rekeyPendTimer != nil {
		ds.rekeyPendTimer.Stop()
	}
	ttl := ds.rekeyPendTTL
	if ttl <= 0 {
		ttl = pendingRekeyTTL
	}
	ds.rekeyPendTimer = time.AfterFunc(ttl, func() { ds.expirePendingRekey(p) })
}

// expirePendingRekey drops p if it is still the pending init.
func (ds *datagramSession) expirePendingRekey(p *pendingRekeyInit) {
	ds.rekeyPendMu.Lock()
	defer ds.rekeyPendMu.Unlock()
	if ds.rekeyPend == p {
		p.zeroize()
		ds.rekeyPend = nil
	}
}

// clearPendingRekey drops the unanswered init and zeroizes its key pair.
func (ds *datagramSession) clearPendingRekey() {
	ds.rekeyPendMu.Lock()
	defer ds.rekeyPendMu.Unlock()
	if ds.rekeyPendTimer != nil {
		ds.rekeyPendTimer.Stop()
		ds.rekeyPendTimer = nil
	}
	if ds.rekeyPend != nil {
		ds.rekeyPend.zeroize()
		ds.rekeyPend = nil
	}
}

// beginRekey claims the single initiator rekey slot, returning false if one is
// already in flight.
func (ds *datagramSession) beginRekey() bool { return ds.rekeyActive.CompareAndSwap(false, true) }

// endRekey releases the initiator rekey slot.
func (ds *datagramSession) endRekey() { ds.rekeyActive.Store(false) }

// earlyDatagramCap bounds the pre-establishment data datagrams held per handshake. The
// worst-case pre-auth cost is the half-open cap times one more than this (a CLOSE has a slot
// of its own) datagrams of at most DatagramMTU bytes.
const earlyDatagramCap = 4

// earlyDatagram is a data datagram received before its session was keyed.
type earlyDatagram struct {
	data []byte
	src  net.Addr
}

// stashEarly buffers data for replay once the session is keyed, holding at most limit datagrams. It reports false when
// the buffer was already flushed (the session is keyed; the caller processes the
// datagram normally) and true when the datagram was consumed, stored or dropped.
func (ds *datagramSession) stashEarly(data []byte, src net.Addr, limit int) bool {
	ds.earlyMu.Lock()
	defer ds.earlyMu.Unlock()
	if ds.earlyDone {
		return false
	}
	if len(ds.early) < limit && len(data) <= constants.DatagramMTU {
		ds.early = append(ds.early, earlyDatagram{data: append([]byte(nil), data...), src: src})
	}
	return true
}

// flushEarly replays the buffered datagrams through the data path now that the
// session is keyed, and stops further buffering. Datagrams that fail authentication
// are dropped there like any other.
func (e *DatagramEndpoint) flushEarly(ds *datagramSession) {
	ds.earlyMu.Lock()
	pending := ds.early
	ds.early = nil
	ds.earlyDone = true
	ds.earlyMu.Unlock()
	for _, p := range pending {
		_ = e.routeDatagram(p.src, p.data)
	}
}

// dataInboxCap buffers decrypted application datagrams between the receive loop
// and the DatagramConn reader. The receive loop delivers non-blocking, so a slow
// reader drops datagrams (UDP semantics) rather than stalling the whole endpoint.
// A batched receive hands over a burst at once, and 64 entries overflowed at about
// 1 Gbps between two cloud hosts (7% loss); 256 held that load with 0.05% loss.
const dataInboxCap = 256

// datagramRecvBuffer is the kernel receive buffer ListenDatagram requests for the
// sockets it creates. Linux clamps the request to net.core.rmem_max (about 208 KiB by
// default) without telling us, so on a stock host it changes nothing until an operator
// raises that limit to at least this size. Raised, it absorbs bursts that otherwise
// overflow the socket (2.4% loss at 2 Gbps and 4.4% at 4 Gbps in a two-host cloud run,
// 0% with the request honored).
const datagramRecvBuffer = 4 << 20

// teardown removes the session from the registry and signals its conn closed. It
// is idempotent and must be called WITHOUT holding the registry lock.
func (ds *datagramSession) teardown(r *connRegistry) {
	r.remove(ds.index)
	ds.closeOnce.Do(func() {
		if ds.closed != nil {
			close(ds.closed)
		}
	})
	// After the close, so a racing setPendingRekey either sees it and drops its key pair, or has
	// stored it already and is cleared here.
	ds.clearPendingRekey()
}

// connRegistry maps the random connection indices we assign to their sessions
// and provides half-open (un-established) accounting. The bootstrap path admits new
// half-open responder sessions through reserveSource and releases them on
// establishment or teardown; the global half-open ceiling (maxHalfOpen) it enforces,
// the reassembler's caps, and the stateless cookie gate are the pre-auth memory
// bounds against spoofed sources.
type connRegistry struct {
	mu            sync.Mutex
	byIndex       map[uint32]*datagramSession
	bySource      map[string]*datagramSession // in-progress responder handshakes, keyed by source
	halfOpen      map[string]int              // source identity -> count of un-established sessions
	halfOpenTotal int                         // sum of halfOpen across all sources (cookie-pressure signal)
	maxHalfOpen   int                         // hard ceiling on halfOpenTotal; reserveSource drops new sources at it
	maxPerIP      int                         // optional cap on half-open handshakes per address (IPv6: per /64); 0 means none
	halfOpenByIP  map[string]int              // half-open handshakes per address key, kept only while maxPerIP is set

	// recentHellos remembers ClientHellos whose handshake finished, so a late
	// byte-identical duplicate is dropped instead of building a second responder.
	recentHellos map[[sha256.Size]byte]time.Time
}

// recentHelloTTL covers the initiator's whole retransmit window, so any stale
// duplicate of a finished handshake's ClientHello arrives inside it.
const recentHelloTTL = constants.DatagramHandshakeMaxRetries * constants.DatagramHandshakeMaxTimeoutMillis * time.Millisecond

// maxRecentHellos bounds the cache. When full it stops recording, which only
// brings back the old behaviour of building a throwaway responder.
const maxRecentHellos = 4096

func helloKey(source string, body []byte) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(source))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(body)
	var k [sha256.Size]byte
	h.Sum(k[:0])
	return k
}

// noteEstablished records the ClientHello of a finished handshake.
func (r *connRegistry) noteEstablished(source string, hello []byte, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.recentHellos) >= maxRecentHellos {
		for k, exp := range r.recentHellos {
			if now.After(exp) {
				delete(r.recentHellos, k)
			}
		}
		if len(r.recentHellos) >= maxRecentHellos {
			return
		}
	}
	r.recentHellos[helloKey(source, hello)] = now.Add(recentHelloTTL)
}

// wasEstablished reports whether hello is a stale duplicate of a ClientHello whose
// handshake already finished.
func (r *connRegistry) wasEstablished(source string, hello []byte, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := helloKey(source, hello)
	exp, ok := r.recentHellos[k]
	if ok && now.After(exp) {
		delete(r.recentHellos, k)
		return false
	}
	return ok
}

func newConnRegistry(maxHalfOpen int) *connRegistry {
	return &connRegistry{
		byIndex:     make(map[uint32]*datagramSession),
		bySource:    make(map[string]*datagramSession),
		halfOpen:    make(map[string]int),
		maxHalfOpen: maxHalfOpen,

		recentHellos: make(map[[sha256.Size]byte]time.Time),
	}
}

// addrEqual reports whether two peer addresses are the same endpoint. It compares
// *net.UDPAddr without allocating (the data hot path runs it per received frame to
// detect roaming) and falls back to String() for other net.Addr implementations.
func addrEqual(a, b net.Addr) bool {
	if a == nil || b == nil {
		return a == b
	}
	au, aok := a.(*net.UDPAddr)
	bu, bok := b.(*net.UDPAddr)
	if aok && bok {
		return au.Port == bu.Port && au.IP.Equal(bu.IP) && au.Zone == bu.Zone
	}
	return a.String() == b.String()
}

// randIndex draws a non-zero random 32-bit connection index. Index 0 is reserved
// to mean "unknown" (a peer's first frame before it has learned our index).
func randIndex() (uint32, error) {
	var b [4]byte
	if err := crypto.SecureRandom(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b[:]), nil
}

// add assigns a free random index to s, records it, and returns the index. It
// regenerates on the (rare) collision. The whole allocation happens under the
// lock so two goroutines cannot pick the same index.
func (r *connRegistry) add(s *datagramSession) (uint32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for range maxIndexAllocAttempts {
		idx, err := randIndex()
		if err != nil {
			return 0, err
		}
		if idx == 0 {
			continue
		}
		if _, exists := r.byIndex[idx]; exists {
			continue
		}
		s.index = idx
		r.byIndex[idx] = s
		return idx, nil
	}
	return 0, errConnIndexExhausted
}

// lookup returns the session for a connection index, or nil if none.
func (r *connRegistry) lookup(index uint32) *datagramSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byIndex[index]
}

// remove deletes a session by index. It is idempotent.
func (r *connRegistry) remove(index uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.byIndex, index)
}

// overdue returns the established sessions to reap and those to probe. A 6.3 peer
// answers probes, so only frames from it keep its session; datagrams sent to an older
// peer count too. It only snapshots under the lock; the caller acts on the result
// afterwards (teardown re-acquires the lock, so holding it here would deadlock).
func (r *connRegistry) overdue(idleBefore, quietBefore int64) (idle, probe []*datagramSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ds := range r.byIndex {
		s := ds.getSession()
		if s == nil {
			continue
		}
		if s.Version.Minor < 3 {
			if s.lastActivityNanos.Load() < idleBefore {
				idle = append(idle, ds)
			}
			continue
		}
		heard, sent := s.lastHeardNanos.Load(), s.waitingNanos.Load()
		since, waiting := heard, sent >= heard
		if waiting {
			since = sent // the clock of a sender starts at its first unanswered send
		}
		switch {
		case since < idleBefore:
			idle = append(idle, ds)
		case waiting && heard < quietBefore:
			probe = append(probe, ds)
		}
	}
	return idle, probe
}

// addHalfOpenLocked admits one half-open session, or returns false if the global
// half-open ceiling (maxHalfOpen) is already reached. The caller must hold r.mu. It
// is the single admission check shared by tryAddHalfOpen and reserveSource. The
// per-source halfOpen map is kept for release idempotency (see releaseHalfOpen), not
// for a per-source cap: reserveSource dedups per source before calling this, so a
// source holds at most one half-open slot.
func (r *connRegistry) addHalfOpenLocked(source string) bool {
	if r.halfOpenTotal >= r.maxHalfOpen {
		return false
	}
	if r.maxPerIP > 0 {
		key := addrKey(source)
		if r.halfOpenByIP[key] >= r.maxPerIP {
			return false
		}
		if r.halfOpenByIP == nil {
			r.halfOpenByIP = make(map[string]int)
		}
		r.halfOpenByIP[key]++
	}
	r.halfOpen[source]++
	r.halfOpenTotal++
	return true
}

// addrKey names the address a source belongs to for the per-address cap: the IP without its port,
// and for IPv6 the /64 prefix, because a host can pick any address inside its prefix. A source that
// does not parse is its own key.
func addrKey(source string) string {
	ap, err := netip.ParseAddrPort(source)
	if err != nil {
		return source
	}
	a := ap.Addr().Unmap()
	if a.Is6() {
		p, err := a.Prefix(64)
		if err != nil {
			return a.String()
		}
		return p.String()
	}
	return a.String()
}

// dropAddrCount lowers the per-address count for source when one half-open slot is released. The
// caller holds r.mu.
func (r *connRegistry) dropAddrCount(source string) {
	if r.maxPerIP <= 0 {
		return
	}
	key := addrKey(source)
	if n := r.halfOpenByIP[key]; n > 1 {
		r.halfOpenByIP[key] = n - 1
	} else {
		delete(r.halfOpenByIP, key)
	}
}

// halfOpenLoad returns the global half-open count, one of the endpoint's
// cookie-pressure signals.
func (r *connRegistry) halfOpenLoad() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.halfOpenTotal
}

// knownSource reports whether an incoming handshake frame belongs to a source we
// already track: the peer address of the session under index, or an in-progress
// responder for src. The index travels in the clear, so it counts only together with
// that session's own address. The cookie gate lets known sources through unchallenged; gating on
// "known" (not on RecvIndex == 0) is what stops an attacker from dodging the gate
// by stamping a random nonzero RecvIndex on a spoofed bootstrap ClientHello.
func (r *connRegistry) knownSource(index uint32, src string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if index != 0 {
		if ds, ok := r.byIndex[index]; ok && (!ds.foreign(src) || ds.admitAlt(src)) {
			return true
		}
	}
	_, ok := r.bySource[src]
	return ok
}

// reserveSource makes the bootstrap decision for a RecvIndex-0 ClientHello from
// source atomically under one lock, so concurrent receive goroutines (the
// SO_REUSEPORT parallel-receive path) cannot both start a responder for the same new
// source. build constructs the not-yet-keyed session to install, and runs ONLY when
// source is admitted - so a retransmit that loses the race or a ClientHello past the
// cap costs no session allocation. It returns:
//   - (ds, true): source was new and admitted - the built session is now registered
//     in bySource and a half-open slot is claimed; the caller MUST run startResponder
//     with this session and release the slot on failure. Registering in bySource
//     here (not later, after the slow CH-KEM work in startResponder) is what closes
//     the window where a second goroutine could also start a responder.
//   - (existing, false): a responder for source already exists (this goroutine raced
//     a retransmit, or the kernel hashed two copies to two sockets); the caller
//     routes the ClientHello to existing. build did not run.
//   - (nil, false): the global half-open ceiling is reached; the caller drops. build
//     did not run.
func (r *connRegistry) reserveSource(source string, build func() *datagramSession) (ds *datagramSession, reserved bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing := r.bySource[source]; existing != nil {
		return existing, false
	}
	if !r.addHalfOpenLocked(source) {
		return nil, false
	}
	fresh := build()
	r.bySource[source] = fresh
	return fresh, true
}

// sourceOwner reports whether ds is still the in-progress responder for source.
func (r *connRegistry) sourceOwner(source string, ds *datagramSession) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bySource[source] == ds
}

// releaseSource frees the source mapping and the half-open slot that ds holds for source. It does
// nothing unless ds is still the in-progress responder for source, so a cleanup that runs twice,
// or late after the same address started a newer responder, cannot free the newer one's slot. It
// is idempotent.
func (r *connRegistry) releaseSource(source string, ds *datagramSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.bySource[source] != ds {
		return
	}
	delete(r.bySource, source)
	r.releaseHalfOpenLocked(source)
}

// releaseHalfOpenLocked gives back source's half-open slot, if it holds one. The caller holds mu.
func (r *connRegistry) releaseHalfOpenLocked(source string) {
	n := r.halfOpen[source]
	if n == 0 {
		return
	}
	if n > 1 {
		r.halfOpen[source] = n - 1
	} else {
		delete(r.halfOpen, source)
	}
	r.halfOpenTotal--
	r.dropAddrCount(source)
}

// DatagramEndpoint is a connectionless UDP transport over a single PacketConn.
// It demultiplexes incoming datagrams to per-session state by connection index
// and surfaces newly-established inbound sessions on an accept channel.
type DatagramEndpoint struct {
	// conn is the designated send socket and the primary receive socket; batch is
	// its batchIO. All outbound sends (data plane, cookie RETRY, handshake/rekey
	// flights) go through conn. With SO_REUSEPORT parallel receive (ListenDatagram),
	// extraBatch holds the batchIO for the additional receive sockets; Serve runs one
	// receive goroutine per socket, all dispatching into the shared, concurrency-safe
	// routeDatagram. extraConns keeps those sockets only so Close can shut them.
	conn       net.PacketConn
	batch      batchIO
	extraConns []net.PacketConn
	extraBatch []batchIO
	registry   *connRegistry
	reasm      *Reassembler
	acceptCh   chan *datagramSession

	// cookie mints and verifies stateless return-routability cookies for the
	// anti-DoS gate (see dgram_cookie.go).
	cookie *cookieSigner
	// cookiePressureHighWater is the load at which the endpoint demands a cookie
	// from new sources; derived as maxHalfOpen/2 in newEndpoint, lowered (in-package)
	// for tests so pressure can be forced without thousands of real sources.
	cookiePressureHighWater int

	// rtoInitial/rtoMax bound handshake retransmission backoff; defaulted from
	// constants, overridable (in-package) for fast tests.
	rtoInitial time.Duration
	// maxRetries overrides the handshake retransmit ceiling when positive (tests only).
	maxRetries int
	rtoMax     time.Duration

	// idleTimeout is how long an established session may be idle before the reaper
	// tears it down; defaulted from constants, overridable for fast tests.
	idleTimeout time.Duration

	// padHandshake, when set, pads every outbound handshake and rekey datagram with random bytes
	// to DatagramMTU so the flight is uniform-size on the wire (anti-fingerprinting).
	// Off by default (it costs bandwidth); set via WithHandshakePadding. The receiver
	// always tolerates padding regardless of this flag, so a padding peer interops
	// with a non-padding one; full hiding needs both ends to enable it.
	padHandshake bool

	// receiveSockets is the requested SO_REUSEPORT socket count for ListenDatagram,
	// set by WithReceiveSockets; 0 means use the default. Ignored by
	// NewDatagramEndpoint.
	receiveSockets int

	// maxHalfOpen is the operator override for the half-open ceiling, set by
	// WithMaxHalfOpen; 0 means autoscale with core count. newEndpoint resolves it into
	// the registry's hard cap and the cookie-pressure water-mark.
	maxHalfOpen int

	// maxHalfOpenPerIP is the optional per-address cap set by WithMaxHalfOpenPerIP; 0 means none.
	maxHalfOpenPerIP int

	// recvBuffer is the requested kernel receive buffer in bytes (0 leaves it alone),
	// set by WithDatagramRecvBuffer and applied to every socket the endpoint owns.
	recvBuffer int

	// offload requests Linux UDP receive offload (UDP_GRO), set by WithDatagramOffload.
	// newEndpoint passes it to each receive socket's batchIO; it is a no-op off Linux,
	// on non-UDP conns, or on kernels without UDP_GRO.
	offload bool

	// staticIdentity is the responder's long-term CH-KEM identity for endpoint
	// authentication, set by WithStaticIdentity. Nil means unauthenticated.
	staticIdentity *chkem.KeyPair

	// pinnedServerKey is the server static public key the initiator requires the
	// server to prove possession of, set by WithPinnedServerKey. Nil means the
	// initiator does not authenticate the server.
	pinnedServerKey *chkem.PublicKey

	// requireStaticAuth makes the responder reject any initiator that does not
	// authenticate it via static-key pinning, set by WithRequireStaticAuth. It
	// requires staticIdentity to be set.
	requireStaticAuth bool

	// psk and pskIdentity are the pre-shared key and its selector for mutual
	// authentication, set by WithPSK on both endpoints. Nil psk means no PSK.
	psk         []byte
	pskIdentity []byte

	// kemSuite is the suite a dialing endpoint offers first (0 = CH-KEM-v1).
	kemSuite chkem.SuiteID
	// allowUnauthenticated mirrors TransportConfig.AllowUnauthenticated, set by WithAllowUnauthenticated.
	allowUnauthenticated bool
	// allowedKEMSuites mirrors TransportConfig.AllowedKEMSuites, set by WithAllowedKEMSuites.
	allowedKEMSuites []chkem.SuiteID

	// pskLookup and requirePSK mirror TransportConfig.PSKLookup / RequirePSK for the
	// responder, set by WithPSKLookup and WithRequirePSK.
	pskLookup  func(identity []byte) []byte
	requirePSK bool

	closeOnce sync.Once
	done      chan struct{}
}

// DatagramEndpointOption configures a DatagramEndpoint at construction.
type DatagramEndpointOption func(*DatagramEndpoint)

// WithHandshakePadding pads every outbound handshake and rekey datagram to the
// datagram MTU, so ClientHello, ServerHello, and the rekey sub-handshake are all
// size-indistinguishable on the wire. It trades bandwidth for resistance to
// passive size-based traffic analysis; the data plane is never padded. For full
// effect both peers should enable it.
func WithHandshakePadding() DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.padHandshake = true }
}

// WithReceiveSockets sets how many SO_REUSEPORT receive sockets ListenDatagram
// opens (clamped to [1, DatagramMaxReceiveSockets]). More sockets let the kernel
// spread inbound datagrams across more cores, raising aggregate receive throughput
// for a busy multi-session server. The default is min(GOMAXPROCS,
// DatagramMaxReceiveSockets). It has no effect on NewDatagramEndpoint (single
// socket) or on platforms without SO_REUSEPORT (which degrade to one socket).
func WithReceiveSockets(n int) DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.receiveSockets = n }
}

// WithMaxHalfOpen overrides the concurrent half-open handshake ceiling (the number
// of in-progress, not-yet-established responder sessions the endpoint admits before
// dropping new sources). The default autoscales with core count
// (clamp(GOMAXPROCS*DatagramMaxHalfOpenPerCore, floor, ceiling)); set this to pin a
// fixed budget for a known deployment. Values below 1 are ignored (autoscale stays
// in effect); larger values are honored as-is. The cookie-pressure water-mark tracks
// at half the effective ceiling.
func WithMaxHalfOpen(n int) DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.maxHalfOpen = n }
}

// WithMaxHalfOpenPerIP caps how many half-open handshakes one address may hold at once; an IPv6
// address counts per /64 prefix. The stateless cookie proves that a source can receive at its
// address, but not how many handshakes it may hold, so without a cap one host can take a slot per
// source port until the global ceiling is full and new peers are dropped. The default is no cap,
// because users behind one NAT share an address: set a generous value (16 to 64) once an
// internet-facing deployment needs it. Values below 1 mean no cap.
func WithMaxHalfOpenPerIP(n int) DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.maxHalfOpenPerIP = n }
}

// WithDatagramRecvBuffer asks the kernel for a receive buffer of n bytes on every
// socket the endpoint owns. ListenDatagram applies 4 MiB by default; use this on
// NewDatagramEndpoint, which leaves the caller's socket untouched otherwise, or to
// override the default. The request is best effort: Linux clamps it to
// net.core.rmem_max and does not report the clamp. Values below 1 are ignored.
func WithDatagramRecvBuffer(n int) DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.recvBuffer = n }
}

// tuneRecvBuffer applies the requested receive buffer to c, ignoring a conn without a
// setter or a kernel that refuses.
func (e *DatagramEndpoint) tuneRecvBuffer(c net.PacketConn) {
	if e.recvBuffer < 1 {
		return
	}
	if b, ok := c.(interface{ SetReadBuffer(int) error }); ok {
		_ = b.SetReadBuffer(e.recvBuffer)
	}
}

// WithDatagramOffload enables Linux UDP receive offload (UDP_GRO): the kernel
// coalesces a burst of same-flow datagrams into one larger buffer, so one recvmmsg
// returns many datagrams' worth of bytes and the receive loop re-splits them, cutting
// receive syscalls on a busy flow. It is off by default and Linux-only; on other
// platforms, non-UDP conns, or kernels without UDP_GRO it is a no-op and the receive
// path runs unchanged. Send-side UDP_SEGMENT (GSO) is not yet wired. Enabling it grows
// the per-socket receive buffers (it must hold a coalesced burst).
func WithDatagramOffload() DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.offload = true }
}

// WithStaticIdentity sets the responder's long-term CH-KEM identity so it can
// prove possession of a pinned key during the handshake (endpoint authentication).
// Generate and persist the key pair with chkem.GenerateStaticKeyPair and distribute
// kp.PublicKey().Bytes() to clients as the pin. Unset, the endpoint is unauthenticated.
func WithStaticIdentity(kp *chkem.KeyPair) DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.staticIdentity = kp }
}

// WithRequireStaticAuth makes the responder reject any initiator that does not
// authenticate it via static-key pinning. It requires WithStaticIdentity; an
// endpoint set to require auth without an identity fails construction with
// ErrStaticAuthMisconfigured. Unset, the endpoint admits unpinned initiators
// alongside pinned ones.
func WithRequireStaticAuth() DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.requireStaticAuth = true }
}

// WithPSK sets a pre-shared key and its identity label for mutual authentication.
// Set the same identity and key (constants.PSKSize bytes) on both the dialing and
// listening endpoints; the PSK folds into the master secret so only holders of it
// derive matching keys. A malformed pair fails construction with ErrInvalidPSK.
func WithPSK(identity, key []byte) DatagramEndpointOption {
	return func(e *DatagramEndpoint) {
		e.psk = key
		e.pskIdentity = identity
	}
}

// WithKEMSuite sets the KEM suite a dialing endpoint offers first (default CH-KEM-v1, or the
// first allowed suite when WithAllowedKEMSuites excludes it). It must be a registered, allowed
// suite, else construction fails with ErrUnsupportedKEMSuite.
func WithKEMSuite(id chkem.SuiteID) DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.kemSuite = id }
}

// WithAllowUnauthenticated lets an endpoint run with no PSK, lookup, pin or static identity.
// Without it, construction fails with ErrAuthenticationRequired for such an endpoint. An
// unauthenticated session is encrypted and forward secret but cannot tell who is on the other
// end. Use it for tests, demos and benchmarks.
func WithAllowUnauthenticated() DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.allowUnauthenticated = true }
}

// WithAllowedKEMSuites restricts the KEM suites this endpoint offers and accepts for the
// ephemeral key exchange, like TransportConfig.AllowedKEMSuites. A listener refuses a suite
// outside the list and steers the client to an allowed one. A list that allows no supported suite
// fails construction with ErrUnsupportedKEMSuite.
func WithAllowedKEMSuites(ids ...chkem.SuiteID) DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.allowedKEMSuites = append([]chkem.SuiteID(nil), ids...) }
}

// WithPSKLookup lets a listening endpoint hold one PSK per client identity: lookup
// returns the constants.PSKSize-byte key for an identity, or nil if unknown. It takes
// precedence over WithPSK on the responder.
func WithPSKLookup(lookup func(identity []byte) []byte) DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.pskLookup = lookup }
}

// WithRequirePSK makes the responder admit only initiators that hold a PSK it knows.
// It requires WithPSK or WithPSKLookup; otherwise construction fails with
// ErrPSKMisconfigured. An unknown identity fails at the Finished check, the same as a
// wrong key.
func WithRequirePSK() DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.requirePSK = true }
}

// WithPinnedServerKey makes DialDatagram require the server to prove possession of
// the given static public key; a wrong, absent, or stripped key fails the handshake
// with ErrServerKeyMismatch. Unset, the initiator does not authenticate the server.
func WithPinnedServerKey(pub *chkem.PublicKey) DatagramEndpointOption {
	return func(e *DatagramEndpoint) { e.pinnedServerKey = pub }
}

// clampMaxHalfOpen returns the autoscaled half-open ceiling for a host with the given
// core count: cores * per-core allotment, clamped to [floor, ceiling]. Pure so the
// scaling curve is testable without touching GOMAXPROCS.
func clampMaxHalfOpen(cores int) int {
	n := cores * constants.DatagramMaxHalfOpenPerCore
	if n < constants.DatagramMaxHalfOpenFloor {
		return constants.DatagramMaxHalfOpenFloor
	}
	if n > constants.DatagramMaxHalfOpenCeiling {
		return constants.DatagramMaxHalfOpenCeiling
	}
	return n
}

// NewDatagramEndpoint wraps a PacketConn (a *net.UDPConn in production, or a
// fault-injecting conn in tests). It does not start the receive loop; callers
// start it explicitly so tests can drive routing deterministically. It returns an
// error only if the per-endpoint cookie secret cannot be drawn from the CSPRNG.
//
// It serves a single socket. For a server that wants the receive path spread across
// cores, use ListenDatagram.
func NewDatagramEndpoint(conn net.PacketConn, opts ...DatagramEndpointOption) (*DatagramEndpoint, error) {
	return newEndpoint(conn, opts)
}

// newEndpoint builds an endpoint around its primary (send + first receive) conn and
// applies opts. ListenDatagram fills extraConns/extraBatch afterward.
func newEndpoint(conn net.PacketConn, opts []DatagramEndpointOption) (*DatagramEndpoint, error) {
	cookie, err := newCookieSigner(nil)
	if err != nil {
		return nil, err
	}
	e := &DatagramEndpoint{
		conn:        conn,
		reasm:       NewReassembler(0, 0, 0),
		acceptCh:    make(chan *datagramSession, 16),
		cookie:      cookie,
		rtoInitial:  time.Duration(constants.DatagramHandshakeInitialTimeoutMillis) * time.Millisecond,
		rtoMax:      time.Duration(constants.DatagramHandshakeMaxTimeoutMillis) * time.Millisecond,
		idleTimeout: time.Duration(constants.DatagramIdleTimeoutSeconds) * time.Second,
		done:        make(chan struct{}),
	}
	for _, opt := range opts {
		opt(e)
	}
	if e.psk == nil && e.pskLookup == nil && e.pinnedServerKey == nil && e.staticIdentity == nil && !e.allowUnauthenticated {
		return nil, qerrors.ErrAuthenticationRequired
	}
	if _, err := kemPolicy(e.allowedKEMSuites).initiator(e.kemSuite); err != nil {
		return nil, err
	}
	if e.requireStaticAuth && e.staticIdentity == nil {
		return nil, qerrors.ErrStaticAuthMisconfigured
	}
	if err := validatePSK(e.psk, e.pskIdentity); err != nil {
		return nil, err
	}
	if err := validateRequirePSK(e.requirePSK, e.psk, e.pskLookup); err != nil {
		return nil, err
	}
	// Resolve the half-open ceiling after opts: autoscale with core count unless an
	// operator pinned it via WithMaxHalfOpen. The cookie-pressure water-mark and the
	// reassembler's source cap both track it so the soft (cookie) and hard (drop)
	// anti-DoS signals stay proportional across host sizes.
	if e.maxHalfOpen < 1 {
		e.maxHalfOpen = clampMaxHalfOpen(runtime.GOMAXPROCS(0))
	}
	e.cookiePressureHighWater = e.maxHalfOpen / 2
	e.registry = newConnRegistry(e.maxHalfOpen)
	e.registry.maxPerIP = e.maxHalfOpenPerIP
	e.reasm.maxSources = e.maxHalfOpen
	// Build the primary receive batchIO after opts so WithDatagramOffload is in effect.
	e.tuneRecvBuffer(conn)
	e.batch = newBatchIO(conn, e.offload)
	return e, nil
}

// ListenDatagram opens a datagram endpoint on (network, addr) whose receive path is
// spread across multiple SO_REUSEPORT sockets so demux and AEAD-open scale across
// cores - the way a busy multi-session tunnel server reaches aggregate throughput
// past a single core. network is "udp", "udp4", or "udp6". The socket count is
// WithReceiveSockets, defaulting to min(GOMAXPROCS, DatagramMaxReceiveSockets);
// addr may use port 0 to get an ephemeral port (resolved once and shared by all
// sockets). On platforms without SO_REUSEPORT it transparently uses one socket.
//
// Callers start the receive loop with Serve, as with NewDatagramEndpoint.
func ListenDatagram(network, addr string, opts ...DatagramEndpointOption) (*DatagramEndpoint, error) {
	probe := &DatagramEndpoint{}
	for _, opt := range opts {
		opt(probe)
	}
	n := probe.receiveSockets
	if n <= 0 {
		n = runtime.GOMAXPROCS(0)
	}
	if n > constants.DatagramMaxReceiveSockets {
		n = constants.DatagramMaxReceiveSockets
	}
	if n < 1 {
		n = 1
	}

	conns, err := listenReusePort(network, addr, n)
	if err != nil {
		return nil, err
	}
	// The sockets are ours, so default them to a large receive buffer; a caller's
	// WithDatagramRecvBuffer, applied after, overrides it.
	e, err := newEndpoint(conns[0], append([]DatagramEndpointOption{WithDatagramRecvBuffer(datagramRecvBuffer)}, opts...))
	if err != nil {
		for _, c := range conns {
			_ = c.Close()
		}
		return nil, err
	}
	for _, c := range conns[1:] {
		e.tuneRecvBuffer(c)
		e.extraConns = append(e.extraConns, c)
		e.extraBatch = append(e.extraBatch, newBatchIO(c, e.offload))
	}
	return e, nil
}

// underCookiePressure reports whether the endpoint should demand a
// return-routability cookie from new sources. Either the in-progress reassembly
// source count or the global half-open count crossing the high-water mark trips
// it: reassembler occupancy catches a partial-fragment flood (nothing completes,
// so the half-open count stays at zero), while the half-open count catches a
// completed-ClientHello / CH-KEM flood.
func (e *DatagramEndpoint) underCookiePressure() bool {
	return e.reasm.sourceCount() >= e.cookiePressureHighWater ||
		e.registry.halfOpenLoad() >= e.cookiePressureHighWater
}

// Close shuts the endpoint down and closes every underlying socket (the send conn
// and any extra SO_REUSEPORT receive sockets). It is idempotent and safe for
// concurrent use. Closing the sockets unblocks all receive goroutines in Serve.
func (e *DatagramEndpoint) Close() error {
	var err error
	e.closeOnce.Do(func() {
		close(e.done)
		err = e.conn.Close()
		for _, c := range e.extraConns {
			if cerr := c.Close(); cerr != nil && err == nil {
				err = cerr
			}
		}
	})
	return err
}

// Serve runs the receive loop until the endpoint is closed. It dispatches every
// datagram through routeDatagram. Callers run it in their own goroutine
// (go ep.Serve()); it returns when the sockets are closed.
//
// With SO_REUSEPORT parallel receive (ListenDatagram), it runs one receive
// goroutine per socket - the kernel load-balances inbound datagrams across the
// sockets by flow hash, so demux and AEAD-open scale across cores. routeDatagram is
// concurrency-safe (the registry, each session's replay window, and the reassembler
// are all mutex-guarded, and the RecvIndex-0 bootstrap goes through the atomic
// reserveSource), so the goroutines need no further coordination. A single-socket
// endpoint (NewDatagramEndpoint) runs exactly one receive goroutine, as before.
func (e *DatagramEndpoint) Serve() {
	go e.reapIdle()
	dispatch := func(src net.Addr, data []byte) {
		_ = e.routeDatagram(src, data)
	}
	recvLoop := func(bio batchIO) {
		for {
			if err := bio.recv(dispatch); err != nil {
				return
			}
		}
	}
	if len(e.extraBatch) == 0 {
		recvLoop(e.batch) // single-socket: stay on the caller's goroutine, as before
		return
	}
	var wg sync.WaitGroup
	for _, bio := range append([]batchIO{e.batch}, e.extraBatch...) {
		wg.Go(func() {
			recvLoop(bio)
		})
	}
	wg.Wait()
}

// reapIdle tears down sessions idle for idleTimeout and probes the peers that have
// gone quiet under outbound data. There is no FIN over UDP, so this is the primary
// teardown mechanism.
func (e *DatagramEndpoint) reapIdle() {
	interval := e.idleTimeout / 4
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-e.done:
			return
		case <-ticker.C:
			now := time.Now()
			idle, probe := e.registry.overdue(now.Add(-e.idleTimeout).UnixNano(), now.Add(-interval).UnixNano())
			for _, ds := range probe {
				e.sendControl(ds, ds.getSession(), protocol.DatagramFramePing, 1)
			}
			for _, ds := range idle {
				if ds.getSession() != nil {
					ds.getSession().Close()
				}
				ds.teardown(e.registry)
			}
		}
	}
}

// routeDatagram parses one received datagram and dispatches it. It is the demux
// seam: handshake frames go to the reassembler + handshake FSM, data frames are
// looked up by connection index and handed to the session's datagram recv path,
// and close frames tear the session down.
//
// The cryptographic actions (handshake processing, AEAD open + epoch cipher
// selection) are implemented in dgram_handshake.go and the Session datagram
// methods; this routing layer only parses headers and selects the destination.
func (e *DatagramEndpoint) routeDatagram(src net.Addr, data []byte) error {
	ft, err := protocol.PeekDatagramType(data)
	if err != nil {
		return err
	}
	switch ft {
	case protocol.DatagramFrameHandshake:
		h, fragment, perr := protocol.ParseDatagramHandshake(data)
		if perr != nil {
			return perr
		}
		if e.cookieGateRejects(src, h, data) {
			return nil // dropped before any reassembly/CH-KEM state is committed
		}
		msg, complete, aerr := e.reasm.Add(src.String(), h, fragment)
		if aerr != nil {
			return aerr
		}
		if complete {
			switch h.MsgType {
			case protocol.MessageTypeDatagramRekeyInit, protocol.MessageTypeDatagramRekeyResponse:
				e.handleRekey(h, msg)
			default:
				e.deliverHandshake(src, h, msg)
			}
		}
		return nil
	case protocol.DatagramFrameData:
		hdr, body, perr := protocol.ParseDatagramHeader(data)
		if perr != nil {
			return perr
		}
		ds := e.registry.lookup(hdr.RecvIndex)
		if ds == nil {
			return nil // unknown index: drop (no state created)
		}
		sess := ds.getSession()
		if sess == nil {
			// Not yet keyed: hold a few datagrams for replay at establishment. If the
			// buffer was already flushed the session is keyed now, so fall through.
			if ds.stashEarly(data, src, earlyDatagramCap) {
				return nil
			}
			if sess = ds.getSession(); sess == nil {
				return nil
			}
		}
		// peek -> authenticate -> commit. Admissible cheaply rejects obvious
		// replays and too-old sequences before the AEAD Open, so replayed captured
		// frames cannot force a decryption each. The window is only recorded (Check)
		// after authentication succeeds, so a spoofed sequence cannot advance it.
		if !sess.dgramReplay.Admissible(hdr.Seq) {
			return nil
		}
		pt, oerr := sess.DatagramOpen(hdr.Epoch, hdr.Seq, body, protocol.DatagramAAD(data))
		if oerr != nil {
			// The failure that reaches the forgery limit closes the session; release the
			// connection with it so readers wake and the registry slot goes.
			if sess.State() == SessionStateClosed {
				ds.teardown(e.registry)
			}
			return nil //nolint:nilerr // a datagram that fails authentication is dropped, not an error
		}
		if !sess.dgramReplay.Check(hdr.Seq) {
			return nil // duplicate that slipped past the peek: drop
		}
		// Authenticated roaming: a frame that authenticated AND was replay-fresh is
		// proof the peer holds the send key and is live at src, so follow it there if
		// it moved (NAT rebind / roaming). Gating on Check is what makes this safe -
		// a replayed captured frame fails Check above, so an off-path attacker cannot
		// steer the session to an address it controls.
		if !addrEqual(ds.currentPeerAddr(), src) {
			ds.setPeerAddr(src)
		}
		sess.BytesReceived.Add(int64(len(pt)))
		sess.lastHeardNanos.Store(coarseTimeNanos())
		n := sess.PacketsRecv.Add(1)
		select {
		case ds.recvCh <- pt:
		default: // slow reader: drop (UDP semantics), but count it so the loss is visible
			sess.InboxDropped.Add(1)
		}
		// A one-way flow from the peer never reaches the check in Send. Look every 1024th
		// datagram, which is far inside the wear limit and costs the hot path nothing.
		if n&1023 == 0 && sess.Role == RoleInitiator && !ds.rekeyActive.Load() && sess.datagramRekeyDueOnRecv() {
			go func() { _ = (&DatagramConn{ep: e, ds: ds}).Rekey() }()
		}
		return nil
	case protocol.DatagramFrameClose, protocol.DatagramFramePing, protocol.DatagramFramePong:
		hdr, body, perr := protocol.ParseDatagramHeader(data)
		if perr != nil {
			return perr
		}
		ds := e.registry.lookup(hdr.RecvIndex)
		if ds == nil {
			return nil
		}
		// A server may close before the client publishes its session: hold the CLOSE like early
		// data, with one slot of its own so that early data cannot crowd it out. Forged CLOSE frames
		// still can, since nothing authenticates before the keys: the idle timeout then ends the session.
		// A PING or PONG that early means nothing: the sender probes again.
		if ds.getSession() == nil && (ft != protocol.DatagramFrameClose ||
			ds.stashEarly(data, src, earlyDatagramCap+1) || ds.getSession() == nil) {
			return nil
		}
		// A control frame is authenticated like a data frame (AEAD tag over the header):
		// act only on a verified, replay-fresh one, so an off-path attacker who learns
		// the index cannot kill the session or keep it alive.
		if !ds.getSession().dgramReplay.Admissible(hdr.Seq) {
			return nil
		}
		if _, oerr := ds.getSession().DatagramOpen(hdr.Epoch, hdr.Seq, body, protocol.DatagramAAD(data)); oerr != nil {
			if ds.getSession().State() == SessionStateClosed {
				ds.teardown(e.registry)
			}
			return nil //nolint:nilerr // a datagram that fails authentication is dropped, not an error
		}
		if !ds.getSession().dgramReplay.Check(hdr.Seq) {
			return nil
		}
		s := ds.getSession()
		if ft == protocol.DatagramFrameClose {
			s.Close()
			ds.teardown(e.registry)
			return nil
		}
		s.lastHeardNanos.Store(coarseTimeNanos())
		if !addrEqual(ds.currentPeerAddr(), src) {
			ds.setPeerAddr(src) // authenticated roaming, as for data
		}
		if ft == protocol.DatagramFramePing {
			e.sendControl(ds, s, protocol.DatagramFramePong, 1) // one answer per probe
		}
		return nil
	case protocol.DatagramFrameRetry:
		// A server's anti-DoS RETRY: hand the cookie to the initiator handshake
		// named by RecvIndex so it can re-send its ClientHello carrying the cookie.
		recvIndex, cookie, rerr := protocol.ParseDatagramRetry(data)
		if rerr != nil {
			return rerr
		}
		ds := e.registry.lookup(recvIndex)
		if ds == nil || ds.retryCh == nil {
			return nil // unknown index or not an initiator handshake: drop
		}
		select {
		case ds.retryCh <- append([]byte(nil), cookie...):
		default: // a RETRY is already queued: drop (the initiator only needs one)
		}
		return nil
	default:
		return nil // unknown frame type: drop
	}
}

// cookieGateRejects implements the stateless return-routability gate. Under load,
// a handshake frame from a source we do not already track must echo a valid cookie
// (return-routability proof) or it is dropped before committing any reassembly or
// CH-KEM state. It answers a plausible bootstrap ClientHello first fragment with a
// RETRY carrying a fresh cookie, but only when that RETRY is no larger than the
// triggering datagram, so RETRY can never be an amplifier. It returns true when
// the caller must drop the frame.
func (e *DatagramEndpoint) cookieGateRejects(src net.Addr, h protocol.DatagramHandshakeHeader, data []byte) bool {
	// knownSource also records a dialing session's reply addresses, so ask before looking at pressure.
	if e.registry.knownSource(h.RecvIndex, src.String()) || !e.underCookiePressure() {
		return false
	}
	if e.cookie.verify(src, h.Cookie) {
		return false
	}
	retry := protocol.EncodeDatagramRetry(h.SenderIndex, e.cookie.issue(src))
	if h.MsgType == protocol.MessageTypeClientHello && h.FragOffset == 0 && len(data) >= len(retry) {
		_, _ = e.conn.WriteTo(retry, src)
	}
	return true
}
