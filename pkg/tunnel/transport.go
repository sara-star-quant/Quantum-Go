// Package tunnel implements the encrypted data transport layer.
//
// This file (transport.go) provides:
//   - Encrypted and authenticated data transmission
//   - Sequence number management for replay protection
//   - Automatic fragmentation for large payloads
//   - Keepalive/ping-pong mechanism
//   - Graceful close notification

package tunnel

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
	"github.com/sara-star-quant/quantum-go/pkg/chkem"
	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// Transport provides encrypted communication over an established session.
type Transport struct {
	session *Session
	conn    net.Conn
	codec   *protocol.Codec

	// readBuf is the reused per-record receive buffer. Receive is single-reader and a
	// record is consumed within one Receive iteration (DecodeData copies the
	// ciphertext out, Decrypt returns a fresh plaintext), so the buffer is reused
	// across records instead of allocated per record. Owned by the lone receive
	// goroutine.
	readBuf []byte

	// batchBufs and batchFrames are the reused working lists of sealAndWriteBatch,
	// guarded by writeMu.
	batchBufs   net.Buffers
	batchFrames []*[]byte
	batchSend   net.Buffers

	// nonceScratch is the AEAD nonce for the receive path. Receive is single-reader, and
	// a field is heap memory already, where a local array would escape to the heap on
	// every record.
	nonceScratch [constants.AESNonceSize]byte

	// pingUnanswered is set from a ping until a pong arrives.
	pingUnanswered atomic.Bool

	// rekeyKick is set while a rekey started from the receive path is being sent, so a burst
	// of records starts one rekey and not one per record.
	rekeyKick atomic.Bool

	// recvNext is the sequence number the next record must carry. A stream is ordered, and the
	// sender numbers every record in turn, so a record with any other number was deleted,
	// reordered or replayed. Owned by the lone receive goroutine.
	recvNext uint64

	// readMu is held around each read, so a lingering Close can wait for the reader to leave.
	readMu sync.Mutex

	// Timeouts
	readTimeout  time.Duration
	writeTimeout time.Duration
	linger       time.Duration // overrides closeLinger in tests

	// Mutex for write operations
	writeMu     sync.Mutex
	writeBroken bool // a write failed, guarded by writeMu

	// Close state. closed means no more traffic: it is set by Close and when the peer sends
	// close_notify. released means Close has run its cleanup (session keys zeroized, socket
	// closed), which a peer's close_notify alone must not skip.
	closed   bool
	released bool
	// endErr, once set, is what later receives report: a stream cut short must not read as a
	// clean close on the next call.
	endErr   error
	closedMu sync.RWMutex
}

// TransportConfig holds configuration for the transport layer.
type TransportConfig struct {
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	// HandshakeTimeout bounds how long the responder waits for a peer to complete the
	// handshake on Accept, and how long the initiator spends on the TCP connect plus the
	// handshake in DialWithConfig. Without it a stalled peer pins a goroutine and session
	// indefinitely (slow-loris). 0 means no handshake deadline.
	HandshakeTimeout time.Duration
	// MaxPendingHandshakes caps the connections a Listener holds mid-handshake or
	// waiting for Accept at once; connections beyond it are closed on arrival. 0 means
	// the default of 1024. It is read when the listener starts accepting.
	MaxPendingHandshakes int
	RateLimit            RateLimitConfig
	// Observer is a shared observer for all sessions (ignored if ObserverFactory is set).
	Observer Observer

	// ObserverFactory builds a per-session observer (takes precedence over Observer).
	ObserverFactory ObserverFactory

	// RateLimitObserver receives notifications when rate limits are hit.
	RateLimitObserver RateLimitObserver

	// StaticKeyPair, when set on a server (Listen), is the long-term CH-KEM
	// identity the server proves possession of. Generate and persist it with
	// chkem.GenerateStaticKeyPair. Nil leaves the server unauthenticated
	// unless a PSK is set; with neither, Accept returns ErrAuthenticationRequired.
	StaticKeyPair *chkem.KeyPair

	// PinnedServerKey, when set on a client (Dial), is the server static public
	// key the client requires the server to prove possession of. Nil means
	// unauthenticated (default).
	PinnedServerKey *chkem.PublicKey

	// RequireStaticAuth, when set on a server (Listen), rejects any client that
	// does not authenticate the server via static-key pinning. It requires
	// StaticKeyPair to be set. Default false admits unpinned clients alongside
	// pinned ones.
	RequireStaticAuth bool

	// KEMSuite, when set on a client (Dial), is the KEM suite offered first. 0 means the default
	// CH-KEM-v1, or the first allowed suite when AllowedKEMSuites excludes it. It must be a
	// registered, allowed suite, else Dial fails with ErrUnsupportedKEMSuite. A server that prefers another offered suite steers the
	// client with a HelloRetryRequest.
	KEMSuite chkem.SuiteID

	// AllowUnauthenticated lets an endpoint run with no PSK and no pinned or static key. Without
	// it, Dial, Pool and a listener's first Accept return ErrAuthenticationRequired for such a
	// configuration. An unauthenticated tunnel is still encrypted and forward secret, but it
	// cannot tell who is on the other end, and an active attacker can sit in the middle. Prefer
	// a PSK, a pin or both; use this for tests, demos and benchmarks.
	AllowUnauthenticated bool

	// Authorize, when set on a listener, decides whether a peer that completed the handshake may
	// be served. It runs after the handshake and before Accept returns the tunnel, with the
	// peer's PeerInfo (the PSK identity it proved, the negotiated suite, its address). Returning
	// an error refuses the peer: the connection closes with the same plaintext handshake-failure
	// alert a failed handshake sends, and Accept reports ErrPeerNotAuthorized wrapping the hook's
	// reason (the reason stays on the server and never reaches the peer). A peer without a valid
	// key never reaches the hook, so the hook gives such a peer no way to probe it. A peer that
	// does hold a valid key can tell a refusal from a failed handshake: its Dial succeeds and
	// its first read fails.
	//
	// The hook must return quickly. It is bounded by AuthorizeTimeout (5 seconds when zero); on
	// timeout, or when it panics, the peer is refused. At most MaxPendingHandshakes
	// hook calls run at once, so a hook that never returns costs a bounded number of goroutines
	// and further peers are refused, not queued. The hook cannot cut a tunnel that is already
	// established and runs only for new connections: cut live sessions by closing the tunnels
	// the application holds (see Peer). It is not called on a client, and a datagram endpoint
	// does not use it. A rekey does not call it either, so it is not a revocation mechanism by
	// itself: a session rekeys after 1 hour of activity, 64 GiB or 2^28 packets, and an idle
	// session never rekeys.
	Authorize func(PeerInfo) error

	// AuthorizeTimeout bounds one Authorize call. Zero means 5 seconds. It is separate from
	// HandshakeTimeout on purpose: the hook runs after the handshake has finished and its
	// deadline is cleared, so a slow policy must not share a budget with the key exchange.
	AuthorizeTimeout time.Duration

	// AllowedKEMSuites, when set on either side, restricts the KEM suites this endpoint offers
	// and accepts for the ephemeral key exchange. A server refuses a suite outside the list
	// and steers the client to an allowed one; a client offers only allowed suites. Empty allows
	// every supported suite. A non-empty list that allows no supported suite fails with
	// ErrUnsupportedKEMSuite from Dial, Validate and the first Accept. A pinned or static key's
	// own suite is not restricted by it.
	AllowedKEMSuites []chkem.SuiteID

	// PSK is a pre-shared key (constants.PSKSize bytes) folded into the master
	// secret for mutual authentication. Set the same PSK and PSKIdentity on both
	// the client (Dial) and server (Listen). Nil means no PSK (default).
	PSK []byte

	// PSKIdentity is the label that selects the PSK; the client advertises it and
	// the server matches it. Required and non-empty when PSK is set.
	PSKIdentity []byte

	// PSKLookup, when set on a server (Listen), holds one PSK per client identity: it
	// returns the PSKSize-byte key for an identity, or nil for an unknown one. It
	// takes precedence over PSK and PSKIdentity on the server.
	PSKLookup func(identity []byte) []byte

	// RequirePSK, when set on a server (Listen), admits only clients that hold a PSK
	// the server knows. It requires PSK or PSKLookup. Unknown identities fail at the
	// Finished check, indistinguishable from a wrong key. A server whose only
	// authentication is a PSK or a lookup requires it without this setting. Set
	// AllowUnauthenticated to admit clients without one alongside those with one.
	// With a StaticKeyPair the default false also admits them.
	RequirePSK bool
}

// requiresPSK reports whether a server admits only clients that hold a PSK. It does when told to,
// and also when a PSK or a lookup is all it has to authenticate anyone: a static key or the
// AllowUnauthenticated opt-out is what lets clients without one in.
func requiresPSK(require bool, psk []byte, lookup func([]byte) []byte, static *chkem.KeyPair, allowUnauthenticated bool) bool {
	return require || ((psk != nil || lookup != nil) && static == nil && !allowUnauthenticated)
}

// validateRequirePSK reports a server set to require a PSK that has none to check.
func validateRequirePSK(require bool, psk []byte, lookup func([]byte) []byte) error {
	if require && psk == nil && lookup == nil {
		return qerrors.ErrPSKMisconfigured
	}
	return nil
}

// validatePSK checks a PSK/identity pair: either both unset, or a PSKSize key
// with a non-empty identity within bounds.
func validatePSK(psk, identity []byte) error {
	if psk == nil && identity == nil {
		return nil
	}
	if len(psk) != constants.PSKSize || len(identity) == 0 || len(identity) > constants.MaxPSKIdentitySize {
		return qerrors.ErrInvalidPSK
	}
	return nil
}

// RateLimitConfig holds configuration for rate limiting.
type RateLimitConfig struct {
	// MaxConnectionsPerIP is the maximum number of concurrent connections allowed from a single IP.
	// 0 means no limit.
	MaxConnectionsPerIP int

	// HandshakeRateLimit is the maximum number of handshakes per second allowed globally.
	// 0 means no limit.
	HandshakeRateLimit float64

	// HandshakeBurst is the maximum burst of handshakes allowed.
	// If 0, defaults to 1 when HandshakeRateLimit is set.
	HandshakeBurst int

	// HandshakeRateLimitPerIP is the maximum number of handshakes per second from one address
	// (IPv6: one /64), with a burst of the same number and at least 1. A refused handshake takes
	// nothing from the global limit. Clients behind one NAT or proxy share the allowance.
	// Stream listeners only. 0 means no limit. The limiter tracks 4096 addresses. While all of
	// them are still refilling, a further address meets only HandshakeRateLimit, so set both.
	HandshakeRateLimitPerIP float64
}

// DefaultTransportConfig returns sensible defaults.
func DefaultTransportConfig() TransportConfig {
	return TransportConfig{
		ReadTimeout:      30 * time.Second,
		WriteTimeout:     30 * time.Second,
		HandshakeTimeout: 30 * time.Second,
	}
}

// NewTransport creates a new transport over an established session.
func NewTransport(session *Session, conn net.Conn, config TransportConfig) (*Transport, error) {
	if session.State() != SessionStateEstablished {
		return nil, qerrors.ErrInvalidState
	}

	if session.observer == nil {
		if observer := observerFromConfig(config, session); observer != nil {
			session.SetObserver(observer)
		}
	}

	return &Transport{
		session:      session,
		conn:         conn,
		codec:        protocol.NewCodec(),
		readTimeout:  config.ReadTimeout,
		writeTimeout: config.WriteTimeout,
	}, nil
}

// Send encrypts and sends data over the tunnel.
func (t *Transport) Send(data []byte) error {
	t.closedMu.RLock()
	if t.closed {
		t.closedMu.RUnlock()
		return qerrors.ErrTunnelClosed
	}
	t.closedMu.RUnlock()

	if len(data) > constants.MaxPayloadSize {
		return qerrors.ErrMessageTooLarge
	}

	if err := t.sealAndWrite(data); err != nil {
		return err
	}

	// Check if rekey is needed and initiate if so
	if err := t.CheckAndRekey(); err != nil {
		// Log but don't fail the send - rekey errors are non-fatal
		_ = err
	}

	return nil
}

// SendBatch encrypts each payload as its own record and writes them all with one
// vectored write, so a burst of small records costs one syscall instead of one each.
// The batch is sealed and written under one lock: its records reach the wire in order
// and contiguously even with concurrent senders. One oversize payload rejects the whole
// batch before anything is written. The receiver sees ordinary records and needs no
// change.
func (t *Transport) SendBatch(payloads [][]byte) error {
	t.closedMu.RLock()
	closed := t.closed
	t.closedMu.RUnlock()
	if closed {
		return qerrors.ErrTunnelClosed
	}
	for _, p := range payloads {
		if len(p) > constants.MaxPayloadSize {
			return qerrors.ErrMessageTooLarge
		}
	}
	if len(payloads) == 0 {
		return nil
	}

	if err := t.sealAndWriteBatch(payloads); err != nil {
		return err
	}
	if err := t.CheckAndRekey(); err != nil {
		_ = err // rekey errors are non-fatal, as in Send
	}
	return nil
}

// framePool recycles the buffers records are sealed into. A frame is only needed until
// the connection's Write returns (net.Conn forbids retaining the slice), so one buffer
// serves record after record instead of allocating two per record.
var framePool = sync.Pool{New: func() any { b := make([]byte, 0, 4<<10); return &b }}

// getFrame returns a pooled buffer with room for a frame of n bytes plus the AEAD nonce
// scratch kept in the last AESNonceSize bytes of its capacity, beyond anything the
// frame occupies (see frameNonce).
func getFrame(n int) *[]byte {
	p := framePool.Get().(*[]byte)
	if cap(*p) < n+constants.AESNonceSize {
		*p = make([]byte, 0, n+constants.AESNonceSize)
	}
	*p = (*p)[:0]
	return p
}

// frameNonce returns the nonce scratch at the tail of a pooled frame buffer. It lies
// past the bytes the sealed frame occupies, so sealing never touches it.
func frameNonce(p *[]byte) []byte {
	b := (*p)[:cap(*p)]
	return b[len(b)-constants.AESNonceSize:]
}

func putFrame(p *[]byte) { framePool.Put(p) }

// frameSize is the buffer size a data frame for an n-byte plaintext needs.
func frameSize(n int) int { return protocol.HeaderSize + 8 + n + constants.AESTagSize }

// vectoredBatchMaxAvg is the largest average record size SendBatch coalesces into one
// vectored write; above it the records are written one at a time under the same lock.
// Measured on the bench workflow's runners with a direct-reading peer: the vectored
// write won clearly for small records everywhere, stayed ahead at every size on macOS,
// and lost 2 to 8% for records of 4 KB and up on x86-64 Linux and for 8 KB and up on
// Windows. It is a variable so tests and benchmarks can force either path.
var vectoredBatchMaxAvg = defaultVectoredBatchMaxAvg()

func defaultVectoredBatchMaxAvg() int {
	switch runtime.GOOS {
	case "darwin":
		return math.MaxInt
	case "windows":
		return 4 << 10
	default:
		return 2 << 10
	}
}

// useVectoredBatch reports whether a batch is small-record enough for one vectored write.
func useVectoredBatch(payloads [][]byte) bool {
	total := 0
	for _, p := range payloads {
		total += len(p)
	}
	return total/len(payloads) <= vectoredBatchMaxAvg
}

func (t *Transport) sealAndWriteBatch(payloads [][]byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if err := t.checkClosed(); err != nil {
		return err
	}

	if !useVectoredBatch(payloads) {
		return t.sealAndWriteEach(payloads)
	}

	// The two lists live on the Transport and are reused: SendBatch holds writeMu, so
	// only one batch uses them at a time.
	msgs := t.batchBufs[:0]
	frames := t.batchFrames[:0]
	defer func() {
		for i, f := range frames { // the writev below has returned by the time this runs
			putFrame(f)
			frames[i] = nil
		}
		clear(msgs) // drop references to the frames
		t.batchFrames, t.batchBufs = frames[:0], msgs[:0]
	}()
	var sealErr error
	for _, p := range payloads {
		bp := getFrame(frameSize(len(p)))
		frame, _, err := t.session.encryptFrameTo(*bp, p, frameNonce(bp))
		if err != nil {
			putFrame(bp)
			if errors.Is(err, qerrors.ErrMessageTooLarge) {
				t.recordProtocolError(err)
			}
			sealErr = err
			break
		}
		*bp = frame[:0]
		frames = append(frames, bp)
		msgs = append(msgs, frame)
	}
	// Records sealed before a failure already consumed sequence numbers; write them so
	// the stream stays consistent, then report the failure.
	if len(msgs) > 0 {
		if t.writeTimeout > 0 {
			_ = t.conn.SetWriteDeadline(time.Now().Add(t.writeTimeout))
		}
		// WriteTo consumes the list it is called on and takes its address, so a local
		// header would escape to the heap; this field already lives there.
		t.batchSend = msgs
		_, err := t.batchSend.WriteTo(t.conn)
		t.batchSend = nil
		if err != nil {
			t.writeBroken = true
			return err
		}
	}
	return sealErr
}

// sealAndWriteEach seals and writes each record separately. The caller holds writeMu, so
// the batch stays contiguous and in order exactly as with the vectored path.
func (t *Transport) sealAndWriteEach(payloads [][]byte) error {
	for _, p := range payloads {
		if err := t.sealAndWriteLocked(p); err != nil {
			return err
		}
	}
	return nil
}

// sealAndWrite encrypts one record and writes it as a single critical section. Sealing
// and writing under separate locks lets two senders swap order on the wire, so across a
// rekey an old-key record could land after a new-key one and fail to open at a peer
// that already switched keys. The lock is released before any follow-up rekey, which
// re-acquires it (sync.Mutex is not reentrant).
func (t *Transport) sealAndWrite(data []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	// Checked again under the lock: a Close may have written its notice while this waited.
	if err := t.checkClosed(); err != nil {
		return err
	}
	return t.sealAndWriteLocked(data)
}

// sealAndWriteLocked seals one record straight into a pooled frame and writes it. The
// caller holds writeMu.
func (t *Transport) sealAndWriteLocked(data []byte) error {
	bp := getFrame(frameSize(len(data)))
	defer putFrame(bp)
	frame, _, err := t.session.encryptFrameTo(*bp, data, frameNonce(bp))
	if err != nil {
		if errors.Is(err, qerrors.ErrMessageTooLarge) {
			t.recordProtocolError(err)
		}
		return err
	}
	*bp = frame[:0] // keep a grown buffer for the next record
	return t.writeLocked(frame)
}

// writeFrame writes a pre-encoded message to the connection under the write lock.
func (t *Transport) writeFrame(msg []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return t.writeLocked(msg)
}

// writeLocked writes msg, applying the write timeout if configured. Caller holds writeMu.
func (t *Transport) writeLocked(msg []byte) error {
	if t.writeTimeout > 0 {
		_ = t.conn.SetWriteDeadline(time.Now().Add(t.writeTimeout))
	}

	_, err := t.conn.Write(msg)
	if err != nil {
		t.writeBroken = true // part of a record may be on the wire
	}
	return err
}

// Receive reads and decrypts data from the tunnel.
// Uses an iterative loop instead of recursion to prevent stack overflow
// from malicious peers sending unbounded control messages (e.g. ping floods).
//
// Receive returns ErrTunnelClosed when the peer closed the tunnel and every record it sent
// before that arrived. A connection that ends without that returns ErrTruncated, which also
// matches ErrTunnelClosed, so check for it first. A reset or another transport error comes back
// as itself, and never as a clean close. A clean end says the peer called Close, not
// that its message is complete. A peer on protocol 6.0 sends no authenticated close, so with
// one a cut stream reads as ErrTunnelClosed. A record that fails a check, or is not the next
// one in turn, ends the tunnel with that cause.
func (t *Transport) Receive() ([]byte, error) {
	return t.ReceiveInto(nil)
}

// ReceiveInto is Receive that appends the plaintext to dst and returns the extended
// slice, so a caller that reuses one buffer (pass buf[:0]) receives records with no
// allocation once the buffer is large enough. Control messages are handled as in
// Receive and never reach the caller. On an error dst's contents are unchanged.
func (t *Transport) ReceiveInto(dst []byte) ([]byte, error) {
	for {
		if err := t.checkClosed(); err != nil {
			return dst, err
		}

		msg, msgType, err := t.readMessage()
		if err != nil {
			if cerr := t.checkClosed(); errors.Is(cerr, qerrors.ErrTruncated) {
				return dst, cerr // a failed rekey closed the socket under this read
			}
			// The connection ended, between records or inside one, with no close record.
			if t.peerSealsClose() && (errors.Is(err, qerrors.ErrTunnelClosed) || errors.Is(err, io.ErrUnexpectedEOF)) {
				return dst, t.truncated()
			}
			// A timeout or a transport error is not a bad record; an impossible length is.
			if errors.Is(err, qerrors.ErrMessageTooLarge) || errors.Is(err, qerrors.ErrInvalidMessage) {
				t.abort()
			}
			return dst, err
		}

		switch msgType {
		case protocol.MessageTypeData:
			data, err := t.handleDataTo(dst, msg)
			if err != nil {
				return dst, t.failRecord(err)
			}
			t.rekeyIfDueOnReceive()
			return data, nil
		case protocol.MessageTypePing:
			if err := t.sendPong(); err != nil {
				return dst, err
			}
			continue
		case protocol.MessageTypePong:
			t.pingUnanswered.Store(false)
			continue
		case protocol.MessageTypeClose:
			return dst, t.handleClose(msg)
		case protocol.MessageTypeRekey:
			if err := t.handleRekey(msg); err != nil {
				return dst, t.failRecord(err)
			}
			continue
		case protocol.MessageTypeAlert:
			_, err := t.handleAlert(msg)
			return dst, err
		default:
			return dst, t.failRecord(qerrors.ErrInvalidMessage)
		}
	}
}

// checkClosed checks if the transport is closed.
func (t *Transport) checkClosed() error {
	t.closedMu.RLock()
	defer t.closedMu.RUnlock()
	if t.endErr != nil {
		return t.endErr
	}
	if t.closed {
		return qerrors.ErrTunnelClosed
	}
	return nil
}

// readMessage reads and validates a message from the connection.
func (t *Transport) readMessage() ([]byte, protocol.MessageType, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	// Close sets closed before it fails the read with a past deadline. Both checks under one
	// lock keep a reader from moving that deadline or arriving after it.
	t.closedMu.RLock()
	closed := t.closed
	if !closed && t.readTimeout > 0 {
		_ = t.conn.SetReadDeadline(time.Now().Add(t.readTimeout))
	}
	t.closedMu.RUnlock()
	if closed {
		return nil, 0, net.ErrClosed
	}
	msg, err := t.codec.ReadMessageInto(t.conn, t.readBuf)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, 0, qerrors.ErrTunnelClosed
		}
		t.recordProtocolError(err)
		return nil, 0, err
	}
	// Retain the (possibly grown) backing buffer for the next record. msg is consumed
	// within this Receive iteration - DecodeData copies the ciphertext out and Decrypt
	// returns a fresh plaintext - so reusing it on the next read is safe.
	t.readBuf = msg

	msgType, err := t.codec.GetMessageType(msg)
	if err != nil {
		t.recordProtocolError(err)
		return nil, 0, err
	}

	return msg, msgType, nil
}

// handleAlert processes an alert message.
func (t *Transport) handleAlert(msg []byte) ([]byte, error) {
	level, code, desc, _ := t.codec.DecodeAlert(msg)
	if code == protocol.AlertCodeCloseNotify {
		// The alert is in the clear, so from a peer that seals its close it proves nothing.
		if t.peerSealsClose() {
			return nil, t.truncated()
		}
		t.markClosed()
		return nil, qerrors.ErrTunnelClosed
	}
	err := qerrors.NewProtocolError("alert", &alertError{level: level, code: code, desc: desc})
	return nil, t.failRecord(err)
}

// peerSealsClose reports whether the peer ends a stream with an authenticated close record.
// Its version is part of the handshake transcript, so a relay cannot lower it.
func (t *Transport) peerSealsClose() bool {
	return t.session.Version.Minor >= 1
}

// handleClose accepts a close record. From a 6.1 peer it must authenticate and carry the next
// sequence number, which also shows that no record before it is missing.
func (t *Transport) handleClose(msg []byte) error {
	if !t.peerSealsClose() {
		t.markClosed()
		return qerrors.ErrTunnelClosed
	}
	if len(msg) < protocol.HeaderSize+8 {
		return t.truncated() // no number and no tag: the clear-text close of an older peer
	}
	seq := binary.BigEndian.Uint64(msg[protocol.HeaderSize:])
	plaintext, err := t.session.decryptDataTo(nil, msg[protocol.HeaderSize+8:], seq, closeAAD(seq), t.nonceScratch[:])
	if err == nil && len(plaintext) != 0 {
		err = qerrors.ErrInvalidMessage
	}
	if err == nil {
		err = t.acceptRecordSeq(seq)
	}
	if err != nil {
		return t.failRecord(err)
	}
	t.markClosed()
	return qerrors.ErrTunnelClosed
}

// truncated ends the tunnel for a stream that stopped without the peer's close record, and
// makes later calls report the same. A close from this side that races the read wins.
func (t *Transport) truncated() error {
	t.closedMu.Lock()
	defer t.closedMu.Unlock()
	if t.closed {
		if t.endErr != nil {
			return t.endErr
		}
		return qerrors.ErrTunnelClosed
	}
	t.closed = true
	t.endErr = qerrors.ErrTruncated
	return t.endErr
}

// failRecord reports why a received record was refused and ends the tunnel. A stream delivers
// records in order, so a refused one means tampering or a broken peer. Ending at the first one
// also leaves an attacker one forgery attempt per tunnel.
func (t *Transport) failRecord(err error) error {
	if ended := t.checkClosed(); ended != nil {
		// A Close from this side raced the receive and took the cipher. That is the close, not a
		// refused record, so it reports no protocol error.
		return ended
	}
	t.recordProtocolError(err)
	t.abort()
	return err
}

// abort closes the tunnel without sending a close notice, so this end does not report a refused
// record to the peer as a graceful close.
func (t *Transport) abort() {
	if t.peerSealsClose() {
		_ = t.truncated()
	} else {
		t.markClosed()
	}
	_ = t.Close()
}

// markClosed marks the transport as closed.
func (t *Transport) markClosed() {
	t.closedMu.Lock()
	t.closed = true
	t.closedMu.Unlock()
}

// handleDataTo is handleData appending the plaintext to dst.
func (t *Transport) handleDataTo(dst, msg []byte) ([]byte, error) {
	// Decode data message
	seq, ciphertext, err := t.codec.DecodeData(msg)
	if err != nil {
		return nil, err
	}

	// Note: receive-side key activation during rekey is handled lazily inside
	// Decrypt via trial decryption (try current cipher, fall back to the pending
	// new cipher), so there is no fragile sequence-number-based flip here.
	// The sender authenticated the sequence number exactly as it appears in the frame
	// header, so those bytes serve as the additional data without a separate buffer.
	plaintext, err := t.session.decryptDataTo(dst, ciphertext, seq, msg[protocol.HeaderSize:protocol.HeaderSize+8], t.nonceScratch[:])
	if err != nil {
		return nil, err
	}
	if err := t.acceptRecordSeq(seq); err != nil {
		return nil, err
	}

	return plaintext, nil
}

// acceptRecordSeq requires an authenticated record to carry the next sequence number. The check
// follows authentication, so a forged record cannot move the counter.
func (t *Transport) acceptRecordSeq(seq uint64) error {
	if seq != t.recvNext {
		return fmt.Errorf("%w: expected record %d, got %d", qerrors.ErrInvalidMessage, t.recvNext, seq)
	}
	t.recvNext++
	return nil
}

// SendPing sends a keepalive ping. A ping that reaches a peer which has already closed resets the
// connection and drops data still on the way.
func (t *Transport) SendPing() error {
	t.closedMu.RLock()
	if t.closed {
		t.closedMu.RUnlock()
		return qerrors.ErrTunnelClosed
	}
	t.closedMu.RUnlock()

	t.pingUnanswered.Store(true)
	return t.writeFrame(t.encodePing())
}

// sendPong sends a keepalive pong response.
func (t *Transport) sendPong() error {
	return t.writeFrame(t.encodePong())
}

// encodePing creates a ping message.
func (t *Transport) encodePing() []byte {
	buf := make([]byte, protocol.HeaderSize)
	buf[0] = byte(protocol.MessageTypePing)
	binary.BigEndian.PutUint32(buf[1:], 0)
	return buf
}

// encodePong creates a pong message.
func (t *Transport) encodePong() []byte {
	buf := make([]byte, protocol.HeaderSize)
	buf[0] = byte(protocol.MessageTypePong)
	binary.BigEndian.PutUint32(buf[1:], 0)
	return buf
}

// closeLinger bounds how long a closed transport keeps its socket for a record still due, and
// maxLingering how many sockets wait like that at once.
const (
	closeLinger  = 30 * time.Second
	maxLingering = 128
)

var lingering atomic.Int32

// Close gracefully closes the transport and does not wait for the peer. When a rekey record or a
// pong can still arrive, the socket stays open in the background until the peer closes, for 30
// seconds at most and for 128 sockets at once; a program that exits within that time gives up the
// protection. A Receive already blocked in another goroutine returns when the socket closes.
func (t *Transport) Close() error {
	t.closedMu.Lock()
	if t.released {
		t.closedMu.Unlock()
		return nil
	}
	t.released = true
	peerClosed := t.closed // the peer already said goodbye: skip our own alert
	t.closed = true
	t.closedMu.Unlock()

	// Send the close notice with a short timeout (best effort). A rekey in flight is still an
	// open tunnel: without the notice the peer would report a cut stream.
	linger := cmp.Or(t.linger, closeLinger)
	halfClosed := false
	state := t.session.State()
	if (state == SessionStateEstablished || state == SessionStateRekeying) && !peerClosed {
		// Bound the notice so Close returns. The deadline also frees a Send that is stuck on a
		// stalled peer, and it is set again under the lock because that Send may have moved it.
		// One end time for both keeps the whole wait within closeWait.
		end := time.Now().Add(t.closeWait())
		_ = t.conn.SetWriteDeadline(end)
		t.writeMu.Lock()
		_ = t.conn.SetWriteDeadline(end)
		if !t.writeBroken { // a notice after half a record would only stall on the same peer
			t.writeCloseNotice()
			// Half-close under the lock, so nothing follows the notice.
			halfClosed = t.recordMayArrive(linger) && lingering.Load() < maxLingering && closeWrite(t.conn)
		}
		t.writeMu.Unlock()
	}

	// Close session
	t.session.Close()
	if t.session.observer != nil {
		t.session.observer.OnSessionEnd()
	}

	if halfClosed {
		closeAfterPeer(t.conn, &t.readMu, linger)
	} else {
		_ = t.conn.Close()
	}

	return nil
}

// recordMayArrive reports whether the peer can still send a record: it owes a pong or a rekey is
// under way, or this side is the responder of a session old or worn enough for the initiator to
// start a rekey while it reads what is still on the way.
func (t *Transport) recordMayArrive(within time.Duration) bool {
	s := t.session
	if t.pingUnanswered.Load() || s.IsRekeyInProgress() {
		return true
	}
	if s.Role != RoleResponder {
		return false
	}
	s.mu.RLock()
	age := time.Since(s.EstablishedAt)
	s.mu.RUnlock()
	return s.NeedsRekey() || age+within >= constants.MaxSessionDurationSeconds*time.Second
}

// closeWrite half-closes conn and reports whether it could.
func closeWrite(conn net.Conn) bool {
	cw, ok := conn.(interface{ CloseWrite() error })
	return ok && cw.CloseWrite() == nil
}

// closeAfterPeer discards what the peer still sends and closes when the peer does, or after d.
// Closing at once would answer a late record with a reset, which drops data the peer has not
// received yet.
func closeAfterPeer(conn net.Conn, reader sync.Locker, d time.Duration) {
	lingering.Add(1) // ponytail: checked then added, so a burst of closes can pass the cap by its own size
	// A deadline in the past fails a Receive blocked on this socket, so its caller leaves at once.
	_ = conn.SetReadDeadline(time.Unix(1, 0))
	end := time.Now().Add(d)
	limit := time.AfterFunc(d, func() { _ = conn.Close() })
	go func() {
		// Once that Receive is gone the wait runs to the bound.
		reader.Lock()
		_ = conn.SetReadDeadline(end)
		reader.Unlock()
		_, _ = io.Copy(io.Discard, conn)
		limit.Stop()
		_ = conn.Close()
		lingering.Add(-1)
	}()
}

// closeWait is how long Close may spend on the notice. A peer that reads a sealed close treats
// a lost one as a cut stream, so it gets the time crypto/tls gives close_notify: a receiver
// that is behind must still get it. An older peer reads the end of the connection the same way
// as the alert, so for it the wait stays short.
func (t *Transport) closeWait() time.Duration {
	if t.peerSealsClose() {
		return 5 * time.Second
	}
	return 100 * time.Millisecond
}

// writeCloseNotice sends the close record to a peer that authenticates it, and the clear-text
// alert to an older one. The caller holds writeMu, so the record takes its number in order.
func (t *Transport) writeCloseNotice() {
	if !t.peerSealsClose() {
		_, _ = t.conn.Write(t.codec.EncodeAlert(protocol.AlertLevelWarning, protocol.AlertCodeCloseNotify, "connection closed"))
		return
	}
	if frame, err := t.session.sealCloseFrame(); err == nil {
		_, _ = t.conn.Write(frame)
	}
}

// --- Rekey Protocol Methods ---

// handleRekey processes an incoming encrypted rekey message.
func (t *Transport) handleRekey(msg []byte) error {
	// Decode outer message to get seq + ciphertext
	seq, ciphertext, err := t.codec.DecodeRekey(msg)
	if err != nil {
		return err
	}

	// Decrypt inner payload using current session keys
	plaintext, err := t.session.openRekey(ciphertext, seq)
	if err != nil {
		return err
	}
	if err := t.acceptRecordSeq(seq); err != nil {
		return err
	}

	// Decode inner payload
	newPublicKey, activationSeq, err := t.codec.DecodeRekeyPayload(plaintext)
	if err != nil {
		return err
	}

	// If we're the responder and receive a rekey request
	if t.session.Role == RoleResponder && !t.session.IsRekeyInProgress() {
		// Prepare response (encapsulate to new key)
		responseCT, err := t.session.PrepareRekeyResponse(newPublicKey, activationSeq)
		if err != nil {
			t.failRekey()
			return err
		}

		// Send encrypted rekey response back (under the current/old send key so the
		// initiator can still decrypt it).
		if err := t.sendRekeyResponse(responseCT, activationSeq); err != nil {
			t.failRekey()
			return err
		}

		// Now that the response is on the wire, switch our send cipher to the new key.
		// The initiator's receive side picks it up via trial decryption.
		t.session.ActivateRekeySend()
		return nil
	}

	// If we're the initiator and receive a rekey response (ciphertext)
	if t.session.Role == RoleInitiator && t.session.IsRekeyInProgress() {
		// Process the response
		if err := t.session.ProcessRekeyResponse(newPublicKey); err != nil {
			t.failRekey()
			return err
		}
	}

	return nil
}

// SendRekey initiates a rekey operation (called by initiator). Send and Receive start one when it is
// due. One you start early can reach a peer which has already closed, with the same loss as a late ping.
func (t *Transport) SendRekey() error {
	t.closedMu.RLock()
	if t.closed {
		t.closedMu.RUnlock()
		return qerrors.ErrTunnelClosed
	}
	t.closedMu.RUnlock()

	observer := t.session.observer
	var done func(error)
	if observer != nil && t.session.Role == RoleInitiator {
		_, done = observer.OnRekeyStart(context.Background())
	}

	begun := false
	err := func() error {
		// Initiate rekey in session
		newPublicKey, activationSeq, err := t.session.InitiateRekey()
		if err != nil {
			return err
		}
		begun = true

		// Build inner payload
		innerPayload, err := t.codec.EncodeRekeyPayload(newPublicKey, activationSeq)
		if err != nil {
			return err
		}

		return t.sealAndWriteRekey(innerPayload)
	}()
	if err != nil && begun {
		t.failRekey()
	}

	if done != nil {
		done(err)
	}

	return err
}

// failRekey closes the session after a rekey failed once it had begun. The request or the response
// may already be on the wire, so the peer may switch keys while this side does not, and the rekey
// cannot be resumed. Leaving the session marked as rekeying forever would make every later
// SendRekey fail and the responder ignore later requests; closing it fails the same way for both.
func (t *Transport) failRekey() {
	_ = t.truncated() // the peer closed nothing, so this must not read as a clean end
	t.session.Close()
	t.markClosed()
	_ = t.conn.Close() // wakes a blocked receive, which the peer may never do
}

// sendRekeyResponse sends an encrypted rekey response (called by responder).
func (t *Transport) sendRekeyResponse(responseCT []byte, activationSeq uint64) error {
	// Build inner payload (ciphertext in place of public key for response)
	innerPayload, err := t.codec.EncodeRekeyPayload(responseCT, activationSeq)
	if err != nil {
		return err
	}

	return t.sealAndWriteRekey(innerPayload)
}

// sealAndWriteRekey seals a rekey payload under the current keys and writes it. The sequence number
// is taken under the write lock, as for data records: taken outside it, a large batch could
// overtake the record and push it out of the peer's replay window.
func (t *Transport) sealAndWriteRekey(innerPayload []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()

	ciphertext, seq, err := t.session.sealRekey(innerPayload)
	if err != nil {
		return err
	}
	msg, err := t.codec.EncodeRekey(seq, ciphertext)
	if err != nil {
		return err
	}
	return t.writeLocked(msg)
}

// rekeyIfDueOnReceive starts a rekey from the receive path. The peer's key wears with what the
// peer sends, and a flow that goes one way never reaches the check in Send. The rekey runs in
// its own goroutine so reading never waits on a write.
func (t *Transport) rekeyIfDueOnReceive() {
	if t.session.Role != RoleInitiator || !t.session.NeedsRekey() || t.session.IsRekeyInProgress() {
		return
	}
	if !t.rekeyKick.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer t.rekeyKick.Store(false)
		_ = t.CheckAndRekey() // a failure closes the session, as on the send path
	}()
}

// CheckAndRekey checks if rekey is needed and initiates it if so.
// Should be called periodically or after Send operations.
func (t *Transport) CheckAndRekey() error {
	if t.session.Role != RoleInitiator {
		return nil // Only initiator triggers rekey
	}

	if t.session.IsRekeyInProgress() {
		return nil // Already rekeying
	}

	if t.session.NeedsRekey() {
		return t.SendRekey()
	}

	return nil
}

// Session returns the underlying session.
func (t *Transport) Session() *Session {
	return t.session
}

// LocalAddr returns the local network address.
func (t *Transport) LocalAddr() net.Addr {
	return t.conn.LocalAddr()
}

// PeerInfo describes the peer of an established tunnel.
type PeerInfo struct {
	// Identity is the PSK identity the peer named and proved it holds the key for, or nil when it
	// proved none. Only a server learns one: on a client it is always nil. The server records it
	// after the peer's Finished verifies, so a peer that failed authentication never appears.
	// The proof is possession of the key PSKLookup returns for that name. If a lookup maps
	// several names to the same key, a holder of that key can claim any of them, so give every
	// identity its own key when the identity drives policy or audit.
	Identity []byte
	// KeyID is PSKFingerprint of the key behind Identity: the key the peer proved it holds in this
	// session. A server compares it with the fingerprint of the key it holds for that identity now
	// to find sessions whose key was removed or replaced. It is nil when Identity is. Keep it out
	// of logs.
	KeyID []byte
	// Suite is the negotiated KEM suite. It is zero on a datagram connection that has not
	// finished its handshake. The suite is set once during the handshake and never changes.
	Suite chkem.SuiteID
	// RemoteAddr is the peer's network address.
	RemoteAddr net.Addr
}

// Peer describes the peer of this tunnel.
func (t *Transport) Peer() PeerInfo {
	return PeerInfo{Identity: t.session.PeerIdentity(), KeyID: t.session.PeerKeyID(), Suite: t.session.kemSuite.ID(), RemoteAddr: t.RemoteAddr()}
}

// RemoteAddr returns the remote network address.
func (t *Transport) RemoteAddr() net.Addr {
	return t.conn.RemoteAddr()
}

// SetReadTimeout sets the read timeout.
func (t *Transport) SetReadTimeout(d time.Duration) {
	t.readTimeout = d
}

// SetWriteDeadline sets the socket's write deadline. A write timeout, unless zero,
// replaces it on the next write.
func (t *Transport) SetWriteDeadline(deadline time.Time) error {
	return t.conn.SetWriteDeadline(deadline)
}

// SetWriteTimeout sets the write timeout.
func (t *Transport) SetWriteTimeout(d time.Duration) {
	t.writeTimeout = d
}

func (t *Transport) recordProtocolError(err error) {
	if err == nil {
		return
	}
	if t.session.observer != nil && isProtocolError(err) {
		t.session.observer.OnProtocolError(err)
	}
}

// alertError represents an alert received from the peer.
type alertError struct {
	level protocol.AlertLevel
	code  protocol.AlertCode
	desc  string
}

func (e *alertError) Error() string {
	prefix := "alert (warning): "
	if e.level == protocol.AlertLevelFatal {
		prefix = "alert (fatal): "
	}

	if e.desc != "" {
		return prefix + e.desc
	}
	return fmt.Sprintf("%scode %d", prefix, e.code)
}

// --- Tunnel (Convenience Wrapper) ---

// Tunnel represents a complete CH-KEM tunnel.
type Tunnel struct {
	*Transport
}

// DialInsecure establishes a tunnel with no authentication. The tunnel is encrypted and forward
// secret, but the server is not verified, so an active attacker can sit in the middle. It exists
// for tests, demos and benchmarks; production code uses DialWithConfig with a PSK or a pin.
func DialInsecure(network, address string) (*Tunnel, error) {
	cfg := DefaultTransportConfig()
	cfg.AllowUnauthenticated = true
	return DialWithConfig(network, address, cfg)
}

// authenticated reports whether the configuration identifies this endpoint to its peer or the peer
// to it. A client is authenticated by a PSK or a pinned server key, a server by a PSK, a lookup
// of per-client PSKs or its own static key.
func (c TransportConfig) authenticated(server bool) bool {
	if c.PSK != nil || c.AllowUnauthenticated {
		return true
	}
	if server {
		return c.PSKLookup != nil || c.StaticKeyPair != nil
	}
	return c.PinnedServerKey != nil
}

// checkAuth returns ErrAuthenticationRequired for a configuration that authenticates nobody and
// has not opted in to that.
func (c TransportConfig) checkAuth(server bool) error {
	if !c.authenticated(server) {
		return qerrors.ErrAuthenticationRequired
	}
	return nil
}

// DialWithConfig establishes a new tunnel with custom configuration.
func DialWithConfig(network, address string, config TransportConfig) (*Tunnel, error) {
	// Reject a bad configuration before opening a connection.
	if err := validatePSK(config.PSK, config.PSKIdentity); err != nil {
		return nil, err
	}
	if err := config.checkAuth(false); err != nil {
		return nil, err
	}
	if _, err := kemPolicy(config.AllowedKEMSuites).initiator(config.KEMSuite); err != nil {
		return nil, err
	}

	conn, err := (&net.Dialer{Timeout: config.HandshakeTimeout}).Dial(network, address)
	if err != nil {
		return nil, err
	}
	session, err := initiatorSession(config)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return handshakeOver(conn, session, config)
}

// initiatorSession builds the initiator session a configuration describes: the KEM suite policy,
// the PSK and the pinned server key. Dial and the connection pool both use it, so a pooled
// connection authenticates exactly like a dialed one.
func initiatorSession(config TransportConfig) (*Session, error) {
	if err := validatePSK(config.PSK, config.PSKIdentity); err != nil {
		return nil, err
	}
	if err := config.checkAuth(false); err != nil {
		return nil, err
	}
	policy := kemPolicy(append([]chkem.SuiteID(nil), config.AllowedKEMSuites...))
	suite, err := policy.initiator(config.KEMSuite)
	if err != nil {
		return nil, err
	}
	session, err := NewSessionWithSuite(RoleInitiator, suite)
	if err != nil {
		return nil, err
	}
	if observer := observerFromConfig(config, session); observer != nil {
		session.SetObserver(observer)
		observer.OnSessionStart()
	}
	session.PinnedServerKey = config.PinnedServerKey
	session.PSK = config.PSK
	session.PSKIdentity = config.PSKIdentity
	session.AllowedKEMSuites = policy
	return session, nil
}

// handshakeOver runs the initiator handshake over conn, bounded by HandshakeTimeout, and wraps the
// result as a Tunnel. It closes conn on failure.
func handshakeOver(conn net.Conn, session *Session, config TransportConfig) (*Tunnel, error) {
	if config.HandshakeTimeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(config.HandshakeTimeout))
	}
	if err := InitiatorHandshake(session, conn); err != nil {
		if session.observer != nil {
			session.observer.OnSessionFailed(err)
			session.observer.OnSessionEnd()
		}
		_ = conn.Close()
		return nil, err
	}
	if config.HandshakeTimeout > 0 {
		_ = conn.SetDeadline(time.Time{})
	}

	transport, err := NewTransport(session, conn, config)
	if err != nil {
		if session.observer != nil {
			session.observer.OnSessionFailed(err)
			session.observer.OnSessionEnd()
		}
		_ = conn.Close()
		return nil, err
	}
	return &Tunnel{Transport: transport}, nil
}

// ListenInsecure creates a listener that accepts unauthenticated clients. Prefer Listen with
// SetConfig carrying a PSK, per-client PSKs or a static key; this is for tests, demos and
// benchmarks. SetConfig replaces the whole configuration, so set AllowUnauthenticated again if you
// call it afterwards.
func ListenInsecure(network, address string) (*Listener, error) {
	ln, err := Listen(network, address)
	if err != nil {
		return nil, err
	}
	ln.config.AllowUnauthenticated = true
	return ln, nil
}

// Listen creates a listener for incoming tunnel connections. Set its authentication with
// SetConfig before the first Accept: a listener with no PSK and no static key refuses to accept
// unless the configuration sets AllowUnauthenticated (see ListenInsecure).
func Listen(network, address string) (*Listener, error) {
	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}

	return &Listener{
		listener: ln,
		config:   DefaultTransportConfig(),
	}, nil
}

// Listener accepts incoming tunnel connections.
type Listener struct {
	listener net.Listener
	config   TransportConfig

	ipLimiter        *IPRateLimiter
	handshakeLimiter *HandshakeLimiter
	sourceLimiter    *sourceLimiter

	startOnce sync.Once
	started   atomic.Bool
	results   chan acceptResult
	stopped   chan struct{} // closed when the underlying listener stops accepting
	closing   chan struct{} // closed by Close
	closeOnce sync.Once
	pending   chan struct{}
	// authorizing bounds the Authorize calls in flight, so a hook that never returns cannot
	// grow the goroutine count without limit.
	authorizing chan struct{}
	acceptErr   error
	startErr    error // a configuration error found on the first Accept
}

// maxPendingHandshakes is the default for TransportConfig.MaxPendingHandshakes: the
// connections that may be mid-handshake or waiting for Accept at once. Connections beyond it are closed on arrival, so a flood of slow
// peers cannot grow memory or goroutines without limit.
const maxPendingHandshakes = 1024

// acceptResult is one finished handshake: a tunnel, or the reason it failed.
type acceptResult struct {
	tunnel *Tunnel
	err    error
}

// Validate reports a configuration that cannot work, before any connection is made: a KEM suite
// allowlist that allows no supported suite, or a starting suite the allowlist excludes. Dial runs
// the same checks. A listener cannot return an error from SetConfig, so it checks on its first
// Accept, and a server that wants to fail at startup calls Validate itself.
func (c TransportConfig) Validate() error {
	policy := kemPolicy(c.AllowedKEMSuites)
	if err := policy.validate(); err != nil {
		return err
	}
	_, err := policy.initiator(c.KEMSuite)
	return err
}

// Accept waits for and returns the next tunnel connection. Handshakes run in their
// own goroutines, so one stalled peer does not delay the others. A connection that
// fails its rate-limit check or handshake is reported as an error from Accept, in
// the order it finished.
func (l *Listener) Accept() (*Tunnel, error) {
	l.startOnce.Do(l.startAcceptLoop)
	if l.startErr != nil {
		return nil, l.startErr
	}
	select {
	case r := <-l.results:
		return r.tunnel, r.err
	case <-l.stopped:
		// Deliver anything that finished before the listener stopped.
		select {
		case r := <-l.results:
			return r.tunnel, r.err
		default:
		}
		return nil, l.acceptErr
	}
}

// startAcceptLoop prepares the listener's state and, unless its configuration is unusable, starts
// accepting. A bad allowlist is recorded in startErr and returned by Accept, and Close still works.
func (l *Listener) startAcceptLoop() {
	defer l.started.Store(true) // publishes what Err reads
	l.results = make(chan acceptResult, 64)
	l.stopped = make(chan struct{})
	l.closing = make(chan struct{})
	if l.startErr = l.prepare(); l.startErr == nil {
		go l.acceptLoop()
	}
}

// prepare makes the handshake slots and checks the configuration once. The client-only
// KEMSuite is not a responder's concern.
func (l *Listener) prepare() error {
	limit := l.config.MaxPendingHandshakes
	if limit <= 0 {
		limit = maxPendingHandshakes
	}
	l.pending = make(chan struct{}, limit)
	l.authorizing = make(chan struct{}, limit)
	if err := kemPolicy(l.config.AllowedKEMSuites).validate(); err != nil {
		return err
	}
	if err := l.config.checkAuth(true); err != nil {
		return err
	}
	return l.checkKeys()
}

// admit takes a handshake slot for conn, or closes conn and reports false when none is free.
func (l *Listener) admit(conn net.Conn) bool {
	select {
	case l.pending <- struct{}{}:
		if load := l.loadObserver(); load != nil {
			load.OnHandshakeStarted()
		}
		return true
	default:
		remoteIP := extractRemoteIP(conn)
		_ = conn.Close() // too many connections in flight: shed load, then tell the observer
		if load := l.loadObserver(); load != nil {
			load.OnHandshakeShed(remoteIP)
		}
		return false
	}
}

// release frees the slot admit took. It reports first, so an observer's gauge never exceeds
// the limit.
func (l *Listener) release() {
	if load := l.loadObserver(); load != nil {
		load.OnHandshakeFinished()
	}
	<-l.pending
}

// loadObserver returns the configured observer when it also reports handshake load, else nil.
func (l *Listener) loadObserver() HandshakeLoadObserver {
	load, _ := l.config.RateLimitObserver.(HandshakeLoadObserver)
	return load
}

// acceptLoop accepts raw connections and hands each to its own handshake goroutine.
func (l *Listener) acceptLoop() {
	var delay time.Duration
	for {
		conn, err := l.listener.Accept()
		if err != nil {
			// A shortage such as no free descriptor passes, so wait and go on, as net/http does.
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() { //nolint:staticcheck // no replacement says which accept errors pass
				if o, ok := l.config.RateLimitObserver.(AcceptRetryObserver); ok && delay == 0 {
					o.OnAcceptRetry(err)
				}
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				select {
				case <-time.After(delay):
				case <-l.closing:
				}
				continue
			}
			l.acceptErr = err
			close(l.stopped)
			return
		}
		delay = 0
		if !l.admit(conn) {
			continue
		}
		go func() {
			t, err := l.handshakeConn(conn)
			l.deliver(acceptResult{tunnel: t, err: err})
			l.release()
		}()
	}
}

// defaultAuthorizeTimeout bounds an Authorize hook when AuthorizeTimeout is zero.
const defaultAuthorizeTimeout = 5 * time.Second

// authorize runs the configured Authorize hook for one peer. It returns nil when there is no
// hook or the hook allows the peer, and an error wrapping ErrPeerNotAuthorized otherwise: a
// refusal, a panic, a timeout, or too many hooks already running.
func (l *Listener) authorize(peer PeerInfo) error {
	hook := l.config.Authorize
	if hook == nil {
		return nil
	}
	select {
	case l.authorizing <- struct{}{}:
	default:
		return fmt.Errorf("%w: too many authorize calls still running", qerrors.ErrPeerNotAuthorized)
	}
	timeout := l.config.AuthorizeTimeout
	if timeout <= 0 {
		timeout = defaultAuthorizeTimeout
	}
	res := make(chan error, 1)
	go func() {
		defer func() { <-l.authorizing }()
		defer func() {
			if r := recover(); r != nil {
				res <- fmt.Errorf("%w: the hook panicked: %v", qerrors.ErrPeerNotAuthorized, r)
			}
		}()
		if err := hook(peer); err != nil {
			res <- fmt.Errorf("%w: %w", qerrors.ErrPeerNotAuthorized, err)
			return
		}
		res <- nil
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-res:
		return err
	case <-timer.C:
		return fmt.Errorf("%w: the hook did not return within %s", qerrors.ErrPeerNotAuthorized, timeout)
	}
}

// deliver hands a result to Accept, or discards it if the listener is closing.
func (l *Listener) deliver(r acceptResult) {
	select {
	case l.results <- r:
	case <-l.closing:
		if r.tunnel != nil {
			_ = r.tunnel.Close()
		}
	}
}

// handshakeConn runs the rate-limit checks and the responder handshake on one
// accepted connection.
func (l *Listener) handshakeConn(conn net.Conn) (*Tunnel, error) {
	remoteIP := extractRemoteIP(conn)

	// Check IP rate limit
	conn, err := l.checkIPRateLimit(conn, remoteIP)
	if err != nil {
		return nil, err
	}

	// Create session and perform handshake
	session, err := l.createSession()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	// Check handshake rate limit and perform handshake
	if err := l.performHandshake(session, conn, remoteIP); err != nil {
		return nil, err
	}

	// Create transport
	transport, err := NewTransport(session, conn, l.config)
	if err != nil {
		l.failSession(session, err)
		_ = conn.Close()
		return nil, err
	}

	if err := l.authorize(transport.Peer()); err != nil {
		// Same bytes as any failed handshake, then close without a close notice.
		sendHandshakeAlert(conn, transport.codec, protocol.AlertCodeHandshakeFailure, "handshake failed")
		l.failSession(session, err)
		session.Close()
		_ = conn.Close()
		return nil, err
	}

	return &Tunnel{Transport: transport}, nil
}

// extractRemoteIP extracts the IP address from a connection.
func extractRemoteIP(conn net.Conn) string {
	if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return tcpAddr.IP.String()
	}
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err == nil {
		return host
	}
	return conn.RemoteAddr().String()
}

// checkIPRateLimit checks IP rate limiting and wraps the connection if needed.
func (l *Listener) checkIPRateLimit(conn net.Conn, remoteIP string) (net.Conn, error) {
	if l.ipLimiter == nil {
		return conn, nil
	}

	if !l.ipLimiter.AllowConnection(remoteIP) {
		if l.config.RateLimitObserver != nil {
			l.config.RateLimitObserver.OnConnectionRateLimit(remoteIP)
		}
		_ = conn.Close()
		return nil, newRateLimitError("connection rate limit exceeded")
	}

	// Wrap connection to release IP limit on close
	return &rateLimitedConn{
		Conn:      conn,
		limiter:   l.ipLimiter,
		ip:        remoteIP,
		closeOnce: sync.Once{},
	}, nil
}

// checkKeys reports a configuration under which no handshake can succeed.
func (l *Listener) checkKeys() error {
	if l.config.RequireStaticAuth && l.config.StaticKeyPair == nil {
		return qerrors.ErrStaticAuthMisconfigured
	}
	if err := validatePSK(l.config.PSK, l.config.PSKIdentity); err != nil {
		return err
	}
	return validateRequirePSK(l.config.RequirePSK, l.config.PSK, l.config.PSKLookup)
}

// createSession creates a new responder session with observer.
func (l *Listener) createSession() (*Session, error) {
	if err := l.checkKeys(); err != nil {
		return nil, err
	}
	session, err := NewSession(RoleResponder)
	if err != nil {
		return nil, err
	}
	if observer := observerFromConfig(l.config, session); observer != nil {
		session.SetObserver(observer)
		observer.OnSessionStart()
	}
	session.StaticKeyPair = l.config.StaticKeyPair
	session.RequireStaticAuth = l.config.RequireStaticAuth
	session.PSK = l.config.PSK
	session.PSKIdentity = l.config.PSKIdentity
	session.PSKLookup = l.config.PSKLookup
	session.AllowedKEMSuites = append([]chkem.SuiteID(nil), l.config.AllowedKEMSuites...)
	session.RequirePSK = requiresPSK(l.config.RequirePSK, l.config.PSK, l.config.PSKLookup, l.config.StaticKeyPair, l.config.AllowUnauthenticated)
	return session, nil
}

// performHandshake checks handshake rate limit and performs the handshake.
func (l *Listener) performHandshake(session *Session, conn net.Conn, remoteIP string) error {
	// The per-address check comes first, so a refused source spends no global token.
	if (l.sourceLimiter != nil && !l.sourceLimiter.allow(addrKey(conn.RemoteAddr().String()))) ||
		(l.handshakeLimiter != nil && !l.handshakeLimiter.AllowHandshake()) {
		if l.config.RateLimitObserver != nil {
			l.config.RateLimitObserver.OnHandshakeRateLimit(remoteIP)
		}
		_ = conn.Close()
		err := newRateLimitError("handshake rate limit exceeded")
		l.failSession(session, err)
		return err
	}

	// Bound the handshake so a stalled peer cannot pin a goroutine + session forever.
	// Cleared on success so the established transport's own per-op deadlines take over.
	if l.config.HandshakeTimeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(l.config.HandshakeTimeout))
	}
	if err := ResponderHandshake(session, conn); err != nil {
		l.failSession(session, err)
		_ = conn.Close()
		return err
	}
	if l.config.HandshakeTimeout > 0 {
		_ = conn.SetDeadline(time.Time{})
	}
	return nil
}

// failSession notifies the session observer of failure.
func (l *Listener) failSession(session *Session, err error) {
	if session.observer != nil {
		session.observer.OnSessionFailed(err)
		session.observer.OnSessionEnd()
	}
}

// newRateLimitError creates a protocol error for rate limiting.
func newRateLimitError(desc string) error {
	return qerrors.NewProtocolError("rate limit", &alertError{
		level: protocol.AlertLevelFatal,
		code:  protocol.AlertCodeInternalError,
		desc:  desc,
	})
}

// Err reports why the listener can accept no more, or nil. It is nil before the first
// Accept. An error from Accept while Err is nil concerns that one connection.
func (l *Listener) Err() error {
	if !l.started.Load() {
		return nil
	}
	if l.startErr != nil {
		return l.startErr
	}
	select {
	case <-l.stopped:
		return l.acceptErr
	default:
		return nil
	}
}

// Close closes the listener.
func (l *Listener) Close() error {
	l.startOnce.Do(l.startAcceptLoop) // so closing is always initialised
	l.closeOnce.Do(func() { close(l.closing) })
	return l.listener.Close()
}

// Addr returns the listener's network address.
func (l *Listener) Addr() net.Addr {
	return l.listener.Addr()
}

// SetConfig sets the transport configuration for new connections.
func (l *Listener) SetConfig(config TransportConfig) {
	l.config = config
	// Re-initialize limiters based on new config
	if config.RateLimit.MaxConnectionsPerIP > 0 {
		l.ipLimiter = NewIPRateLimiter(config.RateLimit.MaxConnectionsPerIP)
	} else {
		l.ipLimiter = nil
	}

	if config.RateLimit.HandshakeRateLimit > 0 {
		l.handshakeLimiter = NewHandshakeLimiter(config.RateLimit.HandshakeRateLimit, config.RateLimit.HandshakeBurst)
	} else {
		l.handshakeLimiter = nil
	}

	if config.RateLimit.HandshakeRateLimitPerIP > 0 {
		l.sourceLimiter = newSourceLimiter(config.RateLimit.HandshakeRateLimitPerIP)
	} else {
		l.sourceLimiter = nil
	}
}

// rateLimitedConn wraps a net.Conn to release the IP rate limit on close.
type rateLimitedConn struct {
	net.Conn
	limiter   *IPRateLimiter
	ip        string
	closeOnce sync.Once
}

// CloseWrite passes the half-close through, which embedding net.Conn alone would hide.
func (c *rateLimitedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Close closes the connection and releases the IP rate limit token.
func (c *rateLimitedConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.limiter != nil {
			c.limiter.ReleaseConnection(c.ip)
		}
	})
	return err
}
