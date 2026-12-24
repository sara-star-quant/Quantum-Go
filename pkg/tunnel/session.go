// Package tunnel implements the CH-KEM tunnel with secure key exchange
// and encrypted data transport.
//
// The tunnel provides:
//   - Post-quantum key exchange using CH-KEM
//   - Authenticated encryption using AES-256-GCM or ChaCha20-Poly1305
//   - Forward secrecy through ephemeral keys
//   - Automatic rekeying to limit key exposure
//   - Replay protection through sequence numbers

package tunnel

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
	"github.com/sara-star-quant/quantum-go/pkg/chkem"
	"github.com/sara-star-quant/quantum-go/pkg/crypto"
	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// SessionState represents the current state of the tunnel session.
type SessionState int32

const (
	// SessionStateNew indicates a fresh session not yet handshaked
	SessionStateNew SessionState = iota

	// SessionStateHandshaking indicates handshake is in progress
	SessionStateHandshaking

	// SessionStateEstablished indicates the tunnel is ready for data
	SessionStateEstablished

	// SessionStateRekeying indicates a rekey operation is in progress
	SessionStateRekeying

	// SessionStateClosed indicates the session has been terminated
	SessionStateClosed
)

// String returns a human-readable name for the session state.
func (s SessionState) String() string {
	switch s {
	case SessionStateNew:
		return "New"
	case SessionStateHandshaking:
		return "Handshaking"
	case SessionStateEstablished:
		return "Established"
	case SessionStateRekeying:
		return "Rekeying"
	case SessionStateClosed:
		return "Closed"
	default:
		return "Unknown"
	}
}

// Role indicates whether this endpoint is the initiator or responder.
type Role int

// Session role constants.
const (
	// RoleInitiator indicates this endpoint initiated the connection.
	RoleInitiator Role = iota
	// RoleResponder indicates this endpoint accepted the connection.
	RoleResponder
)

// Session represents a CH-KEM tunnel session.
type Session struct {
	// Unique session identifier
	ID []byte

	// Role of this endpoint
	Role Role

	// Current state
	state atomic.Int32

	// Protocol version negotiated
	Version protocol.Version

	// Selected cipher suite
	CipherSuite constants.CipherSuite

	// kemSuite is the KEM construction this session uses (CH-KEM-v1 by default).
	// All ephemeral KEM operations route through it; negotiation may select another
	// suite once wire support lands. The static-auth leg uses the pinned key's suite.
	kemSuite chkem.Suite

	// Local key pair for this session
	LocalKeyPair *chkem.KeyPair

	// Remote public key
	RemotePublicKey *chkem.PublicKey

	// StaticKeyPair is the responder's long-term identity for endpoint
	// authentication (server side). Nil means unauthenticated (default).
	StaticKeyPair *chkem.KeyPair

	// PinnedServerKey is the server static public key the initiator requires the
	// server to prove possession of (client side). Nil means unauthenticated.
	PinnedServerKey *chkem.PublicKey

	// RequireStaticAuth makes a responder reject any initiator that does not
	// authenticate it via static-key pinning (server side). Requires StaticKeyPair.
	RequireStaticAuth bool

	// PSK is a pre-shared key folded into the master secret for mutual
	// authentication. Both peers set it (PSKSize bytes). Nil means no PSK.
	PSK []byte

	// PSKIdentity is the label the initiator sends so the responder selects the
	// matching PSK. Set on both peers alongside PSK.
	PSKIdentity []byte

	// PSKLookup lets a responder hold one PSK per client identity. It returns the
	// PSKSize-byte key for an identity, or nil if the identity is unknown. It takes
	// precedence over PSK/PSKIdentity on the responder.
	PSKLookup func(identity []byte) []byte

	// RequirePSK makes a responder admit only clients that prove a PSK it knows. An
	// absent or unknown identity is not rejected early: the handshake folds a random
	// dummy key and fails at the Finished check, so a prober cannot tell an unknown
	// identity from a wrong key by response or timing.
	RequirePSK bool

	// AllowedKEMSuites restricts the KEM suites this endpoint offers and accepts for the ephemeral
	// key exchange. Empty allows every supported suite.
	AllowedKEMSuites []chkem.SuiteID

	// peerIdentity is the PSK identity the peer proved it holds (responder only); guarded by mu.
	peerIdentity []byte
	// peerKeyID is the fingerprint of the PSK that identity proved; guarded by mu.
	peerKeyID []byte

	// Master secret derived from CH-KEM
	masterSecret []byte

	// exporterSecret feeds ExportKeyingMaterial. It comes from the first master secret and stays
	// fixed across rekeys, so an application can bind its authentication once.
	exporterSecret []byte

	// Traffic encryption ciphers
	sendCipher *crypto.AEAD
	recvCipher *crypto.AEAD

	// Sequence numbers
	sendSeq atomic.Uint64
	recvSeq atomic.Uint64 //nolint:unused // Reserved for future bidirectional validation

	// sendEpochStartSeq is the send sequence at which the current send cipher took
	// over. seq - sendEpochStartSeq is the per-epoch packet count, bounding how much
	// the current key seals (the stream nonce is derived, so the AEAD's own counter
	// no longer tracks this). Mirrors the datagram epoch startSeq.
	sendEpochStartSeq atomic.Uint64

	// sendEpochStartBytes is BytesSent at the same moment, so the byte limit applies to
	// one key while BytesSent keeps the session total.
	sendEpochStartBytes atomic.Int64

	// recvEpochStartBytes and recvEpochStartPackets are the receive totals when the current
	// receive key took over. The peer's key wears with what it sends, and the initiator, which
	// starts every rekey, sees that only as received traffic.
	recvEpochStartBytes   atomic.Int64
	recvEpochStartPackets atomic.Int64

	// Replay protection window
	replayWindow *ReplayWindow

	// Timestamps
	CreatedAt     time.Time
	EstablishedAt time.Time
	LastActivity  time.Time

	// Observability hooks
	observer Observer

	// Statistics
	BytesSent     atomic.Int64
	BytesReceived atomic.Int64
	PacketsSent   atomic.Int64
	PacketsRecv   atomic.Int64
	// InboxDropped counts authenticated datagrams the receive loop dropped because the
	// reader fell behind and the session inbox was full (datagram transport only). They
	// are still included in PacketsRecv and BytesReceived, which count what arrived.
	InboxDropped atomic.Int64

	// Handshake transcript for key derivation
	transcriptHash []byte //nolint:unused // Reserved for future session verification

	// Rekey state
	rekeyInProgress     bool
	pendingRekeyKeyPair *chkem.KeyPair // New keypair for initiator
	pendingRekeySecret  []byte         // Pending shared secret for responder
	rekeyActivationSeq  uint64         // Sequence number when new keys activate
	pendingRecvCipher   *crypto.AEAD   // New receive cipher waiting for activation
	pendingSendCipher   *crypto.AEAD   // New send cipher waiting for activation (initiator)

	// Per-direction AEAD nonce prefixes. Both transports derive the nonce as
	// prefix || seq instead of transmitting it; the prefix is fixed for the session
	// (derived once from the initial master secret). See InitializeKeys (stream) and
	// InitializeDatagramKeys (datagram).
	sendNoncePrefix []byte
	recvNoncePrefix []byte

	// Datagram transport state (nil/unused on the TCP/stream path). The datagram
	// path selects the receive cipher by an explicit per-frame epoch (dgramEpochs)
	// instead of the stream trial-decrypt promote/discard, and tracks replay in a
	// wide, never-reset window (dgramReplay). See dgram_session.go.
	dgramEpochs       *datagramEpochState
	dgramReplay       *DatagramReplayWindow
	lastActivityNanos atomic.Int64

	// dgramAuthFailures counts datagrams whose AEAD open failed, across every epoch. At
	// authFailureLimit (zero means the AEAD's budget, see authFailureBudget) the session closes: an
	// AEAD key tolerates only a bounded number of forgery attempts. See noteDatagramAuthFailure.
	dgramAuthFailures atomic.Uint64
	authFailureLimit  uint64

	// Mutex for state changes
	mu sync.RWMutex
}

// StreamReplayWindowSize is the stream replay window width in bits. It is widened
// from the original 64 so the filter tolerates deeper reordering before dropping
// packets as too old. Must be a multiple of 64.
const StreamReplayWindowSize = 1024

// ReplayWindow is the stream path's sliding-window replay filter. It reuses the
// same multi-word bitmap as the datagram path (see replay.go) so it tracks
// StreamReplayWindowSize sequence numbers instead of 64. Stream sequence numbers
// stay global and monotonic across a rekey, so the live receive path keeps this
// window across the trial-decrypt cipher promotion (promotePendingRecvCipher does
// not reset it). That persistence is what rejects a replay of the rekey-boundary
// packet, whose sequence the window already recorded.
type ReplayWindow struct {
	inner *DatagramReplayWindow
}

// NewReplayWindow creates a new replay protection window.
func NewReplayWindow() *ReplayWindow {
	return &ReplayWindow{inner: NewDatagramReplayWindowSize(StreamReplayWindowSize)}
}

// Check validates a sequence number against the replay window. It returns true if
// the sequence is fresh (not a replay and not older than the window) and records
// it, false otherwise.
func (rw *ReplayWindow) Check(seq uint64) bool {
	return rw.inner.Check(seq)
}

// Admissible reports whether seq could still be accepted, without recording it. Use it before
// authenticating a frame and Check only after, so a forged frame cannot spend a sequence number.
func (rw *ReplayWindow) Admissible(seq uint64) bool {
	return rw.inner.Admissible(seq)
}

// NewSession creates a new session with the given role.
func NewSession(role Role) (*Session, error) {
	return NewSessionWithSuite(role, chkem.DefaultSuite())
}

// NewSessionWithSuite is NewSession with an explicit starting KEM suite. A responder
// ignores it (it follows the initiator's offer); an initiator offers it first.
func NewSessionWithSuite(role Role, suite chkem.Suite) (*Session, error) {
	// Generate session ID
	sessionID, err := crypto.SecureRandomBytes(constants.SessionIDSize)
	if err != nil {
		return nil, err
	}

	// Only the initiator sends an ephemeral key share. The responder encapsulates to it
	// and never reads LocalKeyPair, so skip the keygen there.
	var keyPair *chkem.KeyPair
	if role == RoleInitiator {
		keyPair, err = suite.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
	}

	s := &Session{
		ID:           sessionID,
		Role:         role,
		kemSuite:     suite,
		LocalKeyPair: keyPair,
		replayWindow: NewReplayWindow(),
		CreatedAt:    time.Now(),
	}
	s.state.Store(int32(SessionStateNew))

	return s, nil
}

// State returns the current session state.
func (s *Session) State() SessionState {
	return SessionState(s.state.Load())
}

// SetState atomically sets the session state.
func (s *Session) SetState(state SessionState) {
	s.state.Store(int32(state))
}

// SetObserver sets an observer for session lifecycle and metrics.
// Should be called during initialization before any data is sent.
func (s *Session) SetObserver(observer Observer) {
	s.observer = observer
}

// InitializeKeys derives and sets up encryption keys from the master secret.
func (s *Session) InitializeKeys(masterSecret []byte, cipherSuite constants.CipherSuite) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state.Load() == int32(SessionStateClosed) {
		return qerrors.ErrTunnelClosed
	}

	if len(masterSecret) != constants.CHKEMSharedSecretSize {
		return qerrors.ErrInvalidKeySize
	}

	// Store master secret
	s.masterSecret = make([]byte, len(masterSecret))
	copy(s.masterSecret, masterSecret)
	s.CipherSuite = cipherSuite
	if err := s.setExporterSecret(masterSecret); err != nil {
		return err
	}

	// Derive traffic keys
	initiatorKey, responderKey, err := crypto.DeriveTrafficKeys(masterSecret)
	if err != nil {
		return err
	}

	// Set up ciphers based on role
	var sendKey, recvKey []byte
	if s.Role == RoleInitiator {
		sendKey = initiatorKey
		recvKey = responderKey
	} else {
		sendKey = responderKey
		recvKey = initiatorKey
	}

	s.sendCipher, err = crypto.NewAEAD(cipherSuite, sendKey)
	if err != nil {
		return err
	}

	s.recvCipher, err = crypto.NewAEAD(cipherSuite, recvKey)
	if err != nil {
		return err
	}

	// Zeroize key material (sendKey/recvKey are aliases to initiatorKey/responderKey)
	crypto.ZeroizeMultiple(initiatorKey, responderKey)

	// Derive the per-direction nonce prefixes. The stream no longer transmits the
	// AEAD nonce; it builds nonce = prefix || seq. The prefix is fixed for the
	// session (not re-derived on rekey), which is safe because seq is global and
	// monotonic, so the nonce never repeats.
	initiatorPrefix, responderPrefix, err := crypto.DeriveStreamNoncePrefixes(masterSecret)
	if err != nil {
		return err
	}
	if s.Role == RoleInitiator {
		s.sendNoncePrefix = initiatorPrefix
		s.recvNoncePrefix = responderPrefix
	} else {
		s.sendNoncePrefix = responderPrefix
		s.recvNoncePrefix = initiatorPrefix
	}
	s.startSendKeyEpoch()
	s.startRecvKeyEpoch()

	s.EstablishedAt = time.Now()
	s.SetState(SessionStateEstablished)

	return nil
}

// startSendKeyEpoch restarts the per-key wear counts. Call it, holding s.mu, wherever a
// new stream send key takes over.
func (s *Session) startSendKeyEpoch() {
	s.sendEpochStartSeq.Store(s.sendSeq.Load())
	s.sendEpochStartBytes.Store(s.BytesSent.Load())
}

// startRecvKeyEpoch restarts the count of what the peer's current key has sealed. Call it
// wherever a new stream receive key takes over.
func (s *Session) startRecvKeyEpoch() {
	s.recvEpochStartBytes.Store(s.BytesReceived.Load())
	s.recvEpochStartPackets.Store(s.PacketsRecv.Load())
}

// Encrypt encrypts data for sending.
func (s *Session) Encrypt(plaintext []byte) ([]byte, uint64, error) {
	seq, cipher, prefix, timer, err := s.sealPrep(len(plaintext))
	if err != nil {
		return nil, 0, err
	}

	// Use sequence number as additional authenticated data, and derive the AEAD nonce
	// as prefix || seq (not transmitted on the wire).
	aad := make([]byte, 8)
	binary.BigEndian.PutUint64(aad, seq)

	var nonce [constants.AESNonceSize]byte
	buildAEADNonce(nonce[:], prefix, seq)
	ciphertext, err := cipher.SealWithNonce(nonce[:], plaintext, aad)
	if err != nil {
		s.reportEncrypt(timer, len(plaintext), err)
		s.releaseSeq(seq)
		return nil, 0, err
	}
	s.sealDone(timer, len(plaintext))
	return ciphertext, seq, nil
}

// dataFrameCodec builds data frame headers; it holds no state.
var dataFrameCodec = protocol.NewCodec()

// encryptFrameTo seals plaintext as a complete stream DATA frame appended to dst:
// header, sequence number, then ciphertext and tag. The sequence number in the header
// is also the AEAD additional data, so nothing is allocated beyond dst's own growth.
// The bytes are identical to Encrypt followed by Codec.EncodeData. nonce is caller-owned
// scratch of AESNonceSize bytes (the array would otherwise escape to the heap through the
// AEAD interface); pass nil to have one allocated.
func (s *Session) encryptFrameTo(dst, plaintext, nonce []byte) ([]byte, uint64, error) {
	ctLen := len(plaintext) + constants.AESTagSize
	if ctLen > constants.MaxPayloadSize {
		return dst, 0, qerrors.ErrMessageTooLarge // checked before a sequence number is consumed
	}
	seq, cipher, prefix, timer, err := s.sealPrep(len(plaintext))
	if err != nil {
		return dst, 0, err
	}
	start := len(dst)
	dst = dataFrameCodec.AppendDataHeader(dst, seq, ctLen)
	aad := dst[start+protocol.HeaderSize : start+protocol.HeaderSize+8]

	if nonce == nil {
		nonce = make([]byte, constants.AESNonceSize)
	}
	buildAEADNonce(nonce, prefix, seq)
	out, err := cipher.SealWithNonceTo(dst, nonce, plaintext, aad)
	if err != nil {
		s.reportEncrypt(timer, len(plaintext), err)
		s.releaseSeq(seq)
		return dst[:start], 0, err
	}
	s.sealDone(timer, len(plaintext))
	return out, seq, nil
}

// sealPrep assigns the next sequence number and captures the send cipher state for one
// record, enforcing the per-epoch key-wear cap. timer starts the observer's clock (a zero
// value, costing nothing, when there is no observer); on error the failure has already
// been reported.
func (s *Session) sealPrep(n int) (seq uint64, cipher *crypto.AEAD, prefix []byte, timer opTimer, err error) {
	seq = s.sendSeq.Add(1) - 1

	// The send cipher is switched to the new key explicitly at rekey time (initiator in
	// ProcessRekeyResponse; responder in ActivateRekeySend after its response is sent),
	// never lazily by sequence number, see the rekey trial-decryption design in Decrypt.
	// Read the cipher, nonce prefix, and epoch start together so the key-wear guard and
	// the derived nonce stay consistent with one another across a concurrent rekey.
	s.mu.RLock()
	cipher = s.sendCipher
	prefix = s.sendNoncePrefix
	startSeq := s.sendEpochStartSeq.Load()
	s.mu.RUnlock()

	timer = s.startTimer()

	if cipher == nil {
		if s.observer != nil {
			s.observer.OnProtocolError(qerrors.ErrInvalidState)
		}
		s.reportEncrypt(timer, n, qerrors.ErrInvalidState)
		s.releaseSeq(seq)
		return 0, nil, nil, opTimer{}, qerrors.ErrInvalidState
	}

	// Hard cap on how many records this epoch's key seals. NeedsRekey starts a rekey
	// well before this; reaching the cap means it could not complete, so refuse rather
	// than overrun the key's safe usage limit. (The AEAD's own counter no longer tracks
	// this because the stream uses SealWithNonce.) The seq >= startSeq guard avoids a
	// uint64 underflow at the rekey boundary, where this seq was assigned just before a
	// concurrent rekey advanced sendEpochStartSeq (seq < startSeq, so per-epoch count 0).
	if seq >= startSeq && seq-startSeq >= constants.MaxPacketsBeforeRekey {
		s.reportEncrypt(timer, n, qerrors.ErrNonceExhausted)
		s.releaseSeq(seq)
		return 0, nil, nil, opTimer{}, qerrors.ErrNonceExhausted
	}
	return seq, cipher, prefix, timer, nil
}

// releaseSeq gives back a sequence number whose record was never sealed. The receiver requires
// every number in turn, so one that nothing carries would end a healthy tunnel. The transport
// seals under its write lock, so the number is still the last one taken; a caller that seals
// concurrently without that lock can lose the race and leave a gap, which the receiver refuses.
func (s *Session) releaseSeq(seq uint64) {
	s.sendSeq.CompareAndSwap(seq+1, seq)
}

// sealDone finishes the accounting for a record that was sealed.
func (s *Session) sealDone(timer opTimer, plaintextLen int) {
	s.reportEncrypt(timer, plaintextLen, nil)
	s.BytesSent.Add(int64(plaintextLen))
	s.PacketsSent.Add(1)
	s.mu.Lock()
	s.LastActivity = time.Now()
	s.mu.Unlock()
}

// opTimer is the start of one observed operation; the zero value means unobserved.
type opTimer struct{ start time.Time }

func (s *Session) startTimer() opTimer {
	if s.observer == nil {
		return opTimer{}
	}
	return opTimer{start: time.Now()}
}

func (s *Session) reportEncrypt(t opTimer, n int, err error) {
	if s.observer != nil {
		s.observer.OnEncrypt(n, time.Since(t.start), err)
	}
}

func (s *Session) reportDecrypt(t opTimer, n int, err error) {
	if s.observer != nil {
		s.observer.OnDecrypt(n, time.Since(t.start), err)
	}
}

// Decrypt decrypts received data.
func (s *Session) Decrypt(ciphertext []byte, seq uint64) ([]byte, error) {
	aad := make([]byte, 8)
	binary.BigEndian.PutUint64(aad, seq)
	return s.decryptDataTo(nil, ciphertext, seq, aad, nil)
}

// closeAAD is the additional data of a close record. It carries the record type, which a data
// record's additional data does not, so one cannot be retyped into the other.
func closeAAD(seq uint64) []byte { return typedAAD(protocol.MessageTypeClose, seq) }

func typedAAD(recordType protocol.MessageType, seq uint64) []byte {
	aad := make([]byte, 9)
	aad[0] = byte(recordType)
	binary.BigEndian.PutUint64(aad[1:], seq)
	return aad
}

// rekeyAAD is the additional data of a stream rekey record. Between 6.2 peers it carries the
// record type, so a rekey record retyped as data does not open. A peer on an earlier minor seals
// and expects the sequence number alone.
func (s *Session) rekeyAAD(seq uint64) []byte {
	if s.Version.Minor >= 2 {
		return typedAAD(protocol.MessageTypeRekey, seq)
	}
	aad := make([]byte, 8)
	binary.BigEndian.PutUint64(aad, seq)
	return aad
}

// sealRekey seals a stream rekey payload under the next sequence number.
func (s *Session) sealRekey(payload []byte) ([]byte, uint64, error) {
	seq, cipher, prefix, timer, err := s.sealPrep(len(payload))
	if err != nil {
		return nil, 0, err
	}
	var nonce [constants.AESNonceSize]byte
	buildAEADNonce(nonce[:], prefix, seq)
	sealed, err := cipher.SealWithNonce(nonce[:], payload, s.rekeyAAD(seq))
	if err != nil {
		s.reportEncrypt(timer, len(payload), err)
		s.releaseSeq(seq)
		return nil, 0, err
	}
	s.sealDone(timer, len(payload))
	return sealed, seq, nil
}

// openRekey opens a stream rekey record sealed by sealRekey.
func (s *Session) openRekey(ciphertext []byte, seq uint64) ([]byte, error) {
	return s.decryptDataTo(nil, ciphertext, seq, s.rekeyAAD(seq), nil)
}

// sealCloseFrame seals the close record: an empty plaintext under the next sequence number.
func (s *Session) sealCloseFrame() ([]byte, error) {
	seq, cipher, prefix, timer, err := s.sealPrep(0)
	if err != nil {
		return nil, err
	}
	var nonce [constants.AESNonceSize]byte
	buildAEADNonce(nonce[:], prefix, seq)
	sealed, err := cipher.SealWithNonce(nonce[:], nil, closeAAD(seq))
	if err != nil {
		s.releaseSeq(seq)
		return nil, err
	}
	s.sealDone(timer, 0)
	frame, err := dataFrameCodec.EncodeData(seq, sealed)
	if err != nil {
		return nil, err
	}
	frame[0] = byte(protocol.MessageTypeClose)
	return frame, nil
}

// decryptDataTo is Decrypt with the additional data supplied and the plaintext appended
// to dst. The stream receive path passes the sequence-number bytes of the frame header
// as aad, which are exactly what the sender authenticated, so no separate buffer is
// built. nonce is scratch of AESNonceSize bytes owned by the caller, or nil.
func (s *Session) decryptDataTo(dst, ciphertext []byte, seq uint64, aad, nonce []byte) ([]byte, error) {
	s.mu.RLock()
	cipher := s.recvCipher
	pendingCipher := s.pendingRecvCipher
	prefix := s.recvNoncePrefix
	window := s.replayWindow // a rekey can swap the window, so take it under the same lock as the ciphers
	s.mu.RUnlock()

	if cipher == nil {
		if s.observer != nil {
			s.observer.OnProtocolError(qerrors.ErrInvalidState)
		}
		return nil, qerrors.ErrInvalidState
	}

	// Peek at the replay window. It records the number only after the record authenticates, so a
	// forged record cannot use up a sequence number or push the window ahead of the genuine
	// records. The replay signal below still rests on unauthenticated evidence: a forged record
	// with a used number raises it too.
	if !window.Admissible(seq) {
		s.replayDetected()
		return nil, qerrors.ErrReplayDetected
	}

	observer := s.observer
	timer := s.startTimer()

	// Use sequence number as additional authenticated data, and derive the AEAD nonce
	// as prefix || seq (the sender did not transmit it). The same nonce serves both the
	// current and the pending cipher; only the key differs.
	if nonce == nil {
		nonce = make([]byte, constants.AESNonceSize)
	}
	buildAEADNonce(nonce, prefix, seq)

	plaintext, err := cipher.OpenWithNonceTo(dst, nonce, ciphertext, aad)
	if err != nil && pendingCipher != nil {
		// Rekey trial decryption: the peer may have switched to its new send key
		// before our matching receive key took over. Try the pending (new) cipher;
		// a successful Open means the peer has switched, so promote it as the live
		// receive cipher. On an in-order stream this happens exactly once, at the
		// old->new boundary. (Rekey state/master-secret finalization is independent
		// and already done at our own send-cipher switch.)
		if pt, perr := pendingCipher.OpenWithNonceTo(dst, nonce, ciphertext, aad); perr == nil {
			s.promotePendingRecvCipher()
			plaintext, err = pt, nil
		}
	}
	if err != nil {
		if observer != nil {
			if qerrors.Is(err, qerrors.ErrAuthenticationFailed) {
				observer.OnAuthFailure()
			}
		}
		s.reportDecrypt(timer, len(ciphertext), err)
		return nil, err
	}
	// The record authenticated: spend its sequence number. A concurrent receiver can have recorded
	// the same number between the peek and here, and then this copy is the replay.
	if !window.Check(seq) {
		s.replayDetected()
		return nil, qerrors.ErrReplayDetected
	}
	s.reportDecrypt(timer, len(ciphertext), nil)

	s.BytesReceived.Add(int64(len(plaintext)))
	s.PacketsRecv.Add(1)
	s.mu.Lock()
	s.LastActivity = time.Now()
	s.mu.Unlock()

	return plaintext, nil
}

// replayDetected reports a rejected replay to the observer and as a local security event.
func (s *Session) replayDetected() {
	if s.observer != nil {
		s.observer.OnReplayDetected()
	}
	s.reportSecurity(SecurityReplay, SecurityLow)
}

// NeedsRekey returns true if the session should initiate rekeying.
func (s *Session) NeedsRekey() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.sendCipher == nil {
		return false
	}

	// Per-epoch key-wear: rekey before the current key seals too many records. The
	// stream derives its nonce (SealWithNonce), so the AEAD's own counter no longer
	// tracks this; use seq - sendEpochStartSeq like the datagram path.
	if s.sendSeq.Load()-s.sendEpochStartSeq.Load() >= datagramRekeyHighWater {
		return true
	}

	// Check byte limit, per key like the record count above
	if s.BytesSent.Load()-s.sendEpochStartBytes.Load() >= constants.MaxBytesBeforeRekey {
		return true
	}

	// The peer's key wears with what the peer sends. Only the initiator starts a rekey, so it
	// counts received traffic against the same limits.
	if s.BytesReceived.Load()-s.recvEpochStartBytes.Load() >= constants.MaxBytesBeforeRekey ||
		s.PacketsRecv.Load()-s.recvEpochStartPackets.Load() >= datagramRekeyHighWater {
		return true
	}

	// Check time limit
	if time.Since(s.EstablishedAt).Seconds() >= float64(constants.MaxSessionDurationSeconds) {
		return true
	}

	return false
}

// Rekey performs a session rekey operation.
func (s *Session) Rekey(newMasterSecret []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(newMasterSecret) != constants.CHKEMSharedSecretSize {
		return qerrors.ErrInvalidKeySize
	}

	// Derive new traffic keys
	initiatorKey, responderKey, err := crypto.DeriveTrafficKeys(newMasterSecret)
	if err != nil {
		return err
	}

	// Set up new ciphers
	var sendKey, recvKey []byte
	if s.Role == RoleInitiator {
		sendKey = initiatorKey
		recvKey = responderKey
	} else {
		sendKey = responderKey
		recvKey = initiatorKey
	}

	newSendCipher, err := crypto.NewAEAD(s.CipherSuite, sendKey)
	if err != nil {
		return err
	}

	newRecvCipher, err := crypto.NewAEAD(s.CipherSuite, recvKey)
	if err != nil {
		return err
	}

	// Atomically swap ciphers
	s.sendCipher = newSendCipher
	s.recvCipher = newRecvCipher
	s.startSendKeyEpoch()
	s.startRecvKeyEpoch()

	// Update master secret
	crypto.Zeroize(s.masterSecret)
	s.masterSecret = make([]byte, len(newMasterSecret))
	copy(s.masterSecret, newMasterSecret)

	// Zeroize key material (sendKey/recvKey are aliases to initiatorKey/responderKey)
	crypto.ZeroizeMultiple(initiatorKey, responderKey)

	// Reset counters. Resetting the window is safe here because the receive cipher was replaced
	// above in the same critical section: a record sealed under the old key no longer
	// authenticates, so it cannot be replayed across the swap (TestReplayAcrossAnEagerKeySwapIsNotDelivered).
	s.replayWindow = NewReplayWindow()
	s.EstablishedAt = time.Now()

	return nil
}

func (s *Session) setExporterSecret(masterSecret []byte) error {
	secret, err := crypto.DeriveExporterSecret(masterSecret)
	if err != nil {
		return err
	}
	crypto.Zeroize(s.exporterSecret)
	s.exporterSecret = secret
	return nil
}

// ExportKeyingMaterial returns n bytes both peers derive from this session and nobody else can.
// An application feeds them into its own authentication, so credentials sent over one tunnel
// are useless on another. Equal label and context give equal bytes on both ends. Any other label,
// context or length gives unrelated bytes. The value stays the same across rekeys, so it has no
// forward secrecy beyond the first session keys. Call it after the handshake returns. Pick a label
// that names your application, such as "example.com/app auth v1". A nil and an empty context give
// the same bytes. The label must not be empty. The length n is at most 1 MiB. Compare exported values
// with crypto/subtle.ConstantTimeCompare.
func (s *Session) ExportKeyingMaterial(label string, context []byte, n int) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state.Load() == int32(SessionStateClosed) {
		return nil, qerrors.ErrTunnelClosed
	}
	if s.exporterSecret == nil {
		return nil, qerrors.ErrInvalidState
	}
	return crypto.ExportKeyingMaterial(s.exporterSecret, label, context, n)
}

// Close closes the session, overwrites the secrets it holds as byte slices and releases the
// ciphers and key pairs, which Go cannot erase.
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.SetState(SessionStateClosed)

	// Zeroize sensitive data
	crypto.Zeroize(s.exporterSecret)
	s.exporterSecret = nil
	if s.masterSecret != nil {
		crypto.Zeroize(s.masterSecret)
		s.masterSecret = nil
	}

	if s.LocalKeyPair != nil {
		s.LocalKeyPair.Zeroize()
		s.LocalKeyPair = nil
	}

	s.sendCipher = nil
	s.recvCipher = nil
	// A half-finished rekey holds key material as sensitive as the live keys.
	if s.pendingRekeySecret != nil {
		crypto.Zeroize(s.pendingRekeySecret)
		s.pendingRekeySecret = nil
	}
	if s.pendingRekeyKeyPair != nil {
		s.pendingRekeyKeyPair.Zeroize()
		s.pendingRekeyKeyPair = nil
	}
	s.pendingRecvCipher = nil
	s.pendingSendCipher = nil
	s.rekeyInProgress = false
	// A datagram session also holds its keys per epoch. Drop both epochs; every reader
	// goes through datagramCurLocked or datagramRecvCipherLocked, which treat nil as closed.
	// Go AEAD objects cannot be scrubbed, so this releases references as the stream path
	// does. A seal already past its read lock may finish with the cipher it holds.
	s.dgramEpochs = nil
}

// Stats returns session statistics.
type Stats struct {
	BytesSent     int64
	BytesReceived int64
	PacketsSent   int64
	PacketsRecv   int64
	// InboxDropped is the number of datagrams dropped because the inbox was full, a
	// subset of PacketsRecv. Other drops (replays, bad tags, early data) are not counted.
	InboxDropped int64
	Duration     time.Duration
	State        SessionState
	CipherSuite  constants.CipherSuite
	FIPSMode     bool
}

// setPeerIdentity records the PSK identity the peer proved it holds and the fingerprint of the
// key it proved it with.
func (s *Session) setPeerIdentity(id, key []byte) {
	if len(id) == 0 {
		return
	}
	s.mu.Lock()
	s.peerIdentity = append([]byte(nil), id...)
	s.peerKeyID = PSKFingerprint(key)
	s.mu.Unlock()
}

// PSKFingerprint returns a short fingerprint of a pre-shared key: the first 8 bytes of a
// domain-separated SHAKE-256 of it. It changes when the key changes, so a server can tell
// whether the key behind an identity is still the one a live session proved (see
// PeerInfo.KeyID). It is not a secret and not a key: 8 bytes cannot recover a random 32-byte
// PSK, but keep it out of logs anyway. It returns nil if the key cannot be hashed.
func PSKFingerprint(key []byte) []byte {
	fp, err := crypto.DeriveKeyMultiple("CH-KEM-Tunnel-PSKFingerprint", [][]byte{key}, 8)
	if err != nil {
		return nil
	}
	return fp
}

// PeerKeyID returns the fingerprint of the PSK the peer proved it holds, or nil when it proved
// none. Only a responder records one.
func (s *Session) PeerKeyID() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.peerKeyID) == 0 {
		return nil
	}
	return append([]byte(nil), s.peerKeyID...)
}

// PeerIdentity returns the PSK identity the peer proved it holds during the handshake, or nil
// when it proved none. Only a responder records one; on an initiator it is always nil.
func (s *Session) PeerIdentity() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.peerIdentity) == 0 {
		return nil
	}
	return append([]byte(nil), s.peerIdentity...)
}

// Stats returns current session statistics.
func (s *Session) Stats() Stats {
	return Stats{
		BytesSent:     s.BytesSent.Load(),
		BytesReceived: s.BytesReceived.Load(),
		PacketsSent:   s.PacketsSent.Load(),
		PacketsRecv:   s.PacketsRecv.Load(),
		InboxDropped:  s.InboxDropped.Load(),
		Duration:      time.Since(s.CreatedAt),
		State:         s.State(),
		CipherSuite:   s.CipherSuite,
		FIPSMode:      crypto.FIPSMode(),
	}
}

// IsFIPSCompliant returns true if the session is using FIPS-compliant settings.
// This requires both FIPS mode to be enabled and a FIPS-approved cipher suite to be in use.
func (s *Session) IsFIPSCompliant() bool {
	return crypto.FIPSMode() && s.CipherSuite.IsFIPSApproved()
}

// --- Rekey Protocol Methods ---

// InitiateRekey starts a rekey operation (called by initiator).
// Returns the new public key to send to the responder and the activation sequence.
func (s *Session) InitiateRekey() ([]byte, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Only the initiator starts a stream rekey. A responder that did would wait for a response
	// nobody sends and would ignore the initiator's own request.
	if s.Role != RoleInitiator {
		return nil, 0, qerrors.ErrInvalidState
	}

	if s.rekeyInProgress {
		return nil, 0, qerrors.ErrRekeyInProgress
	}

	if s.State() != SessionStateEstablished {
		return nil, 0, qerrors.ErrInvalidState
	}

	// Generate new keypair for rekey
	newKeyPair, err := s.kemSuite.GenerateKeyPair()
	if err != nil {
		return nil, 0, err
	}

	// Set activation sequence to current + some buffer for in-flight packets
	activationSeq := s.sendSeq.Load() + 16

	s.rekeyInProgress = true
	s.pendingRekeyKeyPair = newKeyPair
	s.rekeyActivationSeq = activationSeq
	s.SetState(SessionStateRekeying)

	return newKeyPair.PublicKey().Bytes(), activationSeq, nil
}

// PrepareRekeyResponse processes an incoming rekey request (called by responder).
// Returns the ciphertext to send back to the initiator.
func (s *Session) PrepareRekeyResponse(newPublicKeyBytes []byte, activationSeq uint64) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.State() != SessionStateEstablished && s.State() != SessionStateRekeying {
		return nil, qerrors.ErrInvalidState
	}
	// A second request before the first one is activated would replace the pending keys and
	// drop the first pending secret unscrubbed.
	if s.rekeyInProgress {
		return nil, qerrors.ErrRekeyInProgress
	}

	// Parse the new public key
	newPublicKey, err := s.kemSuite.ParsePublicKey(newPublicKeyBytes)
	if err != nil {
		return nil, err
	}

	// Encapsulate to the new public key
	ciphertext, freshSecret, err := s.kemSuite.Encapsulate(newPublicKey, chkem.RoleResponder)
	if err != nil {
		return nil, err
	}
	var newSecret, initiatorKey, responderKey []byte
	committed := false
	defer func() {
		// Scrub the intermediates on every exit; the new master secret stays only once stored.
		crypto.ZeroizeMultiple(freshSecret, initiatorKey, responderKey)
		if !committed {
			crypto.Zeroize(newSecret)
		}
	}()

	// Ratchet: mix current master secret with fresh KEM secret for forward secrecy
	newSecret, err = crypto.DeriveRekeySecret(s.masterSecret, freshSecret)
	if err != nil {
		return nil, err
	}

	// Derive new traffic keys
	initiatorKey, responderKey, err = crypto.DeriveTrafficKeys(newSecret)
	if err != nil {
		return nil, err
	}

	// Create new receive cipher (for receiving from initiator after activation)
	newRecvCipher, err := crypto.NewAEAD(s.CipherSuite, initiatorKey)
	if err != nil {
		return nil, err
	}

	// Create new send cipher
	newSendCipher, err := crypto.NewAEAD(s.CipherSuite, responderKey)
	if err != nil {
		return nil, err
	}

	// Store pending state (both ciphers activate at activation sequence)
	s.rekeyInProgress = true
	s.rekeyActivationSeq = activationSeq
	s.pendingRecvCipher = newRecvCipher
	s.pendingSendCipher = newSendCipher
	s.pendingRekeySecret = newSecret
	committed = true

	s.SetState(SessionStateRekeying)

	return ciphertext.Bytes(), nil
}

// ProcessRekeyResponse completes a rekey operation (called by initiator).
func (s *Session) ProcessRekeyResponse(ciphertextBytes []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.rekeyInProgress || s.pendingRekeyKeyPair == nil {
		return qerrors.ErrInvalidState
	}

	// Parse ciphertext
	ciphertext, err := s.kemSuite.ParseCiphertext(ciphertextBytes)
	if err != nil {
		return err
	}

	// Decapsulate using pending keypair
	freshSecret, err := s.kemSuite.Decapsulate(ciphertext, s.pendingRekeyKeyPair, chkem.RoleInitiator)
	if err != nil {
		return err
	}
	var newSecret, initiatorKey, responderKey []byte
	committed := false
	defer func() {
		// Scrub the intermediates on every exit; the new master secret stays only once stored.
		crypto.ZeroizeMultiple(freshSecret, initiatorKey, responderKey)
		if !committed {
			crypto.Zeroize(newSecret)
		}
	}()

	// Ratchet: mix current master secret with fresh KEM secret for forward secrecy
	newSecret, err = crypto.DeriveRekeySecret(s.masterSecret, freshSecret)
	if err != nil {
		return err
	}

	// Derive new traffic keys
	initiatorKey, responderKey, err = crypto.DeriveTrafficKeys(newSecret)
	if err != nil {
		return err
	}

	// Create new ciphers
	newSendCipher, err := crypto.NewAEAD(s.CipherSuite, initiatorKey)
	if err != nil {
		return err
	}

	newRecvCipher, err := crypto.NewAEAD(s.CipherSuite, responderKey)
	if err != nil {
		return err
	}

	// The initiator switches its send cipher to the new key immediately: the rekey
	// request was sent and this response received under the old key, so all subsequent
	// application data must use the new key. The receive cipher is kept pending and
	// switched lazily via trial decryption once the responder's new-key traffic arrives.
	s.sendCipher = newSendCipher
	s.startSendKeyEpoch()
	s.pendingRecvCipher = newRecvCipher
	// The responder switches its send key right after it answers, so the old receive key has seen
	// its last record. Count from here, not from the first new-key record, or a send in between
	// finds the rekey still due.
	s.startRecvKeyEpoch()
	s.pendingRekeySecret = newSecret
	committed = true

	// Clean up pending keypair
	s.pendingRekeyKeyPair.Zeroize()
	s.pendingRekeyKeyPair = nil

	// The send direction has switched, so the rekey handshake is complete for this
	// side: adopt the new master secret and clear rekey state. The receive cipher is
	// promoted separately, lazily, via trial decryption.
	s.finalizeRekeyStateLocked()

	return nil
}

// finalizeRekeyStateLocked adopts the pending rekey master secret and clears rekey
// handshake state. It does NOT touch the receive cipher (promoted separately via trial
// decryption in Decrypt). Caller must hold s.mu.
func (s *Session) finalizeRekeyStateLocked() {
	if s.pendingRekeySecret != nil {
		crypto.Zeroize(s.masterSecret)
		s.masterSecret = s.pendingRekeySecret
		s.pendingRekeySecret = nil
	}
	s.rekeyInProgress = false
	s.rekeyActivationSeq = 0
	if s.State() == SessionStateClosed {
		return // Closed is terminal: a late activation must not bring a closed session back
	}
	s.EstablishedAt = time.Now()
	s.state.Store(int32(SessionStateEstablished))
}

// promotePendingRecvCipher switches the receive cipher to the pending (new) rekey cipher
// once the peer's new-key traffic is observed (via trial decryption). No-op if there is
// no pending receive cipher.
//
// The replay window is deliberately NOT reset here. Sequence numbers are global and
// monotonic across a rekey (sendSeq is never reset), so the existing window stays valid
// and continues to reject duplicates. Resetting it would re-arm a fresh window whose
// first Check accepts any sequence, letting an on-path attacker replay the boundary
// packet (whose sequence this Decrypt already recorded before promotion).
func (s *Session) promotePendingRecvCipher() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.pendingRecvCipher == nil {
		return
	}
	s.recvCipher = s.pendingRecvCipher
	s.pendingRecvCipher = nil
	s.startRecvKeyEpoch()
}

// ActivatePendingKeys activates both pending rekey ciphers and finalizes rekey state in
// one step. The live transport path no longer calls this (it switches the send cipher
// explicitly and promotes the receive cipher lazily via trial decryption); it is
// retained for callers that want an immediate, combined activation.
func (s *Session) ActivatePendingKeys() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.rekeyInProgress || s.State() == SessionStateClosed {
		return
	}

	// Switch both ciphers if pending.
	if s.pendingRecvCipher != nil {
		s.recvCipher = s.pendingRecvCipher
		s.pendingRecvCipher = nil
		s.startRecvKeyEpoch()
	}
	if s.pendingSendCipher != nil {
		s.sendCipher = s.pendingSendCipher
		s.pendingSendCipher = nil
		s.startSendKeyEpoch()
	}
	// Safe to reset: the receive cipher was just replaced, so old-key records no longer
	// authenticate and cannot be replayed (unlike the lazy trial-decryption path, which keeps
	// the window because it still opens old-key records).
	s.replayWindow = NewReplayWindow()

	// Adopt the new master secret and clear rekey handshake state.
	s.finalizeRekeyStateLocked()
}

// ActivateRekeySend switches the send cipher to the pending rekey send cipher.
//
// Called by the responder after its rekey response has been transmitted under the old
// key, so that subsequent application data uses the new key. The matching receive-side
// switch happens lazily via trial decryption in Decrypt (promotePendingRecvCipher). The
// initiator performs the equivalent send switch inline in ProcessRekeyResponse. No-op if
// there is no pending send cipher.
func (s *Session) ActivateRekeySend() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.State() == SessionStateClosed {
		return
	}
	if s.pendingSendCipher != nil {
		s.sendCipher = s.pendingSendCipher
		s.pendingSendCipher = nil
		s.startSendKeyEpoch()
	}

	// Send direction has switched to the new key, so the rekey handshake is complete
	// for this side. The receive cipher promotes lazily via trial decryption.
	s.finalizeRekeyStateLocked()
}

// IsRekeyInProgress returns true if a rekey operation is in progress.
func (s *Session) IsRekeyInProgress() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rekeyInProgress
}

// GetRekeyActivationSeq returns the sequence number at which new keys activate.
func (s *Session) GetRekeyActivationSeq() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rekeyActivationSeq
}
