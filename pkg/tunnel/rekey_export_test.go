package tunnel

import (
	"time"

	"github.com/sara-star-quant/quantum-go/internal/constants"
	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
	"github.com/sara-star-quant/quantum-go/pkg/crypto"
)

// Rekey swaps both directions at once from a new master secret. Tests use it to force a key
// change; a live tunnel rekeys through its own records, which keep the two ends in step.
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
