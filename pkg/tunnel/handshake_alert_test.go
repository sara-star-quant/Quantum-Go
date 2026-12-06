package tunnel

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// A peer that refuses the other side's Finished answers with a plaintext alert where an
// encrypted record is due. Its type byte must not read as a record length: an operator with a
// wrong key would be told that a message is too large.
func TestEncryptedRecordReadNamesAPeerAlert(t *testing.T) {
	alert := protocol.NewCodec().EncodeAlert(protocol.AlertLevelFatal, protocol.AlertCodeHandshakeFailure, "handshake failed")

	_, err := readEncryptedRecord(bytes.NewReader(alert))
	if err == nil || !strings.Contains(err.Error(), "alert") {
		t.Fatalf("error = %v, want one that names the peer's alert", err)
	}
	if errors.Is(err, qerrors.ErrMessageTooLarge) {
		t.Fatalf("an alert still reads as an oversize message: %v", err)
	}
	if !isProtocolError(err) {
		t.Fatalf("the observer no longer counts %v as a protocol error", err)
	}
}

// Any other impossible length stays an oversize message.
func TestEncryptedRecordReadRefusesAnOversizeLength(t *testing.T) {
	_, err := readEncryptedRecord(bytes.NewReader([]byte{0x7f, 0xff, 0xff, 0xff}))
	if !errors.Is(err, qerrors.ErrMessageTooLarge) {
		t.Fatalf("error = %v, want ErrMessageTooLarge", err)
	}
}
