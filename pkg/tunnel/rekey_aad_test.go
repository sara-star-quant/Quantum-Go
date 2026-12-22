package tunnel

import (
	"testing"

	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// A 6.1 or 6.0 peer seals its rekey records with the sequence number alone, so a newer endpoint
// must keep doing the same toward it. The record type is added only when the peer announced 6.2.
func TestRekeyRecordCarriesItsTypeOnlyFrom62(t *testing.T) {
	for minor, want := range map[uint8]int{0: 8, 1: 8, 2: 9, 3: 9} {
		s := &Session{Version: protocol.Version{Major: 6, Minor: minor}}
		aad := s.rekeyAAD(7)
		if len(aad) != want {
			t.Errorf("peer 6.%d: additional data is %d bytes, want %d", minor, len(aad), want)
		}
		if want == 9 && aad[0] != byte(protocol.MessageTypeRekey) {
			t.Errorf("peer 6.%d: additional data starts with %#x, want the rekey record type", minor, aad[0])
		}
	}
}
