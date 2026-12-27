// Package protocol defines the wire protocol for the CH-KEM tunnel.
//
// Protocol Version: 6.3
//
// The protocol provides:
//   - Authenticated key exchange using CH-KEM
//   - Forward secrecy through ephemeral keys
//   - Replay protection through sequence numbers
//   - Session rekeying for long-lived connections

package protocol

import "github.com/sara-star-quant/quantum-go/internal/constants"

// Version represents the protocol version.
type Version struct {
	Major uint8
	Minor uint8
}

// Current is the current protocol version. Major 6 merges ServerHello and
// ServerFinished into one server flight, so the initiator is keyed after a single
// round trip: server_verify_data covers the transcript through ServerHello and
// ClientFinished covers through ServerFinished. It builds on Major 5, which
// length-prefixes the KEM material (public keys and ciphertexts) so it can carry
// suite-dependent sizes. Earlier majors are pre-release. IsCompatible is major-only,
// so a 5.x and a 6.0 peer reject a mismatch cleanly at the handshake. Minor 1 adds the
// authenticated close record on the stream transport. Minor 2 binds the record type into the
// stream rekey record. Minor 3 adds the sealed PING and PONG frames on the datagram transport.
// Peers on an earlier minor still interoperate without the later additions.
var Current = Version{Major: 6, Minor: 3}

// Bytes returns the version as a 2-byte value.
func (v Version) Bytes() []byte {
	return []byte{v.Major, v.Minor}
}

// Uint16 returns the version as a 16-bit value (major << 8 | minor).
func (v Version) Uint16() uint16 {
	return uint16(v.Major)<<8 | uint16(v.Minor)
}

// ParseVersion parses a version from a 2-byte value.
func ParseVersion(data []byte) Version {
	if len(data) < 2 {
		return Version{}
	}
	return Version{Major: data[0], Minor: data[1]}
}

// IsCompatible returns true if this version is compatible with another version.
// Versions are compatible if they have the same major version.
func (v Version) IsCompatible(other Version) bool {
	return v.Major == other.Major
}

// String returns a string representation of the version.
func (v Version) String() string {
	return string('0'+v.Major) + "." + string('0'+v.Minor)
}

// ProtocolID is the protocol identifier used for domain separation.
const ProtocolID = constants.ProtocolName
