package tunnel

import (
	"errors"
	"testing"

	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
	"github.com/sara-star-quant/quantum-go/pkg/chkem"
)

// A pinned server key authenticates the servers this endpoint dials and nobody who dials it. Such
// an endpoint takes no inbound handshake, as a stream listener with that configuration takes none.
func TestPinOnlyDatagramEndpointAdmitsNoInboundSession(t *testing.T) {
	kp, _, err := chkem.GenerateStaticKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewDatagramEndpoint(&captureConn{}, WithPinnedServerKey(kp.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	_ = e.routeDatagram(udp("198.51.100.1", 4000), clientHelloFrame(t, 1, 0, 200, 200, nil))
	if n := e.registry.halfOpenLoad(); n != 0 {
		t.Fatalf("a pin-only endpoint admitted %d inbound handshakes, want 0", n)
	}
	if _, err := e.Accept(); !errors.Is(err, qerrors.ErrAuthenticationRequired) {
		t.Fatalf("Accept: %v, want ErrAuthenticationRequired", err)
	}
}
