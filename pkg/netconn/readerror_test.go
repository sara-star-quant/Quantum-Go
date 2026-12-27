package netconn

import (
	"errors"
	"io"
	"testing"

	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

// A 6.0 peer seals no close, so its end of stream proves nothing about a cut.
func TestOnlyASealedCloseReadsAsEOF(t *testing.T) {
	if got := readError(tunnel.ErrTunnelClosed, true); got != io.EOF { //nolint:errorlint // io.Copy and friends compare with ==, so it must be bare
		t.Errorf("sealed close = %v, want io.EOF", got)
	}
	if got := readError(tunnel.ErrTunnelClosed, false); got != io.ErrUnexpectedEOF { //nolint:errorlint // bare, like io.EOF
		t.Errorf("close from a 6.0 peer = %v, want io.ErrUnexpectedEOF", got)
	}
	for _, sealed := range []bool{true, false} {
		if got := readError(qerrors.ErrTruncated, sealed); errors.Is(got, io.EOF) {
			t.Errorf("a cut stream read as io.EOF (sealed=%v)", sealed)
		}
	}
}
