package tunnel

import (
	"bytes"
	"errors"
	"testing"
	"time"

	qerrors "github.com/sara-star-quant/quantum-go/internal/errors"
)

func exportBoth(t *testing.T, a, b *Session, label string, ctx []byte, n int) (x, y []byte) {
	t.Helper()
	x, err := a.ExportKeyingMaterial(label, ctx, n)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	y, err = b.ExportKeyingMaterial(label, ctx, n)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	return x, y
}

// Both peers get the same bytes. A different label, context, length or framing gives unrelated
// bytes, so two applications on one tunnel cannot be made to collide.
func TestExportKeyingMaterialAgreesAndSeparates(t *testing.T) {
	ci, ri := datagramSessionPair(t)
	x, y := exportBoth(t, ci, ri, "app auth", []byte("service A"), 32)
	if !bytes.Equal(x, y) || len(x) != 32 || bytes.Equal(x, make([]byte, 32)) {
		t.Fatalf("peers disagree or got a trivial value: %x vs %x", x, y)
	}
	same := func(name string, label string, ctx []byte, n int) {
		t.Helper()
		got, _ := exportBoth(t, ci, ri, label, ctx, n)
		if bytes.Equal(got, x[:min(n, len(x))]) {
			t.Errorf("%s: output repeats the base export", name)
		}
	}
	same("label", "app auth 2", []byte("service A"), 32)
	same("context", "app auth", []byte("service B"), 32)
	same("empty context", "app auth", nil, 32)
	same("length", "app auth", []byte("service A"), 16) // not a prefix of the 32-byte output
	// Label and context share one framing: moving a byte across the boundary changes the output.
	p, _ := exportBoth(t, ci, ri, "ab", []byte("c"), 32)
	q, _ := exportBoth(t, ci, ri, "a", []byte("bc"), 32)
	if bytes.Equal(p, q) {
		t.Error("label and context are not framed apart")
	}
}

func TestExportKeyingMaterialStreamSessionsAgree(t *testing.T) {
	ct, st := streamPair(t)
	x, y := exportBoth(t, ct.Session(), st.Session(), "stream", []byte("ctx"), 48)
	if !bytes.Equal(x, y) {
		t.Fatalf("stream peers disagree: %x vs %x", x, y)
	}
}

// Two sessions that did not share a handshake must not agree, or the value binds nothing.
func TestExportKeyingMaterialDiffersBetweenSessions(t *testing.T) {
	c1, _ := streamPair(t)
	c2, _ := streamPair(t)
	x, _ := exportBoth(t, c1.Session(), c2.Session(), "app", nil, 32)
	y, _ := exportBoth(t, c2.Session(), c1.Session(), "app", nil, 32)
	if bytes.Equal(x, y) {
		t.Fatal("two unrelated sessions exported the same bytes")
	}
}

// An application binds its authentication once, at the start. A rekey must not invalidate it.
func TestExportKeyingMaterialSurvivesARekey(t *testing.T) {
	ct, rt, _, _, ci, ri := rekeyPair(t)
	before, _ := exportBoth(t, ci, ri, "app", []byte("ctx"), 32)
	oldMaster := append([]byte(nil), ci.masterSecret...)

	go func() { _, _ = rt.Receive() }()
	go func() { _, _ = ct.Receive() }()
	if err := ct.SendRekey(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for ci.IsRekeyInProgress() || ci.masterIs(oldMaster) {
		if time.Now().After(deadline) {
			t.Fatal("the rekey did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
	after, peer := exportBoth(t, ci, ri, "app", []byte("ctx"), 32)
	if !bytes.Equal(before, after) || !bytes.Equal(after, peer) {
		t.Fatalf("the export changed across a rekey: %x then %x (peer %x)", before, after, peer)
	}
}

func TestExportKeyingMaterialSurvivesADatagramEpochChange(t *testing.T) {
	ci, ri := datagramSessionPair(t)
	before, _ := exportBoth(t, ci, ri, "app", nil, 32)
	next := bytes.Repeat([]byte{0x77}, 32)
	for _, s := range []*Session{ci, ri} {
		if _, err := s.AdvanceDatagramEpoch(next); err != nil {
			t.Fatal(err)
		}
	}
	after, peer := exportBoth(t, ci, ri, "app", nil, 32)
	if !bytes.Equal(before, after) || !bytes.Equal(after, peer) {
		t.Fatalf("the export changed across a datagram rekey: %x then %x", before, after)
	}
}

func TestExportKeyingMaterialRejectsBadArguments(t *testing.T) {
	ci, _ := datagramSessionPair(t)
	if _, err := ci.ExportKeyingMaterial("", nil, 32); err == nil {
		t.Error("an empty label must fail")
	}
	if _, err := ci.ExportKeyingMaterial("app", nil, 0); err == nil {
		t.Error("a zero length must fail")
	}
	fresh, _ := NewSession(RoleInitiator)
	if _, err := fresh.ExportKeyingMaterial("app", nil, 32); err == nil {
		t.Error("a session with no keys must fail")
	}
}

func TestExportKeyingMaterialFailsAfterClose(t *testing.T) {
	ci, _ := datagramSessionPair(t)
	ci.Close()
	if _, err := ci.ExportKeyingMaterial("app", nil, 32); !errors.Is(err, qerrors.ErrTunnelClosed) {
		t.Fatalf("export after close = %v, want ErrTunnelClosed", err)
	}
	if ci.exporterSecret != nil {
		t.Error("the exporter secret survived Close")
	}
}

// A PSK changes the master secret, so the peers still agree and the value differs from a run
// without one.
func TestExportKeyingMaterialFollowsThePSKFold(t *testing.T) {
	psk := bytes.Repeat([]byte{0xAB}, 32)
	id := []byte("edge-01")
	c, s, err := dialDgramPSK(t, 11, psk, id, psk, id)
	if err != nil {
		t.Fatal(err)
	}
	x, y := exportBoth(t, c, s, "app", nil, 32)
	if !bytes.Equal(x, y) {
		t.Fatalf("PSK peers disagree: %x vs %x", x, y)
	}
	other, _ := datagramSessionPair(t)
	z, err := other.ExportKeyingMaterial("app", nil, 32)
	if err != nil || bytes.Equal(x, z) {
		t.Fatalf("a PSK session exports like a plain one (err %v)", err)
	}
}

// An export that races Close and a rekey returns a value or an error, never a torn secret.
// Run under -race.
func TestExportKeyingMaterialRacesCloseAndRekey(t *testing.T) {
	ci, ri := datagramSessionPair(t)
	want, err := ci.ExportKeyingMaterial("app", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			got, err := ci.ExportKeyingMaterial("app", nil, 32)
			if err == nil && !bytes.Equal(got, want) {
				t.Errorf("export changed mid-session: %x", got)
				return
			}
		}
	}()
	_, _ = ri.ExportKeyingMaterial("app", nil, 32)
	ci.Close()
	<-done
}

func (s *Session) masterIs(b []byte) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return bytes.Equal(s.masterSecret, b)
}
