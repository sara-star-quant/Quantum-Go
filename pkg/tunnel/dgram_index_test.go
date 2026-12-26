package tunnel

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// alterFirst delivers, ahead of each frame of the first flight of each of msgs, a copy that names
// another sender index. The index is outside the handshake's authentication, so the copy is otherwise
// valid.
func alterFirst(from *memPacketConn, msgs ...protocol.MessageType) {
	type frame struct {
		msg    protocol.MessageType
		offset uint16
	}
	seen := map[frame]bool{}
	from.fault.setTap(func(data []byte) {
		h, _, err := protocol.ParseDatagramHandshake(data)
		if err != nil || !slices.Contains(msgs, h.MsgType) || seen[frame{h.MsgType, h.FragOffset}] {
			return
		}
		seen[frame{h.MsgType, h.FragOffset}] = true
		altered := bytes.Clone(data)
		altered[protocol.DatagramHeaderSize] ^= 0x80
		from.peer.enqueue(memPacket{data: altered, src: from.addr})
	})
}

func TestAlteredSenderIndexLeavesBothDirectionsWorking(t *testing.T) {
	for _, tc := range []struct {
		msg        protocol.MessageType
		fromServer bool
	}{
		{protocol.MessageTypeClientHello, false},
		{protocol.MessageTypeServerHello, true},
		{protocol.MessageTypeServerFinished, true},
		{protocol.MessageTypeClientFinished, false},
	} {
		t.Run(tc.msg.String(), func(t *testing.T) {
			client, server, epA, epB := dgramPairOn(t, func(a, b *memPacketConn) {
				if tc.fromServer {
					alterFirst(b, tc.msg)
				} else {
					alterFirst(a, tc.msg)
				}
			}, 1, 0, 0, 0)
			defer func() { _ = epA.Close() }()
			defer func() { _ = epB.Close() }()
			deliver(t, client, server, "up")
			deliver(t, server, client, "down")
		})
	}
}

// A copy of a Hello can name an index that a copy of the Finished then repeats. Both ends send the
// index inside the sealed Finished, so neither direction follows the copies.
func TestCopiedHelloAndFinishedCannotRedirect(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fromServer bool
		msgs       []protocol.MessageType
	}{
		{"from the client", false, []protocol.MessageType{protocol.MessageTypeClientHello, protocol.MessageTypeClientFinished}},
		{"from the server", true, []protocol.MessageType{protocol.MessageTypeServerHello, protocol.MessageTypeServerFinished}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server, epA, epB := dgramPairOn(t, func(a, b *memPacketConn) {
				from := a
				if tc.fromServer {
					from = b
				}
				alterFirst(from, tc.msgs...)
			}, 1, 0, 0, 0)
			defer func() { _ = epA.Close() }()
			defer func() { _ = epB.Close() }()
			deliver(t, client, server, "up")
			deliver(t, server, client, "down")
		})
	}
}

// Once the client holds the sealed index, a later header cannot move it, resends included.
func TestSealedIndexOutranksTheHeader(t *testing.T) {
	const sealed, header = 7, 9
	l, hello, finished := handFedFrom(t, sealed)
	var sentTo []uint32
	memConn(l.ep).fault.setTap(func(data []byte) {
		if h, _, err := protocol.ParseDatagramHandshake(data); err == nil && h.MsgType == protocol.MessageTypeClientFinished {
			sentTo = append(sentTo, h.RecvIndex)
		}
	})
	for _, m := range []inboundMsg{
		{typ: protocol.MessageTypeServerHello, body: hello},
		{typ: protocol.MessageTypeServerFinished, body: finished},
		{typ: protocol.MessageTypeServerFinished, body: finished}, // asks for the last flight again
	} {
		m.sender = header
		l.deliver(m)
	}
	if !l.driver.established() || l.peerIndex != sealed {
		t.Fatalf("established=%v peer index=%d, want true and %d", l.driver.established(), l.peerIndex, sealed)
	}
	if !slices.Equal(sentTo, []uint32{sealed, sealed}) {
		t.Fatalf("ClientFinished went to %v, want %d twice", sentTo, sealed)
	}
}

// junkHellos puts four unparseable hellos of type msg, each naming its own sender index, ahead of
// the first real one.
func junkHellos(t *testing.T, from *memPacketConn, msg protocol.MessageType) {
	sent := false
	from.fault.setTap(func(data []byte) {
		h, _, err := protocol.ParseDatagramHandshake(data)
		if err != nil || h.MsgType != msg || sent {
			return
		}
		sent = true
		junk := []byte("not a hello")
		h.FragOffset, h.FragLength, h.TotalLength = 0, uint16(len(junk)), uint16(len(junk))
		for i := range 4 {
			h.SenderIndex = 0x7000 + uint32(i)
			frame, err := protocol.EncodeDatagramHandshake(h, junk)
			if err != nil {
				t.Error(err)
				return
			}
			from.peer.enqueue(memPacket{data: frame, src: from.addr})
		}
	})
}

func TestJunkHellosDoNotCrowdOutTheRealOne(t *testing.T) {
	for name, msg := range map[string]protocol.MessageType{
		"from the client": protocol.MessageTypeClientHello,
		"from the server": protocol.MessageTypeServerHello,
	} {
		t.Run(name, func(t *testing.T) {
			client, server, epA, epB := dgramPairOn(t, func(a, b *memPacketConn) {
				from := b
				if msg == protocol.MessageTypeClientHello {
					from = a
				}
				junkHellos(t, from, msg)
			}, 1, 0, 0, 0)
			defer func() { _ = epA.Close() }()
			defer func() { _ = epB.Close() }()
			deliver(t, client, server, "up")
			deliver(t, server, client, "down")
		})
	}
}

// handFed returns an initiator's handshake loop that has sent its ClientHello, and the server's
// answering flight, so a test can deliver the flight in any order and with any sender index.
func handFed(t *testing.T) (l *handshakeLoop, hello, finished []byte) {
	t.Helper()
	return handFedFrom(t, 0) // a 6.2 server, which seals no index
}

// handFedFrom works like handFed, with a server that seals serverIndex in its Finished.
func handFedFrom(t *testing.T, serverIndex uint32) (l *handshakeLoop, hello, finished []byte) {
	t.Helper()
	conn, _ := memPipe(1, 0, 0, 0)
	ep := mustEndpoint(t, conn)
	t.Cleanup(func() { _ = ep.Close() })
	client, err := NewSession(RoleInitiator)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewSession(RoleResponder)
	if err != nil {
		t.Fatal(err)
	}
	l = &handshakeLoop{ep: ep, ds: &datagramSession{}, src: conn.peer.addr, driver: newDgramDriver(client, nil)}
	first, err := l.driver.start()
	if err != nil {
		t.Fatal(err)
	}
	sd := newDgramDriver(server, nil)
	sd.fsm.hs.localIndex = serverIndex
	flight := sd.onInbound(first[0].typ, first[0].body)
	if len(flight) != 2 {
		t.Fatalf("server answered with %d messages, want 2", len(flight))
	}
	return l, flight[0].body, flight[1].body
}

func TestServerFinishedThatOvertakesItsHello(t *testing.T) {
	const real, other = 7, 9
	feed := func(l *handshakeLoop, typ protocol.MessageType, body []byte, sender uint32) {
		l.deliver(inboundMsg{typ: typ, body: body, sender: sender})
	}
	check := func(t *testing.T, l *handshakeLoop) {
		t.Helper()
		if !l.driver.established() || l.peerIndex != real {
			t.Fatalf("established=%v peer index=%d, want true and %d", l.driver.established(), l.peerIndex, real)
		}
	}
	t.Run("as sent", func(t *testing.T) {
		l, hello, finished := handFed(t)
		feed(l, protocol.MessageTypeServerFinished, finished, real)
		feed(l, protocol.MessageTypeServerHello, hello, real)
		check(t, l)
	})
	t.Run("then an altered hello", func(t *testing.T) {
		l, hello, finished := handFed(t)
		feed(l, protocol.MessageTypeServerFinished, finished, real)
		feed(l, protocol.MessageTypeServerHello, hello, other)
		// The server sends its flight again.
		feed(l, protocol.MessageTypeServerHello, hello, real)
		feed(l, protocol.MessageTypeServerFinished, finished, real)
		check(t, l)
	})
}

// Copies of a Hello can name more indices than the handshake records. The peer's own Finished must
// still pass then, or one end is keyed and the other never is.
func TestFullHelloSlotsStillAcceptTheRealFinished(t *testing.T) {
	const real = 7
	senders := []uint32{1, 2, 3, 4, real}
	check := func(t *testing.T, l *handshakeLoop) {
		t.Helper()
		if !l.driver.established() || l.peerIndex != real {
			t.Fatalf("established=%v peer index=%d, want true and %d", l.driver.established(), l.peerIndex, real)
		}
	}
	t.Run("server", func(t *testing.T) {
		conn, _ := memPipe(1, 0, 0, 0)
		ep := mustEndpoint(t, conn)
		defer func() { _ = ep.Close() }()
		client, err := NewSession(RoleInitiator)
		if err != nil {
			t.Fatal(err)
		}
		server, err := NewSession(RoleResponder)
		if err != nil {
			t.Fatal(err)
		}
		cd := newDgramDriver(client, nil)
		first, err := cd.start()
		if err != nil {
			t.Fatal(err)
		}
		l := &handshakeLoop{ep: ep, ds: &datagramSession{}, src: conn.peer.addr, driver: newDgramDriver(server, nil)}
		for _, s := range senders {
			l.deliver(inboundMsg{typ: first[0].typ, body: first[0].body, sender: s})
		}
		flight := l.driver.cachedFlight()
		cd.onInbound(flight[0].typ, flight[0].body)
		fin := cd.onInbound(flight[1].typ, flight[1].body)
		l.deliver(inboundMsg{typ: fin[0].typ, body: fin[0].body, sender: real})
		check(t, l)
	})
	t.Run("client", func(t *testing.T) {
		l, hello, finished := handFed(t)
		for _, s := range senders {
			l.deliver(inboundMsg{typ: protocol.MessageTypeServerHello, body: hello, sender: s})
		}
		l.deliver(inboundMsg{typ: protocol.MessageTypeServerFinished, body: finished, sender: real})
		check(t, l)
	})
}

func TestDatagramCloseSurvivesTheLossOfItsFirstCopy(t *testing.T) {
	client, server, epA, epB := dgramPair(t, 1, 0, 0, 0)
	defer func() { _ = epA.Close() }()
	defer func() { _ = epB.Close() }()

	lost := false
	memConn(epA).fault.setTap(func(data []byte) {
		if ft, err := protocol.PeekDatagramType(data); err == nil && ft == protocol.DatagramFrameClose && !lost {
			lost = true
			data[len(data)-1] ^= 1 // fails authentication, which the peer treats as loss
		}
	})
	_ = client.Close()

	done := make(chan error, 1)
	go func() { _, err := server.Recv(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Recv returned data, want the close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the peer never saw the close")
	}
}
