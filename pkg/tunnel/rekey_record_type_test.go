package tunnel_test

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

// The record type byte travels in the clear. A relay that turns a rekey record into a data record
// must not get the rekey payload handed to the application, in either direction.
func TestStreamRetypedRekeyRecordIsRefused(t *testing.T) {
	for _, dir := range []string{"request", "response"} {
		t.Run(dir, func(t *testing.T) {
			l, err := tunnel.ListenInsecure("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = l.Close() }()
			p, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = p.Close() }()

			var armClient, armServer atomic.Bool
			relay := func(dst, src net.Conn, arm *atomic.Bool) {
				b := make([]byte, 1<<16)
				for {
					n, err := src.Read(b)
					if n > 0 {
						if b[0] == 0x11 && arm.CompareAndSwap(true, false) {
							b[0] = 0x10
						}
						_, _ = dst.Write(b[:n])
					}
					if err != nil {
						return
					}
				}
			}
			go func() {
				c, err := p.Accept()
				if err != nil {
					return
				}
				s, err := net.Dial("tcp", l.Addr().String())
				if err != nil {
					return
				}
				go relay(s, c, &armClient)
				relay(c, s, &armServer)
			}()

			accepted := make(chan *tunnel.Tunnel, 1)
			go func() { s, _ := l.Accept(); accepted <- s }()
			client, err := tunnel.DialInsecure("tcp", p.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			server := <-accepted
			if server == nil {
				t.Fatal("no server tunnel")
			}

			receiver := server
			if dir == "request" {
				armClient.Store(true)
			} else {
				armServer.Store(true)
				receiver = client
				go func() { _, _ = server.Receive() }()
			}
			if err := client.SendRekey(); err != nil {
				t.Fatal(err)
			}

			type result struct {
				n   int
				err error
			}
			got := make(chan result, 1)
			go func() {
				b, err := receiver.Receive()
				got <- result{len(b), err}
			}()
			select {
			case r := <-got:
				if r.err == nil || r.n != 0 {
					t.Fatalf("Receive returned %d bytes and err %v for a retyped rekey record", r.n, r.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Receive did not return")
			}
			if armClient.Load() || armServer.Load() {
				t.Fatal("test assumption: the relay never saw a rekey record to retype")
			}
		})
	}
}
