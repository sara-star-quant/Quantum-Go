package tunnel_test

import (
	"testing"

	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

// A PSK that is the server's only authentication is required, with no further setting.
func TestPSKOnlyServerRefusesAClientWithoutOne(t *testing.T) {
	table := pskTable(map[string][]byte{"edge-a": pskOfByte(0x0A)})
	for name, set := range map[string]func(*tunnel.TransportConfig){
		"single key": func(c *tunnel.TransportConfig) { c.PSK, c.PSKIdentity = pskOfByte(0x0A), []byte("edge-a") },
		"lookup":     func(c *tunnel.TransportConfig) { c.PSKLookup = table },
	} {
		cfg := tunnel.DefaultTransportConfig()
		set(&cfg)
		if clientErr, accepted := runStaticAuthHandshake(t, cfg, pskClient("", nil)); clientErr == nil || accepted {
			t.Errorf("%s: a client without a PSK got in: %v accepted=%v", name, clientErr, accepted)
		}
		if clientErr, accepted := runStaticAuthHandshake(t, cfg, pskClient("edge-a", pskOfByte(0x0A))); clientErr != nil || !accepted {
			t.Errorf("%s: a client with the PSK was refused: %v accepted=%v", name, clientErr, accepted)
		}
	}
}
