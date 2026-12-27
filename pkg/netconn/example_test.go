package netconn_test

import (
	"fmt"
	"io"
	"net/http"

	"github.com/sara-star-quant/quantum-go/pkg/netconn"
	"github.com/sara-star-quant/quantum-go/pkg/tunnel"
)

// An HTTP server and client over the tunnel. The URL says http: the tunnel encrypts.
func Example() {
	cfg := tunnel.DefaultTransportConfig()
	cfg.PSK, cfg.PSKIdentity = []byte("32 random bytes, shared securely"), []byte("client-1")

	ln, err := netconn.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		panic(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello over the tunnel")
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	client := &http.Client{Transport: &http.Transport{DialContext: netconn.Dialer(cfg)}}
	resp, err := client.Get("http://" + ln.Addr().String())
	if err != nil {
		panic(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(string(body))
	// Output: hello over the tunnel
}
