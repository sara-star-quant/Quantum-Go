package tunnel

import (
	"testing"

	"github.com/sara-star-quant/quantum-go/pkg/protocol"
)

// A HelloRetryRequest that changes nothing is not one the server sends, so the client drops it.
func TestHelloRetryRequestForTheOfferedSuiteIsRejected(t *testing.T) {
	client, _, _ := helloPair(t)
	hrr, err := client.codec.EncodeHelloRetryRequest(&protocol.HelloRetryRequest{
		Version: protocol.Current, KEMSuite: uint16(client.session.kemSuite.ID()),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.ProcessHelloRetryRequest(hrr); err == nil {
		t.Fatal("a HelloRetryRequest for the suite already offered was accepted")
	}
}

// After a HelloRetryRequest the retried hello has to use the suite the server asked for.
func TestRetriedClientHelloInAnotherSuiteIsRejected(t *testing.T) {
	_, server, hello := helloPair(t)
	server.hrrDone, server.hrrSuite = true, 2
	if err := server.ProcessClientHello(hello); err == nil {
		t.Fatal("a retried hello in a suite the server did not ask for was accepted")
	}
}
