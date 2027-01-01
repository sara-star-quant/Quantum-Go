module github.com/sara-star-quant/quantum-go/grpccreds

go 1.26.9

require (
	github.com/sara-star-quant/quantum-go v0.0.49-0.20270101205043-5a0431e9589e
	google.golang.org/grpc v1.86.0
)

require (
	github.com/cloudflare/circl v1.6.5 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260921155816-b14227669459 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

// The required commit is what a consumer builds against. This only affects work inside the repository.
replace github.com/sara-star-quant/quantum-go => ../
