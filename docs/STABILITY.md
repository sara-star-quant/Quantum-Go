# What you can rely on, and what may change

Pre-1.0 and unaudited. This page says which parts of Quantum-Go change only with a changelog entry, which are still moving, and which you should not depend on. It also lists the bounds the code enforces and what each error means. Every number below comes from the code at the time of writing; when a default changes, this page changes in the same commit.

## Packages

| Package | Status | Notes |
|---|---|---|
| `pkg/tunnel`: `DialWithConfig`, `DialInsecure`, `Listen`, `Listener`, `Tunnel` (`Send`, `Receive`, `ReceiveInto`, `Close`, `Peer`, `RemoteAddr`), `TransportConfig`, `Pool`, `DatagramEndpoint`, `DatagramConn` and their options, the error values | Settled | A change needs a changelog entry. While the version is 0.x, a breaking change also leads the changelog entry with an upgrade note. |
| `pkg/tunnel`: `Client`, `Server`, `NewServer` | Evolving | Handshakes over a connection the caller holds, since v0.0.49. |
| `pkg/tunnel`: observers (`Observer`, `RateLimitObserver`, `HandshakeLoadObserver`), `PeerInfo`, the rate-limit types | Evolving | Added recently and may gain fields or methods. |
| `pkg/chkem`: the suite registry (`RegisterSuite`, `Suite`), key pairs and pins | Evolving | Needed for custom suites; the interface may grow. |
| `pkg/tunnel`: `Handshake`, `InitiatorHandshake`, `ResponderHandshake`, `Session` internals, `Reassembler`, the replay windows, the limiters | Internal | Exported because Go packages need it, not because they are an API. They change without notice and are candidates to move under `internal/`. |
| `pkg/crypto`, `pkg/protocol` | Internal | Do not import them. The exceptions are the FIPS status functions described in [FIPS](FIPS.md). |
| `pkg/netconn` | Evolving | `net.Conn` and `net.Listener` over a stream tunnel, new in this cycle. |
| `grpccreds` (separate module) | Evolving | gRPC transport credentials, tagged as `grpccreds/vX.Y.Z`. |
| `pkg/metrics` | Optional | A separate layer; the Prometheus output names are settled, the Go API is evolving. |
| `cmd/quantum-tunnel` flags | Evolving | `forward` flags are new in v0.0.26. |

`pkg/tunnel` exports about 70 top-level symbols and most are internal. Shrinking that surface is part of the roadmap, and it will be a breaking change announced in the changelog.

## Bounds the code enforces

| Bound | Value | Where |
|---|---|---|
| Handshakes in flight per stream listener | 1,024; a connection beyond that is closed on arrival | `TransportConfig.MaxPendingHandshakes` |
| Handshake time | 30 s by default, for the responder, and for the initiator's connect plus handshake | `TransportConfig.HandshakeTimeout` |
| Read and write timeout | 30 s by default | `TransportConfig` |
| Record and handshake message size | 65,536 bytes (a UDP payload tops out at 65,507) | constants |
| Session id and PSK identity | at most 255 bytes each | wire spec |
| Replay window | 1,024 records, stream and datagram | constants |
| Rekey | per key, after 1 hour, 64 GiB or 2^28 packets, checked when traffic flows in either direction (an idle session does not rekey) | constants |
| Datagram size | 1,200 byte MTU, 14 byte header plus the AEAD tag per record | constants |
| Datagram handshake | messages up to 4,096 bytes; 4 concurrent reassemblies per source, 10 s timeout; retransmit from 500 ms up to 8 s, at most 8 retries | constants |
| Datagram half-open sessions | 256 per core, floor 1,024, ceiling 8,192 | `WithMaxHalfOpen` |
| Datagram idle timeout | 120 s | constants |
| Forward server | 1,024 connections, 256 per source address, 1,000 handshakes per second (burst 2,000), idle timeout 5 minutes, upstream dial 10 s, 60 KiB record | `forward` flags |

## Errors and what to do

Every error below is an exported value of `pkg/tunnel` that you can match with `errors.Is`. A malformed message or an exhausted nonce space has no exported value of its own there; treat any error not listed as fatal to the tunnel.

| Error | Meaning |
|---|---|
| `ErrAuthenticationFailed` | A record or Finished failed its AEAD or MAC check. |
| `ErrReplayDetected` | A record repeated or fell behind the replay window. |
| `ErrServerKeyMismatch`, `ErrStaticAuthRequired` | The pinned server key did not match, or static authentication was required and not offered. |
| `ErrUnsupportedVersion`, `ErrUnsupportedCipherSuite`, `ErrUnsupportedKEMSuite` | Negotiation found no common version or suite. |
| `ErrInvalidPSK`, `ErrPSKMisconfigured`, `ErrStaticAuthMisconfigured` | A configuration error caught before any packet is sent. |
| `ErrTunnelClosed` | The tunnel ended: locally or by the peer. From a stream `Receive` it means the peer called `Close` and every record it sent before that arrived, unless the error is also `ErrTruncated`. It does not mean the peer's message is complete. A peer on protocol 6.0 sends no authenticated close, so with one a cut stream looks the same. |
| `ErrTruncated` | A stream ended without the peer's authenticated close: cut, tampered with or abandoned. It also matches `ErrTunnelClosed` and `io.ErrUnexpectedEOF`, so check for it first. A connection reset comes back as the network error itself. |
| `ErrRekeyInProgress` | A rekey is already running. |
| `ErrMessageTooLarge`, `ErrInvalidState` | A message was oversized, or arrived out of sequence. |
| `ErrPoolClosed`, `ErrPoolTimeout`, `ErrPoolExhausted` | Pool conditions. |

Match timeouts with `net.Error.Timeout()`. A handshake failure has no single error value, and `ErrTimeout`, `ErrHandshakeFailed` and `ErrRekeyRequired` are exported but the library does not return them. A received record that fails a check closes the tunnel: `Receive` returns the cause once, then `ErrTunnelClosed` (in 0.0.37 and earlier it stayed open). Until the tests in [#238](https://github.com/sara-star-quant/Quantum-Go/issues/238) pin down which other errors leave a tunnel usable, treat any error from `Send` or `Receive` as the end of that tunnel: close it and dial again. That part is guidance, not a guarantee.

## Authentication default

The library requires authentication since v0.0.29. An endpoint needs a PSK or lookup, a static key (server) or a pinned server key (client), or an explicit `AllowUnauthenticated`; otherwise `DialWithConfig`, `Accept`, `NewDatagramEndpoint` and `NewPool` return `ErrAuthenticationRequired`. Both sides opt in to run unauthenticated, which an active attacker can sit in the middle of. `DialInsecure` and `ListenInsecure` exist for tests, demos and benchmarks.
