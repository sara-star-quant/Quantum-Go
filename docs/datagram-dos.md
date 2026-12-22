# Datagram transport: DoS threat model and anti-amplification

This document covers the denial-of-service posture of the UDP/datagram transport
and the stateless return-routability cookie that hardens its handshake. For the
transport's wire format and handshake mechanics see
[datagram-transport.md](datagram-transport.md).

## Threat

UDP source addresses are trivially spoofable, so a connectionless handshake has
two classic abuse surfaces:

- **State / CPU exhaustion.** An attacker floods handshake initiations from forged
  sources. For each, a naive server allocates per-source reassembly buffers and
  runs an expensive CH-KEM `Encapsulate`, exhausting memory or CPU without ever
  completing a handshake.
- **Reflection / amplification.** Because the server's `ServerHello` (~1.6 KB) is
  larger than the triggering `ClientHello` fragment, a spoofed initiation makes the
  server reflect amplified traffic at a victim whose address the attacker forged.

The dominant exhaustion vector specifically is **reassembler occupancy**: the PQ
`ClientHello` spans multiple datagrams, so an attacker can send only the leading
fragment from each of many forged sources, filling the reassembler's global
source table and never completing a message. Any defense keyed on *completed*
handshakes (e.g. a half-open responder count) would never see this attack.

## Defense: load-gated stateless cookie

Before committing reassembly buffers or CH-KEM work for a source it does not
already track, the endpoint can demand a **return-routability cookie** the source
must echo. An off-path spoofer never receives the cookie (it goes to the forged
address), so it cannot proceed. This is the QUIC `RETRY` posture.

- **Stateless.** A cookie is `HMAC-SHA256(secret, addr || issue_time)` plus the
  8-byte issue time; the server keeps no per-source state to issue or verify one.
  The 32-byte secret is drawn from the CSPRNG per endpoint at startup. (See
  `pkg/tunnel/dgram_cookie.go`.)
- **Load-gated.** The gate is inactive under normal load, so honest handshakes add
  zero round trips. It engages only when the endpoint is under pressure, defined as
  either the in-progress reassembly source count **or** the global half-open count
  crossing the cookie-pressure water-mark (half of the half-open ceiling). The
  two signals are complementary: reassembler occupancy catches the
  partial-fragment flood, the half-open count catches a completed-ClientHello /
  CH-KEM flood.
- **Hard half-open ceiling.** The cookie demand is a soft throttle; behind it,
  `reserveSource` enforces a hard ceiling on concurrent half-open (un-established)
  responder sessions. Once `halfOpenTotal` reaches the ceiling, a `ClientHello` from
  a **new** source is dropped (an in-progress source already holding a slot is
  exempt, so retransmits still route). This bounds the goroutines and CH-KEM state a
  source past the cookie gate can pin. The ceiling **autoscales** with core count -
  `clamp(GOMAXPROCS * 256, 1024, 8192)` - so a busy multi-core server gets
  proportional headroom while a small host stays bounded; the reassembler's source
  cap and the cookie water-mark (ceiling/2) track it so the soft and hard signals
  stay proportional. `WithMaxHalfOpen(n)` pins a fixed ceiling for a known deployment.
- **Pre-reassembly.** The gate sits in `routeDatagram` *before* `reasm.Add`, so a
  rejected frame allocates no reassembly buffer and triggers no CH-KEM. Verifying a
  cookie (one HMAC over ~40 bytes) is far cheaper than the buffer it prevents.
- **Keyed on "known source", not `RecvIndex`.** The gate lets through only sources
  already tracked (an established session by connection index, or an in-progress
  responder by source address). Gating on tracked-ness rather than on
  `RecvIndex == 0` is what stops an attacker from dodging the gate by stamping a
  random nonzero `RecvIndex` on a spoofed bootstrap `ClientHello`.

## Anti-amplification

The `RETRY` carrying a cookie is `DatagramHeaderSize + cookieSize` = 14 + 40 = 54
bytes. The server sends it only:

- in response to a `ClientHello` first fragment (`FragOffset == 0`), and
- only when the `RETRY` is no larger than the triggering datagram
  (`len(request) >= len(retry)`).

The size check makes `RETRY` strictly de-amplifying even against a deliberately
tiny runt fragment: the response is never larger than the request, so `RETRY` can
never itself be used as a reflector. A valid cookie replayed from a spoofed
address also buys nothing: the resulting `ServerHello` goes to the bound address,
which the off-path attacker cannot receive.

Below the pressure threshold the responder sends its handshake flight to an unverified
source and retransmits it on a timer. Until an address completes the handshake, the
responder sends it at most three times the handshake bytes it received from that
address, the bound QUIC sets before address validation (RFC 9000 section 8.1).
A hello the initiator retransmits is new input and earns a new answer. The responder's own
timer cannot recover a lost `ClientFinished` beyond that bound. The initiator sends
`ClientFinished` again by itself four times on the handshake backoff while it
lingers. A responder that has completed ignores the copies. The ceiling counts wire
bytes, so with `WithHandshakePadding` each frame costs a full datagram and a padded
responder offers fewer retransmits.

## Tradeoffs and residual gaps

- **Endpoint-wide pressure.** A flood pushes the whole endpoint into
  cookie-required mode, so honest clients pay one extra round trip for the duration
  of the flood. Per-source pressure scoping is future work.
- **Cookie lifetime.** Cookies are valid for 10 seconds (`cookieLifetime`),
  bounding the replay window for a captured cookie from the same address.
- **Secret rotation is restart-only.** A process restart rotates the cookie secret
  and invalidates outstanding cookies, costing one extra `RETRY` round trip on the
  next attempt. Periodic in-process rotation (with a two-generation accept window
  so a rotation does not invalidate in-flight cookies) is future work.
- **Per-source pressure scoping** is a future refinement.
- **Address change under pressure.** A connection index skips the cookie gate only from the
  session's own address. After a NAT rebind, a rekey fragment from the new address waits
  until an authenticated data frame moves the session's address. A dialing session also takes
  its index from up to four other addresses seen during the handshake. Someone who reads the
  index can fill those four, which blocks a server replying from another address while the
  endpoint is under pressure.
- **Older initiators.** An initiator before this change does not resend
  `ClientFinished`. Against a responder with this change it recovers a lost
  `ClientFinished` less often. No wire format changed.

## Authenticated roaming

A datagram session is demultiplexed by its connection index, not its source
address, so it can survive a peer changing address (NAT rebind, network change).
The receive loop advances the session's send address (`peerAddr`) to a new source
only when a DATA frame from that source both authenticates (AEAD Open succeeds)
and is replay-fresh (passes the replay window's `Check`). See `routeDatagram` in
`pkg/tunnel/datagram.go`.

Gating the address update on the replay-window `Check` is what makes roaming safe:

- A captured frame replayed from an attacker-controlled address fails `Check`
  (the sequence is already recorded), so an off-path attacker cannot steer the
  session to an address it controls, even though it can copy ciphertext verbatim.
- A forged frame fails AEAD Open, so it never reaches the address update and never
  advances the replay window (the window is recorded only after authentication).
- Only the genuine peer, which holds the send key and produces fresh sequence
  numbers, can move the path.

`peerAddr` is an atomic pointer: the receive loop is the sole writer, while the
send and rekey goroutines read it lock-free, so roaming adds no contention to the
data send path. `DatagramConn.RemoteAddr` reflects the current address and so
follows the peer across a roam.

Residual: there is no explicit path-validation challenge before adopting a new
address (the authenticated-and-fresh test is the validation). An on-path attacker
who can both observe and inject within the live sequence window is out of scope,
as it is for the data plane generally.

## Tests

- `pkg/tunnel/dgram_cookie_test.go` - cookie issue/verify, expiry, address
  binding, tamper rejection, per-endpoint secret isolation.
- `pkg/tunnel/dgram_cookie_gate_test.go` - `knownSource`, global half-open
  accounting, pressure threshold, spoofed-source flood (zero sessions, zero
  reassembly sources, only de-amplifying RETRYs), runt-fragment no-RETRY floor,
  valid-cookie admission, RETRY delivery to the initiator.
- `pkg/tunnel/dgram_handshake_e2e_test.go` - full handshake completing through the
  cookie gate under forced pressure.
- `test/fuzz/datagram_fuzz_test.go` - `FuzzParseDatagramRetry`,
  `FuzzParseDatagramHandshake`.

## Per-address cap on half-open handshakes (optional)

The cookie proves that a source can receive at its address. It does not limit how many handshakes one real address may hold: a single host that passes the cookie gate can take one half-open slot per source port, and a host in an IPv6 /64 can use any address in its prefix, until the global ceiling is full and new peers are dropped. RFC 9147 section 5.1 says the same of the DTLS 1.3 cookie: it "does not provide any defense against DoS attacks mounted from valid IP addresses".

`WithMaxHalfOpenPerIP(n)` caps the half-open handshakes one address may hold. An IPv6 address counts per /64. The default is no cap, because users behind one NAT or a carrier-grade NAT share an address and would share the count. Set it once an internet-facing endpoint needs it. The cap counts concurrent half-open handshakes, not users, and a client that redials while its old handshake is still half open counts twice until that one times out. The range 16 to 64 is a judgement, not a measurement; a carrier-grade NAT during a reconnect storm can exceed it, so start high and lower it only if you see slot exhaustion. The cap applies only while handshakes are half open, so an established session does not count against it. The global ceiling and the cookie gate keep working as before.
