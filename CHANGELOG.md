# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased][]

## [0.0.49][] - 2027-01-02

**Theme:** gRPC services can run over the tunnel, and code that dials its own connections can too. Forward mode now has a Kubernetes sidecar example tested in a cluster. A blocked `Receive` also returns at once on `Close`. Nothing needs to change on upgrade. Wire protocol stays 6.3.

### Fixed

- `Close` on a stream tunnel wakes a `Receive` that has not reached the socket yet. Before, that call could stay blocked for up to 30 seconds while the closed socket waited for its peer.

### Added

- `tunnel.Client` and `tunnel.NewServer` run a handshake over a connection the caller already holds. The server applies the listener's rate limits, handshake cap and `Authorize` hook.
- The `grpccreds` module, `github.com/sara-star-quant/quantum-go/grpccreds`, gives gRPC transport credentials that run over the tunnel. It has its own `go.mod`, so the library takes on no gRPC dependency. It is tagged separately, starting at `grpccreds/v0.1.0`.

### Docs

- `examples/k8s` runs forward mode as a Kubernetes sidecar, and CI tests it in a `kind` cluster. `docs/usage/FORWARD.md` covers probes, key rotation and shutdown there.

## [0.0.48][] - 2027-01-01

**Theme:** Security release for datagram tunnels. Upgrade if a program can close a datagram session while it rekeys, which could crash the process. Servers that use X-Wing also do less work per handshake. Wire protocol stays 6.3.

### Security

- Closing a datagram session while `Rekey` was completing could clear the pending key pair during decapsulation and crash the process. Affects 0.0.37 to 0.0.47 (GHSA-8q22-jfwj-2922). On an older version, do not close a datagram session while a rekey may be running.

### Changed

- X-Wing decapsulation reuses the expanded private key instead of deriving it from the seed on every call.

### Docs

- `docs/formal/README.md` names protocol 6.3 and lists what the models leave out.

### CI

- CI fails when `go fix` has changes to make. The tree carries its current rewrites.
- A job that loses its runner reruns twice before it fails.

## [0.0.47][] - 2026-12-27

**Theme:** Datagram sessions now notice a peer that has gone. `pkg/netconn` also runs `net/http` and other stream code over a tunnel. Check the upgrade notes if a program sends datagrams for a long time or a server builds its key settings at run time. Wire protocol is 6.3 and works with every 6.x peer.

### Upgrade notes

- Between 6.3 peers a datagram session now closes when its peer stops answering, so a long-running sender must handle `ErrTunnelClosed` and dial again.
- A stream listener with an unusable PSK or static key setting now returns that error from the first `Accept` and stops. Fix the setting and listen again.

### Added

- Datagram PING and PONG frames. A side that sends data to a 6.3 peer and hears nothing back probes it. Only frames from the peer then keep the session alive.
- `AcceptRetryObserver` reports when a stream listener cannot accept for now. `quantum-tunnel forward` logs it. Before, a server out of file descriptors said nothing.
- `pkg/netconn` gives a stream tunnel the `net.Conn` and `net.Listener` interfaces, so `net/http`, database drivers and other stream code run over it unchanged.
- `Listener.Err` reports why a listener can accept no more. `Transport.SetWriteDeadline` sets the socket's write deadline.
- `quantum-tunnel keygen --psk FILE` writes a pre-shared key for forward mode, so setup needs no `openssl`.

### Fixed

- `Close` on a stream tunnel skips the close notice after a failed write, so it no longer waits on a peer that stopped reading.
- A stream listener with an unusable PSK or static key setting returns that error from `Accept` and `Err`. Before, it refused every client one by one.
- A failed rekey on a stream tunnel closes the socket, so a waiting `Receive` returns `ErrTruncated`. Before, it could wait for as long as the peer stayed quiet.

## [0.0.46][] - 2026-12-27

**Theme:** Security release for listeners and datagram tunnels. Upgrade any server that accepts stream tunnels: connections from a peer with no credentials could stop its listener until a restart. Wire protocol stays 6.2.

### Security

- A stream listener keeps accepting after a temporary error such as running out of file descriptors. Before, one such error stopped it for good. Affects 0.0.17 to 0.0.45 (GHSA-qr5f-hx2v-pjpf).
- Each end of a datagram session sends its connection index inside the encrypted Finished message. Between peers that both do, altered or copied handshake headers no longer redirect one direction of the session. Older 6.2 peers interoperate and keep the old rule.

### Fixed

- A datagram handshake completes when copies of a Hello name more sender indices than it records. Before, one end could be keyed and the other never.
- The forward server resets the upstream connection from the moment it dials it, so an early cut does not reach the upstream as an empty request.
- `scripts/release-verify.sh` checks the provenance bundle against every signed asset with cosign installed too, and its last line names what it did not check.

### Docs

- `docs/PROTOCOL.md` describes the connection index in the Finished message. It names what stays possible with a peer that sends none.
- The per-address handshake limit names its table of 4096 addresses and asks for a global limit beside it.

## [0.0.45][] - 2026-12-25

**Theme:** Reliability release for datagram tunnels and forward mode, with a signed license scan. Check the upgrade notes if a program reads forwarded TCP streams, scrapes the demo server's metrics or calls `Session.Rekey`. Wire protocol stays 6.2.

### Upgrade notes

- A forwarded TCP connection that is cut or refused now ends in a reset, not a normal close. An application that treated the close as the end of the data now gets an error.
- The demo server's `--obs-addr` now defaults to `localhost:9090`. Set `:9090` to reach it from another host.
- `Session.Rekey` is gone. A call on a live tunnel changed the keys of one end only and broke it. Tunnels rekey on their own.

### Fixed

- A datagram frame sent during a rekey carries the epoch of the key that sealed it.
- A datagram session drops the previous epoch key when its 30 second window ends.
- A datagram endpoint closes an inbound session that its full accept queue cannot hold and sends the peer a CLOSE. Before, the session stayed until the peer went quiet.
- A datagram responder that cannot answer a ClientHello drops it whole, so the next one from the client still completes.
- The handshake rejects a HelloRetryRequest for the suite the client already offered. It also rejects a retried ClientHello in a suite the server did not ask for.
- A datagram CLOSE that arrives before the client publishes its session now closes it. Before, the client dropped it and stayed connected.
- A datagram client records a server reply address before cookie pressure starts, so later pressure does not challenge it.
- A forwarded TCP connection cut by a reload, a lifetime limit or a shutdown now ends in a reset, so the application does not read a partial stream as complete.
- The forward client resets a connection it cannot carry (a failed tunnel dial or a full connection table), so the application does not read it as an empty answer.
- A datagram client no longer loses a CLOSE that arrives behind a full buffer of early data.
- An altered sender index on a datagram Finished message no longer leaves a connection that carries data one way only.
- A datagram `Close` sends its CLOSE three times, so one lost packet no longer leaves the peer holding the session.
- Forward mode passes a half-close on to a Unix socket, so a service there sees the end of the request.

### Added

- `RateLimit.HandshakeRateLimitPerIP` limits how many handshakes per second one address may start on a stream listener. It is off by default.

### Docs

- The security docs and API comments now say that zeroization is best effort: Go cannot overwrite cipher or private key objects.
- `docs/PROTOCOL.md` says how the datagram transport checks the sender index and when a session ends.
- `docs/usage/FORWARD.md` says that a cut Unix socket can read as a normal end.
- `docs/STABILITY.md` asks a breaking change to lead the changelog entry with an upgrade note.

### CI

- The release signs and attests `scancode.json`, and the release verifier checks it.
- The release workflow runs tests in a read-only job. The job that signs keeps no checkout credential and restores no build cache.
- The release workflow generates the SBOM in a read-only job.
- The release verifier requires the exact asset set, then checks attestations, signature bundles and provenance against the tag. It still accepts older releases that published neither signatures nor an SBOM.
- CI runs a pinned govulncheck outside the shared Go cache.

## [0.0.44][] - 2026-12-24

**Theme:** Security release that closes gaps in authentication, in stream record binding and in the datagram handshake. Check the upgrade notes if a server relies on a PSK alone or a datagram endpoint has no authentication of its own. Wire protocol 6.2 interoperates with 6.1 and 6.0.

### Upgrade notes

- A server whose only authentication is a PSK or a `PSKLookup` now refuses clients without one. To keep admitting them, set `AllowUnauthenticated` (`WithAllowUnauthenticated` for datagram). A server with a static key keeps admitting them.
- `DialDatagram` returns `ErrAuthenticationRequired` on an endpoint with no PSK, pinned server key or opt-out, as `DialWithConfig` does.
- A datagram endpoint with only a pinned server key takes no inbound handshake. `Accept` returns `ErrAuthenticationRequired`.

### Security

- Between 6.2 peers, a stream rekey record carries its type in the authenticated data, so a relay cannot turn it into application data. A connection with an older peer stays exposed (GHSA-5c28-34m4-9wm9).
- A datagram endpoint with only a pinned server key no longer accepts unauthenticated inbound sessions (GHSA-fwh8-chq8-7xpf).
- A datagram responder sends an address that has not completed the handshake at most three times the handshake bytes it received from it (GHSA-qmp7-qj8m-3jvm). An initiator resends its ClientFinished four times, so a lost one still recovers. An older initiator recovers it less often against an upgraded responder.
- A datagram connection index skips the cookie gate only for addresses the session knows. Bytes from another address earn no send budget.

### Fixed

- A datagram handshake completes when the first ClientHello arrives with an altered sender index.
- A datagram epoch advance zeroizes the master secret it replaces. A rekey derives the next secret under the session lock, so a close during a rekey cannot hand it zeroed bytes.
- A datagram responder sets the peer's index before the session becomes visible to the receive loop.
- `--idle-timeout` ignores a data record with no payload, so a peer cannot hold a `forward` slot by sending one every few seconds.
- `keygen --force` sets the mode of a replaced key file, so a new secret key never keeps the looser mode of the file it overwrites.

### Changed

- Update `golang.org/x/crypto` to 0.62 and `golang.org/x/net` to 0.65.

### CI

- Attest the container image with a build-provenance attestation, as the archives already are.

## [0.0.43][] - 2026-12-18

**Theme:** An application can bind its own authentication to the tunnel with a key exporter. A `forward` connection that closes while its peer may still send frees its slot at once. No wire change, no advisory, nothing to do on upgrade.

### Added

- `Session.ExportKeyingMaterial(label, context, n)` gives both peers the same bytes, in the style of RFC 5705. It works on stream and datagram sessions and stays fixed across rekeys, so it has no forward secrecy beyond the first session keys. Known-answer vectors are in `testdata/conformance/vectors.json`.

### Fixed

- `Close` frees a `Receive` blocked on the socket while it waits for the peer. A `forward` slot no longer stays held for up to 30 seconds.

### Changed

- Update OpenTelemetry to 1.48, `golang.org/x/crypto` to 0.61, `golang.org/x/net` to 0.64 and `golang.org/x/sys` to 0.51.

### Docs

- Describe the exporter in `docs/PROTOCOL.md` and register claim C-25 in `docs/technical/CLAIMS.md`.

## [0.0.42][] - 2026-12-10

**Theme:** `forward` no longer cuts off the end of a transfer when the receiver is slow to finish. Upgrade the server for downloads, the client for uploads. No wire change, no advisory.

### Upgrade notes

- A finished `forward` connection keeps its `--max-conns` and per-IP slot until the client closes. `--idle-timeout` and `--max-lifetime` bound it.

### Fixed

- Downloads: the server waits for the client to close, so a client more than 30 seconds late still gets all data.
- Uploads: the client waits for the server's rekey answer before closing. `--idle-timeout` bounds the wait.

### Docs

- Document where `Close` can still lose data: a rekey or ping the application starts, or a receiver more than 30 seconds behind.

## [0.0.41][] - 2026-12-08

**Theme:** Transfers no longer arrive short when a rekey lands near their end. Upgrade both ends. No wire change, no advisory.

### Upgrade notes

- `Close` can hold a socket open for up to 30 seconds. Tests that count sockets or goroutines after `Close` must wait.
- Log filters on `handshake refused` must also match `handshake not finished`.

### Fixed

- `Close` keeps the socket open while a rekey record or pong may still arrive, so the peer receives all data. Limits: 30 seconds, 128 sockets, per-IP slot held.
- `forward` logs `handshake not finished`, not `handshake refused`, for peers that leave before the handshake ends.

## [0.0.40][] - 2026-12-07

**Theme:** A stream receiver can now tell a finished stream from a cut one. Up to 0.0.39 the close notice carried no authentication, so a party on the path could end a stream early and have it pass as complete. Protocol 6.1 seals the close under the session key. Both ends must run 0.0.40 for that, while mixed versions keep working as before. Check the upgrade notes if you match `ErrTunnelClosed` or run a shell inside the container image.

### Upgrade notes

- `Receive` on a stream returns `ErrTruncated` when a 6.1 peer's stream ends without its authenticated close. It matches `ErrTunnelClosed`, so existing checks keep working; test for `ErrTruncated` first where a cut must not pass as an end.
- `Close` on a stream with a 6.1 peer waits up to 5 seconds to send the close record, where it waited 100 ms before. Only a peer that has stopped reading makes it wait.
- The container image has no shell and no package manager. A script that ran a shell inside it needs a debug container instead.

### Security

- Between 6.1 peers a cut or forged stream close reads as truncation. A clean end says the peer called `Close`, not that its message is complete.

### Fixed

- A handshake that the peer rejects, a wrong key for example, logs that rejection instead of `message too large`.
- The container image reports its release version. Earlier images reported `0.0.4`.

### Changed

- The container image builds `FROM scratch` with the binary and the license files only.

### Added

- Protocol 6.1: a stream ends with a close record sealed under the session key. `docs/PROTOCOL.md` specifies it and the conformance vectors include it.

### Docs

- The pilot guide installs the binary under the name its commands use. It points at the release binary while the container image refuses anonymous pulls. It labels the throughput figure as the library's.

## [0.0.39][] - 2026-12-02

**Theme:** A stream receiver now requires every record in turn. Up to 0.0.38 it accepted a deleted or reordered record as long as the sequence numbers stayed inside the replay window, which a party that relays the connection could use against stream integrity (GHSA-5w2q-7gcg-c7xp). The 0.0.38 notes said no advisory applied. That was wrong. The correction is below. A tunnel now ends at the first record that is not the next one. The flaw exposes no key or plaintext, and the datagram transport does not have it.

### Upgrade notes

- A stream receiver ends the tunnel at the first record that is not the next one in turn. Affected: a peer that skips or repeats sequence numbers. This library's own sender never does, so there is nothing to do.

### Security

- GHSA-5w2q-7gcg-c7xp: up to 0.0.38 a stream receiver accepted deleted and reordered records, as long as their numbers stayed inside the 1,024-record replay window. Fixed in 0.0.39. A cut after the last records still goes undetected, so frame a message that must arrive whole with an authenticated end marker.

### Fixed

- A local `Close` that races a receive no longer counts as a protocol error and returns `ErrTunnelClosed`.

### Docs

- `Receive` and `docs/STABILITY.md` say that a cut stream and a finished one look the same, because the close notice carries no authentication. An authenticated close is on the roadmap.
- Release plans from before 0.0.38 moved from `docs/ROADMAP.md` to `docs/ROADMAP_HISTORY.md`. The README performance table lists the rows a reader needs. `docs/PERFORMANCE.md` keeps the rest.

## [0.0.38][] - 2026-12-01

**Correction (added with 0.0.39):** the Theme below says no advisory applies. GHSA-5w2q-7gcg-c7xp affects this release and every earlier one, and 0.0.39 fixes it.

**Theme:** A flow that goes one way now rotates its keys. Until now the initiator counted only its own sends, so a server that streamed to a client kept one key past the byte, record and time limits and stopped sending at 2^28 records. This release fixes both transports. A stream also closes on the first record it refuses. `quantum-tunnel forward` resets the app's connection when a tunnel is cut short. The docs now say that against a quantum computer only ML-KEM protects. No advisory applies: nothing in this range is a remote crash or a key exposure. Two behaviors change, listed first.

### Upgrade notes

- `quantum-tunnel forward` resets the app's TCP connection when the tunnel ends before the far side's EOF frame. Affected: apps that took a clean close as the end of a message. They now see a connection reset on a cut stream and should treat it as an error.
- A stream tunnel closes on the first received record that fails a check (authentication, replay, format, rekey or a peer alert other than close notify). `Receive` returns the cause once, then `ErrTunnelClosed`. Affected: code that kept reading after such an error; dial again instead. A read timeout between records does not close the tunnel. A timeout partway through a record loses the position in the stream, so dial again.

### Fixed

- Up to 0.0.37 a stream tunnel stayed open after a refused record and delivered the records that followed, although the threat model said it ended. It counted no forgeries.
- Up to 0.0.37 a one-way stream flow never rekeyed. Only the initiator starts a rekey, and it checked only what it had sent, so a server that sends while the client reads kept one key past the byte, record and time limits. At 2^28 records `Send` failed. The initiator now also counts received traffic against the peer's key and starts the rekey from `Receive`, in its own goroutine. Both ends must keep calling `Receive`, as in any stream with rekeys. The datagram transport had the same gap, see the next entry.
- Up to 0.0.37, once a stream session had sent 64 GiB or 2^28 records in total, every later `Send` found a rekey due, so the initiator kept rekeying for the rest of the session. Both limits now count per key. `Stats` still reports session totals.
- Up to 0.0.37 a one-way datagram flow never rekeyed either, and the sender stopped at 2^28 datagrams. The initiator now checks the epoch every 1,024 received datagrams. It starts the rekey in the background.
- A datagram numbered just before a rekey switched epochs could fail with a nonce-exhaustion error although its key had sealed almost nothing. It is now sealed, or lost like any datagram that crosses the switch.
- A stream initiator that had just finished a rekey could start a second one at once, because the old receive key's traffic still counted until the first new-key record arrived.
- A stream rekey record takes its sequence number under the write lock. A large concurrent `SendBatch` could overtake it and push it out of the peer's replay window.

### Docs

- The README, `pkg/tunnel/doc.go`, `SECURITY.md`, the architecture and comparison pages and the CLI help say that against a quantum computer only ML-KEM protects. X25519 covers a classical flaw in ML-KEM, not a quantum one. The README opening says a peer proves its identity only through a pre-shared key or a pinned server key.
- The roadmap and threat model scope the quantum protection claim to ML-KEM. The docs give tunnel throughput in Gbps.
- Corrections for docs that disagreed with the code. `docs/usage/FORWARD.md` says a cut stream shows up as an error.

### CI

- GitHub Actions pins move to sbom-action 0.24.4, CodeQL 4.39.5 and cosign-installer 4.1.4.
- Release notes link every repository path to the release tag (`scripts/release-notes.py`), so the page shows the files as the release shipped them; the newest section is rendered in CI and fails on a relative link.

## [0.0.37][] - 2026-11-26

**Theme:** The datagram handshake and rekey state machines were read twice by independent reviewers before this release, and the last five releases got a security review. Everything they confirmed is fixed here, each with a test that failed first. No advisory applies: nothing in this range is a remote crash or a key exposure. Three behaviors change, listed first.

### Upgrade notes

- The datagram forgery limit follows the session's AEAD: 2^36 failed authentications with ChaCha20-Poly1305 and 2^52 with AES-GCM. 0.0.36 used 2^36 for both. Affected: AES-GCM datagram sessions, which now tolerate more forgeries before closing; nothing to do.
- The datagram handshake replays its cached flight only for a byte-identical repeat of the last message. Genuine retransmits are byte-identical, so recovery from a lost flight is unchanged; a same-type message with other bytes is dropped.
- `Session.PrepareRekeyResponse` returns `ErrRekeyInProgress` when a rekey is already pending instead of replacing the pending keys. The transport never made the second call; code that called it twice before activation gets the error.

### Security hardening

- `scripts/release-verify.sh` no longer runs the downloaded binary after a check failed, and runs only the binary named for the platform. It used to run whatever matched `quantum-tunnel*` even after the checksum or attestation failed, so verifying a tampered release executed the tampered binary.
- The reassembler throttles the forced sweep it runs when the source table is full, to once per fortieth of its timeout. A spoofed-source flood that held the table full made every further handshake frame pay for a full scan under the lock.
- A forged rekey message that reaches the forgery limit releases the connection on both sides; a waiting initiator `Rekey` returns `ErrTunnelClosed` at once.
- `--assurance-log` ends up mode 0600 even when the file existed with looser permissions, and refuses a symlink or a directory as the path. The client record takes its authentication flags from the config that dialed the connection, so a reload mid-connection can no longer make it claim or erase authentication.
- `WithMaxHalfOpenPerIP(n)` caps the half-open handshakes one address may hold (IPv6 per /64). The cookie proves an address but does not limit how many handshakes it holds. Off by default, because users behind one NAT share an address; see docs/datagram-dos.md.

### Fixed

- A datagram rekey recovers after every response of an earlier attempt was lost. The initiator resends the same init for as long as it has no answer in that epoch; before, the pair could not rekey again until the session ended. The unanswered init and its secret key stay for up to ten minutes, and are zeroized on success, at expiry and at teardown.
- A datagram initiator restarts its retransmit schedule when the first HelloRetryRequest arrives; before, a retried ClientHello after a lossy start gave up sooner than the schedule promises.
- `DatagramConn.Recv` after a close or an endpoint shutdown hands over the buffered payloads in order and then returns the close error every time; before, it chose between a payload and the close at random.
- `PrepareRekeyResponse` and `ProcessRekeyResponse` scrub the secrets they derived on every error path.

### Docs

- Every statement that the hybrid stays secure if either component holds says it is argued, not proven (code comments, CLI text, PROTOCOL.md, MATHEMATICAL_FOUNDATION.md). X-Wing is called an Internet-Draft, not a standard, and the design notes say the default stays CH-KEM-v1.
- docs/technical/THREAT_MODEL.md covers T12 to T15 and V17 to V27, with one table of every threat before and after mitigation; docs/datagram-dos.md explains the per-address cap and how to size it.

### CI

- The coverage-floors job downloads its two coverage profiles by name instead of matching `coverage*`, so a future artifact with that prefix cannot replace a real profile.

## [0.0.36][] - 2026-11-25

**Theme:** A security fix for the datagram transport, plus the rest of what the second pre-release review found. A malformed first ClientHello could hold a responder's half-open slot and keep a goroutine spinning at full CPU (GHSA-qqwq-hqjh-4hgf, versions 0.0.17 to 0.0.35); upgrade if you run the datagram transport. Two behaviors change, listed first. Nothing changes on the wire.

### Upgrade notes

- A stream rekey that fails after it began now closes the session. Affected: code that kept using a transport after `SendRekey` or `Receive` returned a rekey error. Before, the session stayed marked as rekeying for good: every later `SendRekey` returned `ErrRekeyInProgress` and the responder ignored later requests. The request or response can already be on the wire, so the rekey cannot be resumed. Fix: treat the error as fatal and reconnect.
- A datagram session closes after 2^36 datagrams fail authentication, counted across all epochs. Affected: none in practice, since reaching it takes tens of billions of forged datagrams; a flooded session now ends and the peer starts a new handshake.

### Security

- A malformed first ClientHello no longer holds a datagram responder's half-open slot or keeps a goroutine spinning (GHSA-qqwq-hqjh-4hgf). Affected: the datagram transport, responder side, 0.0.17 to 0.0.35. Fixed in 0.0.36. Impact: remote denial of service, no key or data exposure. Workaround: none in the library; rate-limit UDP per source or use the stream transport. The stream transport is not affected.

### Fixed

- A datagram responder frees only the half-open slot and source mapping its own session holds. A late or repeated cleanup after the same address redialed released the newer responder's slot, so the half-open count drifted and a retransmitted ClientHello could start a second responder.
- A datagram responder replays its cached rekey response only for a byte-identical retransmit of the init it answered. A small forged init that named the right epoch used to make it resend the full response (about 1.7 KB) to its own peer. Datagram sessions since 0.0.17; the target is the session peer, not a third party.
- Forged rekey control messages count toward the datagram forgery limit, and reaching the limit releases the connection, so a blocked reader wakes and the registry slot goes.

### Added

- Tests that pin the decoder length checks, the key derivation length limit and ML-KEM rejection of a change to any single ciphertext byte, and a test that fails if a cap or the datagram size lets one AES-GCM key exceed the TLS 1.3 confidentiality target of 2^-60 (derivation in docs/PROTOCOL.md section 8.1).
- Claims C-21 and C-22 in the claims register, for the forgery limit and the usage limits.

### Docs

- docs/PROTOCOL.md no longer calls X-Wing standardized or its implementation certified, states that the either-component security claim is argued and not proven, and records that the Finished check on the static pinned key is observable to a client that built the ciphertext.
- Comments in the key derivation code no longer overstate or misdescribe it.

### CI and dependencies

- golang.org/x/net 0.63.0, setup-go 7.1.0, the codeql-action pins; scorecard-action stays at v2.5.0 because the v2.6.0 container image cannot be pulled (ossf/scorecard-action#1752).

## [0.0.35][] - 2026-11-19

**Theme:** Stream session fixes, found by writing the session's invariants as tests first. A forged stream record no longer makes the genuine records after it look like replays, a session that closes during a rekey stays closed and drops the rekey's key material, and a failed handshake leaves no keyed session behind. Two exported calls behave differently, listed first below. Nothing changes on the wire and no advisory applies: the worst cases were a stalled connection and a closed session that kept live send keys, and none is a remote crash or a key exposure.

### Upgrade notes

- `InitiateRekey`, and `Transport.SendRekey` through it, now returns `ErrInvalidState` on a responder session instead of marking a rekey in progress. Affected: code that started a rekey from the server side, which stalled before. Fix: start it on the initiator; `CheckAndRekey` already does.
- `InitiatorHandshake` and `ResponderHandshake` now close the session when they return an error. Affected: code that reused a session after a failed handshake. Fix: create a new session for the next attempt.

### Fixed

- A session that closes during a rekey stays closed, and `Close` drops the key material a half-finished rekey holds. A late `ActivateRekeySend` or `ActivatePendingKeys` used to move a closed session back to Established with a send cipher, and `Close` left the pending ciphers, the pending master secret and the pending key pair in memory.
- `InitiateRekey` on a responder session returns `ErrInvalidState` and changes nothing. Only the initiator starts a stream rekey; a responder that did would wait for a response nobody sends and ignore the initiator's own request.
- Receiving a record while `Session.Rekey` swaps the replay window is no longer a data race: the stream receive path reads the window under the same lock as the receive cipher.
- A failed handshake closes its session. `InitiatorHandshake` and `ResponderHandshake` now close the session on any error, which marks it Closed and drops the keys it derived, so an error no longer sits beside a session that reads as established.
- A forged stream record no longer uses up a sequence number. The stream replay window now records a number only after the record authenticates, as the datagram path already did, so a forged record can no longer make the genuine record that follows look like a replay or too old.
- The datagram reassembler sweeps for expired fragments at most once per quarter of its timeout, whether a fragment arrives or the cookie gate reads the source count, instead of on every fragment, so a fragment flood no longer rescans every buffer per packet and stale state no longer holds cookie pressure up for longer than that quarter.

### Added

- Independent test vectors (Project Wycheproof, Apache-2.0, vendored with their license, a source commit and a SHA-256 per file) for ML-KEM-1024, X25519, AES-256-GCM and ChaCha20-Poly1305, run through this library's wrappers on the standard build, and on the FIPS build for everything it supports (it refuses ChaCha20-Poly1305, and the test asserts that refusal). No wrapper changed.
- Binding tests for the CH-KEM-v1 key: changing either public key, either ciphertext, the version or the role must change the key, with the component secrets held equal. The combination moved into one helper with no change in behavior.
- A claims register, `docs/technical/CLAIMS.md`, with a CI check (`scripts/check-claims.py`): each security claim has one status and named evidence, and a document cannot cite a claim the register lacks.
- A weekly mutation report workflow for `pkg/protocol` and `pkg/crypto`. It reports and does not gate.
- Tests for rate-limit enforcement, an I/O fault at every step of the stream handshake, the rekey lifecycle, the datagram pre-authentication guards, the self-test paths, the FIPS cipher-suite refusal, the peer identity of a pinned-server handshake and the datagram roaming limit (a held-back fresh frame moves the session's send address until the peer's next frame, now pinned by a test). The coverage floors rise to 90 in total, 89 for `pkg/crypto`, 89 for `pkg/chkem`, 96 for `pkg/protocol` and 89 for `pkg/tunnel`.

### Docs

- The security claims in the README, SECURITY.md, the formal-verification page, the math document, COMPARISON and RELATED_WORK now match their evidence. ProVerif results read "verified in the model". Section 7 of `docs/math/MATHEMATICAL_FOUNDATION.md` is a proof sketch with a status note: its bound supports "secure if both hold" and not "either", and the assumption for the X25519 leg is undecided. The unsourced audit claim for circl is gone, and the Go standard library row cites the Trail of Bits audit of May 2025.

## [0.0.34][] - 2026-11-18

**Theme:** Datagram correctness, with the evidence to check it. A datagram handshake that needs a HelloRetryRequest no longer fails when the network duplicates or reorders its fragments: on v0.0.33, 9 of 24 seeds failed on a link that only duplicated datagrams and 6 of 24 on one that only reordered them, and none do now. A closed datagram session now drops its keys, and an operator can watch pin mismatch, downgrade and stream replay as local events. Nothing breaks: the wire format and the existing API are unchanged, and everything else is an addition.

### Fixed

- **Datagram handshake with a HelloRetryRequest** (v0.0.15 to v0.0.33; fixed in v0.0.34): a late duplicate or reordered fragment of the first ClientHello blocked the retried ClientHello, and the handshake failed closed after about two seconds. The reassembler now keys its buffers by declared size too, and its memory bounds are unchanged. Counts per profile and the steps to reproduce them are in docs/technical/FAULT_MODEL.md.
- **A closed datagram session kept its keys:** `Close` dropped the stream ciphers but left both datagram epoch ciphers referenced until garbage collection, so a closed session could still seal and open frames. `Close` now drops them, seal and rekey on a closed session return `ErrInvalidState`, and open returns `ErrTunnelClosed`. Go cannot scrub AEAD objects, so this releases references and does not zero memory.

### Added

- **Local security events:** a `tunnel.SecurityObserver` extension and a `security_events_total{class,confidence}` metric for pin mismatch, downgrade and stream replay. High and medium need authenticated evidence, so downgrade and replay report low, and an attacker on the path can cause every class on purpose. Nothing goes to the peer. See docs/usage/SECURITY_EVENTS.md.
- **docs/technical/FAULT_MODEL.md:** the datagram test network, what each seeded test checks and how to reproduce a failing seed. New tests run the datagram data plane over 48 seeds, the cookie and retry-request handshakes over lossy links, and the retry-request handshake over 24 seeds for each fault alone, and pin the replay window's cheap pre-check to its authoritative check.

### Docs

- **SECURITY.md:** only the latest release receives security fixes, and reports go through GitHub private reporting.

## [0.0.33][] - 2026-11-16

**Theme:** Security patch. Upgrade if you run a listener or connect to servers you do not control: a malformed ClientHello or ServerHello could end the process in v0.0.15 to v0.0.32. This release changes nothing else.

### Security
- **A malformed ClientHello or ServerHello could end the process** (v0.0.15 to v0.0.32; fixed in v0.0.33): a hello whose session-ID length ran past the message made the decoder panic. Both decoders now refuse it. Advisory: GHSA-h9r7-h7g2-22rj.

## [0.0.32][] - 2026-11-16

**Theme:** Operate it. Upgrade note first: a `forward` server now cuts open connections whose key you removed or replaced when you send SIGHUP, so a revoked key stops working at the reload; `--keep-sessions-on-reload` keeps the old behavior. The rest gives an operator and a first user what they need to run a link unattended: a listener can refuse an authenticated peer by policy, each finished connection can leave a record of what protected it, the build's cryptography exports as a CycloneDX bill of materials, and a one-page guide takes a pilot from download to a working tunnel.

### Upgrade notes
- **`forward` server: SIGHUP now cuts open connections whose key is gone.** Affects operators who reload the server's key table while clients are connected. A connection whose identity you removed, or whose key you replaced, ends at the reload (v0.0.26 to v0.0.31 kept it open). Connections on keys you left in place are untouched. To keep the old behavior for routine rotation, start the server with `--keep-sessions-on-reload`.

### Security
- **Revoked keys stop working at reload:** the `forward` server tracks open connections by identity and key and cuts the ones the new key table no longer backs; `--max-session-lifetime` closes any connection after a fixed time as a backstop. `PeerInfo.KeyID` and `tunnel.PSKFingerprint` give a server an 8-byte fingerprint of the key a peer proved, so it can find such sessions; keep it out of logs. Connection log lines now carry the identity.
- **`TransportConfig.Authorize`:** a stream listener can refuse an authenticated peer by policy before `Accept` returns the tunnel. A refusal sends the same handshake-failure alert as a failed handshake and surfaces as `ErrPeerNotAuthorized`; the hook is bounded in time (`AuthorizeTimeout`, 5 seconds by default) and in concurrent calls, and a panic or timeout refuses the peer. It is not a revocation mechanism by itself: see `docs/usage/CONFIGURATION.md`. Datagram endpoints do not call it yet.

### Docs
- **A one-page guide to trying forward mode** (`docs/usage/PILOT.md`): who it fits, what to expect, install and verify, the two commands, what to watch, rotate and revoke, roll back, known limits. A pilot feedback form on GitHub collects time to first byte, blockers and gaps.

### Operations
- **Assurance record and crypto bill of materials:** `forward --assurance-log FILE` writes one JSON line per finished connection (KEM suite, authentication, FIPS build mode, version; no address, identity only with `--assurance-identity`), and `quantum-tunnel inventory --format cyclonedx` prints a CycloneDX 1.6 cryptography bill of materials for the build. Neither claims certification.
- **Line-count check covers the roadmap:** `scripts/loc.sh --check` now fails when the core size quoted in `docs/ROADMAP.md` drifts more than 5 percent, as it already did for the README. Both now say about 9,000 lines; the roadmap had said 8,685 while the core measured 9,023.
- **Release gate and verifier:** `docs/RELEASING.md` writes down the checks a tag needs, and `scripts/release-verify.sh vX.Y.Z` downloads a published release and checks every asset against the checksums, the attestation identity per archive, the SBOM, the Go proxy answer and the binary's own report of the tag and commit.

### Evidence
- **X-Wing draft vectors:** a test pins the three test vectors of draft-connolly-cfrg-xwing-kem revision 11 (seed, encapsulation seed, shared secret) through the wrapper, next to the existing digest check.

## [0.0.31][] - 2026-11-14

**Theme:** Failure paths and evidence. A datagram session no longer sends after `Close`: before, `Send` and `SendBatch` on a closed session sealed and transmitted a frame and returned nil. The rest is evidence a reviewer or a pilot can check: fuzzing of the stream receive loop, framing and key parsers, and failure tests for `forward` (resets, an upstream that closes early, a slow reader, SIGHUP through the built binary). No upgrade action is needed; code that ignored the error from `Send` after `Close` now gets `ErrTunnelClosed`.

### Changed
- **Stricter linting and a pull request template:** `golangci-lint` now also runs `errorlint`, `nilerr`, `durationcheck`, `bodyclose`, `unconvert`, `misspell` and `usestdlibvars` (`.golangci.yml`). Error comparisons in the transport now use `errors.Is`; behaviour is unchanged. Pull requests get a checklist for tests, sign-off and changelog.

### Fixed
- **Datagram `Send` and `SendBatch` after `Close`:** they sealed and transmitted a datagram on a closed session and returned nil. They now return `ErrTunnelClosed`. New tests pin the close race on both transports and the forwarder's rekey after the peer's EOF.

### Evidence
- **Disclosure and review hygiene:** `SECURITY.md` now offers GitHub private vulnerability reporting next to the email address, the entries for 0.0.26 to 0.0.28 name their advisories (GHSA-9r43-mjfv-v586, GHSA-h8r6-xr2r-x997, GHSA-rcr6-xvv7-46fh), and pull requests get a checklist.
- **Forwarder failure tests:** an upstream that closes during an upload, a client that resets mid-transfer, a slow reader and a SIGHUP key reload through the built binary now have tests, each followed by a goroutine-leak check that is itself tested.
- **Receive-loop fuzzing:** `FuzzTransportReceive` feeds arbitrary bytes to an established stream transport, so every message handler (data, ping, pong, close, rekey, alert, unknown) is fuzzed after the handshake.
- **Fuzz inventory:** two new targets cover the stream framing reader and the static key and pin parsers, and `docs/compliance/AUDIT_READINESS.md` lists every fuzzed surface and the three that are not.

## [0.0.30][] - 2026-11-13

**Theme:** Operations and evidence. `quantum-tunnel forward` now serves loopback metrics and health endpoints and drains open connections on shutdown, which a pilot needs to run it unattended. The evidence behind the protocol grows: ProVerif models for the rekey ratchet and the datagram cookie, differential and weekly fuzzing for ML-KEM-1024, and a related-work review that lists what is still unproven. Builds with `-tags fips` can run ML-KEM-1024 inside Go's FIPS 140-3 module at 1.1 to 1.5x the handshake CPU. One API removal, below.

### Upgrade notes
- **`crypto.MLKEMEncapsulateWithSeed` is removed.** Affects code that imported it. Nothing in the library called it outside tests; code that used it for known-answer tests needs its own seeded encapsulation (circl's `mlkem1024` has one).

### Operations
- **Operations for `forward`:** `--metrics-addr` serves `/metrics`, `/healthz` and `/readyz` on loopback (a wildcard bind is refused), reporting counts and durations only. SIGTERM and Ctrl-C now drain: the forwarder stops accepting, reports not ready, and lets open connections finish for `--drain-timeout` (default 30 s) before cutting them; a second signal cuts at once. Before this a shutdown cut every connection.
- **Docker Compose demo of forward mode** (`examples/forward-demo`): a post-quantum tunnel in front of a plain HTTP service in one command, with a probe that shows plain HTTP at the tunnel port is refused. CI runs it end to end.

### Security
- **Datagram handshake padding is random** instead of zero bytes (`WithHandshakePadding`, off by default), so the padded tail does not show as a run of zeros next to the key-shaped payload. The padding is still unauthenticated, outside the transcript and ignored by the receiver; the docs now say so.

### FIPS and performance
- **Builds with `-tags fips` take ML-KEM-1024 from Go's `crypto/mlkem`**, which runs inside Go's FIPS 140-3 module when built with `GOFIPS140`. Default builds keep cloudflare/circl: a whole handshake costs 1.1 to 1.5x more CPU in the FIPS module (`GOFIPS140=v1.26.0`, the faster of the two bundled snapshots) on every platform measured ([numbers](docs/PERFORMANCE.md#kem-backend-circl-and-the-standard-library)). No byte on the wire changes: the conformance vectors match on both backends, and a test cross-checks them. In FIPS builds encapsulation coins come from the standard library's DRBG instead of the library's entropy source. The self-test now compares a public-key digest for its fixed seed, and CI runs the Go FIPS module tests. X-Wing still uses circl.

### Assurance
- **Formal models of the rekey ratchet:** ProVerif proves that, against an observer who does not alter messages, epoch-0 data stays secret after an epoch-1 master leaks and epoch-2 data stays secret because a rekey mixes a fresh KEM secret, and that against an active attacker with no key material an accepted rekey was offered by the peer (agreement, not exactly-once). Three planted-flaw twins fail as they should. A fourth model records a real limitation: an attacker who already holds the current epoch master can hijack the next rekey, so recovering from a compromise needs a new handshake. The replay window is not proven symbolically (ProVerif cannot express an atomic once-only check); the README says so.
- **Formal model of the datagram cookie:** ProVerif proves that an off-path attacker who spoofs a victim's address cannot make the server allocate handshake state for it, because the cookie reaches only the address's owner. Two planted-flaw twins (a cookie that does not bind the address, a server that never verifies the MAC) fail as they should. The result is not injective (a cookie the owner sent in the clear can be replayed until it expires), an on-path attacker is out of scope by design, and the timestamp and lifetime are not modelled.
- **Differential fuzzing of ML-KEM-1024:** a fuzz target compares the standard library, circl and the library wrapper on fuzzed seeds and coins (same public key, same secret, same implicit rejection of a tampered ciphertext, same verdict on a mutated public key). A new weekly `Fuzz` workflow runs every fuzz target, with a short run on pull requests that change one; before this, CI ran only the seed corpora.
- **Related-work review** (`docs/technical/RELATED_WORK.md`): compares the protocol with the closest published analyses (PQ-WireGuard and its hybrid, X-Wing, KEM binding, KEMTLS, RFC 10024, a 2026 ML-KEM side-channel attack), says how much of each paper was read, and lists what is still unproven: no computational proof of the default combiner, an unchecked binding analysis, and the chosen-ciphertext exposure of long-lived decapsulation keys.

## [0.0.29][] - 2026-11-13

**Theme:** Two breaking changes before any freeze. Authentication is now required: an endpoint needs a PSK, a pinned or static key, or an explicit `AllowUnauthenticated`, so the open default is gone. The ClientHello parser is strict, and the spec says how a future field is added. Read the migration notes before you upgrade.

### Changed
- **BREAKING: authentication is required.** `Dial`, `Accept`, `NewDatagramEndpoint` and `NewPool` return `ErrAuthenticationRequired` unless the endpoint carries a PSK or PSK lookup, a static key (server) or a pinned server key (client), or sets `AllowUnauthenticated` (`WithAllowUnauthenticated()` for datagrams). Both sides must opt in to run without authentication, which leaves the tunnel open to an active man in the middle. `tunnel.Dial` is now `tunnel.DialInsecure`, and `tunnel.ListenInsecure` is the matching listener for tests, demos and benchmarks. Migration: set `PSK` and `PSKIdentity` on `TransportConfig` and use `DialWithConfig`, or switch to the `Insecure` helpers to keep today's behavior.
- **BREAKING (wire parser): ClientHello parses strictly.** A hello with a missing flag, an empty `kem_suites` list, a flag other than 0 or 1, or trailing bytes at the implemented minor version fails with the generic alert. A higher minor may append fields, which a receiver skips; the rule is in `docs/PROTOCOL.md` section 5.1. Every protocol 6.x release already sent both flags, so released clients keep working.
- **`forward` warns at startup** when a `--upstream unix:/path` socket does not exist yet, instead of failing every connection silently.
- **Protocol specification, second pass**: the HelloRetryRequest transcript formula, the static-key role byte, the key and pin file formats, the alert layout and codes, the Finished key direction, the optional flag bytes of the ClientHello and the X-Wing encapsulation seed order are now written down, each checked against the code and a client written from the spec.

## [0.0.28][] - 2026-11-12

**Theme:** A security patch for connection pools. A `Pool` now applies its pinned server key, PSK and KEM suite allowlist; before, it connected without them. Upgrade if you use a `Pool` with a pin or a PSK. The release also adds a KEM suite allowlist, Unix sockets for `forward`, an `inventory` command, peer identity on the server session, reproducible binaries and a signed SBOM.

### Fixed
- **Pool ignored its security settings** (v0.0.12 and later): a `Pool` built its connections without the PSK, pinned server key or KEM suite allowlist in its transport config, so a pool that pinned a server key did not verify it, and a pool with a PSK could not reach a server that required one. Pools now authenticate exactly like `Dial` and bound the handshake with `HandshakeTimeout`. Advisory: GHSA-rcr6-xvv7-46fh.
- **Release binaries recorded `vcs.modified=true`**: the release job added untracked files, which Go stamps as a dirty tree. Builds now leave VCS state out and carry the commit through the build flags.
- **Library version string**: `pkg/version.String()` returned the stale constant `v0.0.14` for every build, and `make build` without `VERSION` stamped `0.0.4`. The library now reads the version the Go toolchain recorded, `make` defaults to the nearest git tag, and the CLI always reports a leading `v`. The `Major`, `Minor` and `Patch` constants are deprecated.
- **`forward --server-key` and `--pin` now load the files `keygen` writes** (v0.0.26 and v0.0.27): the forwarder read them as raw bytes while `keygen` writes base64, so every real key file was refused and server pinning through forward mode did not work. Both flags share keygen's loaders now, and a test pins with real keygen output for both suites.

### Added
- **`quantum-tunnel inventory`**: prints one JSON document describing the build, for audit and procurement evidence: version, build time and commit, Go version, platform, protocol version, KEM and cipher suites, FIPS build mode, whether Go's FIPS mode is on, the self-test result and the module dependencies. It holds no keys or addresses and describes Quantum-Go itself, not the network around it.
- **Unix sockets for `forward`**: `--listen unix:/path` on the client and `--upstream unix:/path` on the server, so file permissions guard the plain hop instead of a loopback port. The listener binds private in a staging directory (mode 0600, or 0660 with `--socket-mode`), replaces a socket left by a crash only when connecting to it is refused, and refuses a live socket, a regular file and a directory another user owns or others can write to. Not available on Windows.
- **KEM suite allowlist**: `TransportConfig.AllowedKEMSuites`, `WithAllowedKEMSuites` and `forward --allow-suite` let an endpoint restrict the suites it offers and accepts, so an operator can require ML-KEM-1024 and refuse the smaller X-Wing suite. A server steers the client to an allowed suite, a list that allows none fails in `Dial`, `NewDatagramEndpoint`, the new `TransportConfig.Validate` and a listener's first `Accept`, and a pinned key keeps its own suite.
- **Peer identity on the server session**: `Tunnel.Peer()` and `DatagramConn.Peer()` return `PeerInfo{Identity, Suite, RemoteAddr}`, and `Session.PeerIdentity()` returns the PSK identity the peer proved it holds. The server records it only after the peer's Finished verifies, so a peer that failed authentication never appears. It is nil on a client and when no PSK identity was proven. The proof is possession of the key `PSKLookup` returns for that name, so give every identity its own key; the forwarder now refuses a clients file where two identities share one.

### Changed
- **Reproducible release binaries**: builds use `-trimpath`, cgo off, a 12-character commit hash and the commit time as the build time, so two builds of one commit match byte for byte across directories, time zones and build caches on all five targets (checked in CI by `scripts/repro-check.sh`, one host and one Go version). The `build_time` a binary reports is now the commit time, or `unknown` outside a git checkout.
- **Release SBOM**: each release ships a signed SPDX SBOM, and the release notes name the Go version to reproduce with.

## [0.0.27][] - 2026-11-12

**Theme:** A security patch for the `forward` server in v0.0.26. Upgrade if you run it. It also corrects gaps in the protocol specification and adds a formal model of suite negotiation.

### Fixed
- **`forward` server availability** (v0.0.26 only): the server could stop accepting connections after repeated failed handshakes. Fixed in v0.0.27. Advisory: GHSA-h8r6-xr2r-x997.

### Added
- **ProVerif model of suite negotiation** (`chkem_negotiation.pv`) with a planted-flaw twin: agreement on the offered list, no downgrade to the weak suite and no acceptance after a forged HelloRetryRequest.

### Changed
- **Conformance vectors**: `auth_folds` now carries `psk_fold_master_secret`, the first input of the PSK fold, which the vector previously left out. The vector digest changes. The wire format does not change.
- **Protocol specification**: the single-input KDF form, the key-schedule layout, the exact hello and Finished encodings, the PSK identity position and fold order, the X-Wing byte layouts and the transcript framing are now written down. The forward mode frame types have their own section in the forward docs.

## [0.0.26][] - 2026-11-12

**Theme:** `quantum-tunnel forward` arrives: it puts the post-quantum tunnel in front of any TCP service with no code change, with mandatory authentication, key reload on SIGHUP, rate limits and an optional X-Wing suite. The release also fixes a socket and connection-slot leak after a peer closes gracefully, adds handshake load metrics, and removes the unused session resumption API.

### Added
- **Rate limits on the `forward` server**: `--max-conns-per-ip` (default 256) and `--handshake-rate` (default 1000 per second) bound what an unauthenticated peer can spend, using the library's existing limiter. A PSK made of one repeated byte is now refused.
- **`forward --suite x-wing`**: the client offers the X-Wing suite first without any Go config, and the server follows. PERFORMANCE.md now lists the measured sizes and KEM timings for both suites and corrects the earlier claim that X-Wing halves the handshake (it cuts the key share and ciphertext by about a quarter).
- **Key reload for `forward`**: SIGHUP re-reads the PSK, clients and pin files. New connections use the new keys, open connections keep theirs, and a bad file keeps the current keys. A server that gets both `--psk-file` and `--clients-file` now merges them (the `--psk-file` identity used to be ignored when a clients file was present) and refuses an identity that appears in both.
- **`quantum-tunnel forward`**: protects any TCP service, HTTP, gRPC and database traffic included, without code changes. One side runs next to the service and one next to its users, and each TCP connection gets its own post-quantum tunnel; half-close is preserved by an in-band EOF frame, so there is no wire change. Both sides require authentication (a PSK, optionally per client and with a pinned server key), the server forwards only to one fixed upstream, and it caps connections, idle time and the upstream dial. TCP only. See `docs/usage/FORWARD.md`.
- **Handshake load metrics**: the stream listener now reports its handshake slots in use and shed connections through the optional `tunnel.HandshakeLoadObserver`. `metrics.RateLimitObserver` implements it and the Prometheus exporter publishes `pending_handshakes` (gauge) and `handshakes_shed_total` (counter), so a `MaxPendingHandshakes` flood is visible instead of silent.

### Changed
- **`DialWithConfig` honors `HandshakeTimeout`**: the initiator now bounds the TCP connect and the handshake with it (30 seconds by default), where it used to wait without limit on a peer that never answered.

### Fixed
- **Close after the peer closed**: when a peer closed gracefully, the receiving side marked its tunnel closed on the peer's close notice, and a later `Close` returned early. The socket then stayed open until garbage collection, the session keys stayed un-zeroized, and a `MaxConnectionsPerIP` slot never freed, so an address could eventually lock itself out. `Close` now always releases the connection. Advisory: GHSA-9r43-mjfv-v586.

### Removed
- **Session resumption API** (breaking, experimental): `TicketManager`, `NewTicketManager`, `SessionTicket`, `Session.ExportTicket`, `Session.Resume`, `Handshake.SetTicket`, `Handshake.SetTicketManager`, `InitiatorResumptionHandshake`, `ResponderResumptionHandshake`, `crypto.DeriveResumptionSecret` and `ErrInvalidTicket` / `ErrExpiredTicket`. Nothing in `Dial`, `Listen` or the datagram transport used them, a resumed handshake still did a full key exchange, and tickets were not bound to the issuing server. The wire format is unchanged: the ClientHello `SessionID` field stays and goes out empty, and the ServerHello keeps carrying the server's session id. Closes [#146](https://github.com/sara-star-quant/Quantum-Go/issues/146).

## [0.0.25][] - 2026-11-11

**Theme:** The release pipeline catches up. Each release now ships its signed SLSA provenance as a file, so Scorecard's Signed-Releases check and `gh attestation verify` both find it, and the GitHub Actions in every workflow move to current majors that run on Node 24. There is no library, CLI or wire change in this release; it exists to prove the new pipeline on a real tag.

### Added
- **`provenance.intoto.jsonl` release asset**: the Sigstore bundle holding the signed SLSA provenance statement for the archives and the checksums file. The release notes now show the `gh attestation verify` command. A missing bundle warns instead of failing the release.

### Changed
- **GitHub Actions**: 15 actions move to current majors, each pinned by commit and checked against its tag, which takes `softprops/action-gh-release` (v3.0.4) off Node 20 and clears the deprecation warning on the release run. The Alpine digest in the image base is refreshed. The release workflow quotes its output redirections.

## [0.0.24][] - 2026-11-11

**Theme:** Datagram loss you can see, and measurements you can reproduce. A burst from a batched receive used to overflow a 64-entry inbox and then the default socket buffer, losing 5 to 7 percent of datagrams at 1 to 4 Gbps between two cloud hosts. The inbox is now 256 entries, `ListenDatagram` asks for a 4 MiB receive buffer, and a new counter shows any drop that remains. The bench gains parallel flows and a datagram mode, and one script runs the whole matrix on AWS or Google Cloud and tears it down. There is no wire change. `golang.org/x/crypto` moves to v0.59.0 to clear an advisory against a package we never import.

### Added
- **`scripts/cloud-bench.sh`**: launches two small VMs on AWS or Google Cloud, runs the stream and datagram matrix against plain TCP, prints a table and deletes everything, in about ten minutes. It never creates a project or links billing, opens SSH to your own address only, tags every resource, and the VMs shut themselves down after 90 minutes. Usage is in `docs/usage/CLOUD_BENCH.md`.
- **Bench modes**: `bench --serve` and `--connect` gain `--flows N` (parallel connections in one shared window) and `--datagram` with `--batch`, `--offload` and `--rate Mbps`, reporting loss from sequence numbers. Receivers keep draining after their window and end on their own if the peer goes quiet. Flags that only apply with `--serve` or `--connect` now fail instead of being ignored.
- **`Session.Stats().InboxDropped`**: counts authenticated datagrams dropped because a session inbox was full, a subset of `PacketsRecv`. `metrics.Collector.RecordInboxDropped(n)` and the `datagram_inbox_dropped_total` series carry it; you feed them from your own polling of the session stats. Other drops (replays, bad tags, early data) are not counted yet.
- **`WithDatagramRecvBuffer(n)`**: asks the kernel for an `n`-byte receive buffer on a socket passed to `NewDatagramEndpoint`, which is otherwise left alone.
- **Weekly grouped Dependabot updates** for Go modules, GitHub Actions and Docker, and `scripts/loc.sh --check`, which fails CI when the README's line count drifts more than 5%.

### Changed
- **Datagram inbox and receive buffer**: the per-session inbox grows from 64 to 256 datagrams and a responder allocates it only after the handshake completes. `ListenDatagram` requests a 4 MiB socket receive buffer, which Linux clamps to `net.core.rmem_max`; raise that limit to at least 4 MiB for rates above a few hundred Mbps (see `docs/datagram-transport.md`). A two-host cloud run lost 5 to 7 percent at 1 to 4 Gbps before and under 0.01 percent after on an 8 vCPU receiver.
- **Dependencies**: `golang.org/x/crypto` v0.59.0 and `golang.org/x/sys` v0.50.0 clear GO-2026-5932, which concerns the unmaintained `openpgp` package we never import. `circl` v1.6.5 carries input-validation fixes in packages we do not use, with no change to the ML-KEM or X-Wing code we do. OpenTelemetry v1.47.0 adds the `otel/log` module (Apache-2.0, in the third-party notices). The `go` directive stays at 1.26.9.
- **Cloud numbers and their limits**: `docs/PERFORMANCE.md` and the README lead with cloud measurements. One tunnel flow runs out of CPU at 10 to 14 Gbps on a 20 Gbps link while four flows fill it. A 2 vCPU AWS receiver loses 0.2 to 0.5 percent of datagrams at 4 Gbps because it runs out of CPU first, and 1400-byte records reach the CPU limit much earlier than 8 KB ones.
- **`v0.0.22` retracted**: the tag was never released (no archives, signatures or attestation), so `go.mod` now carries a `retract` for it, and the changelog lists it as tag only.
- **Design and license documents corrected**: author lists and titles in `docs/DESIGN_INFLUENCES.md` now match their sources, and `docs/compliance/LICENSE_AUDIT.md` is re-verified across every tag. It records that the copyright holder in `NOTICE` changed from an individual to the company at v0.0.17, and that the container image carries GPL components from its Alpine base (tracked in #205).
- **CI**: the Linux and FIPS race suites run in parallel with their coverage jobs (those two jobs finish 31 and 45 percent sooner), docs-only changes skip the heavy jobs while static analysis always runs, superseded pull request runs cancel, pushes to main always finish, the ScanCode install is hash-locked, and a single `CI result` check stands for the workflow. The slowest handshake tests run in parallel.

## [0.0.23][] - 2026-11-10

**Theme:** Allocation-free data paths and cleaner measurements. Stream records are sealed and opened without extra buffers, which cut CPU per GiB by more than half at 60 KB records on a laptop, and every send path, plus receive into a reused buffer, now allocates nothing per record in steady state. Two public interfaces change, and the throughput figures in the docs were re-measured after a network filter turned out to be distorting the laptop numbers. There is no wire change. The v0.0.22 tag exists but its release run failed before publishing, so this release carries everything v0.0.22 was meant to ship.

### Added
- **`ReceiveInto(dst)`**: appends a record's plaintext to the caller's buffer, so a loop that reuses one buffer receives without allocating once the buffer is large enough. `Receive` is unchanged.
- **`scripts/docker-bench.sh`**: runs the throughput bench between two containers on a bridge network, a closer stand-in for two hosts than loopback, and prints the tunnel against plain TCP with the spread between runs.

### Changed
- **Stream records seal and open without extra buffers**: each record is sealed straight into a pooled frame, the sequence number in the frame header doubles as the AEAD additional data, the nonce uses memory that is already on the heap, and `SendBatch` reuses its working lists. A 60 KB record allocates 65 KB instead of 197 KB, and the frame is byte-identical to the old one. On a quiet laptop that is 72% more throughput and 54% less CPU per GiB at 60 KB records, and 52% more throughput at 16 KB and 8 KB. On the Linux and macOS CI runners, 16 KB and 60 KB records gained 35% to 76%; Windows at 60 KB read about 6% lower in two runs and the cause is not found.
- **Breaking, `Observer.OnEncrypt` and `OnDecrypt`**: they now take the length, the duration and the error after the record finishes, instead of returning a context and a closure, so an attached observer no longer allocates per record. Per-record trace spans are gone; each one was a root span started from a background context.
- **Breaking, `Session.DatagramSealTo` and `DatagramOpenTo`**: they take a nonce scratch parameter, and `nil` allocates one. The datagram connection passes its own, so datagram send and batch send allocate nothing.
- **Throughput figures re-measured**: the docs and README quote numbers from a quiet machine with network-filtering software (a VPN client, antivirus or endpoint-security agent) turned off. With it running, every socket call paid a tax that roughly halved large-record throughput and cut 8 KB records to a third, so earlier laptop figures understated the tunnel. The README headline moves from 690 MB/s to about 2.5 GB/s at 60 KB records on a laptop.

### Fixed
- **Release gate timeout**: `make test` ran with a 120 second limit and the tunnel package outgrew it on a runner, which stopped the v0.0.22 release; the limit is now 600 seconds.
- **Receive allocation tests**: they now tolerate background goroutines instead of failing on a stray allocation count.

### Notes
- A receive-side read-ahead was tried and left out: in container-bridge tests it gained 29% for batched small records and cost plain 2 KB sends 15%. The measurements are in `docs/PERFORMANCE.md`.

## [0.0.22][] - 2026-11-09 (tag only)

**Theme:** Tagged but never released. The `v0.0.22` tag exists and the Go module proxy serves it, but its release run stopped at the `make test` gate (a 120 second limit the tunnel package had outgrown on a runner), so there is no GitHub release, no archives, no signatures and no attestation. Its changes ship in 0.0.23 and are listed there. Use v0.0.23 or later; from v0.0.24 the version is retracted in `go.mod`, so `go list -m -u` warns anyone still on it.

## [0.0.21][] - 2026-11-09

**Theme:** Stream batching and throughput tooling. A burst of small stream records can go out in one call, the throughput benchmark now compares against plain TCP and runs across two hosts, and the library's sentinel errors can finally be matched from outside the module. There is no wire change.

### Added
- **`Tunnel.SendBatch`**: seals a burst of stream records under one lock and writes them together. Small records go out in one vectored write and bulky ones one at a time, so a batch always stays contiguous and in order; the cut-over is per platform (no limit on macOS, 4 KB average record size on Windows, 2 KB elsewhere). On the bench workflow's runners a batch of 8 is 2 to 3x faster for 256 B records on macOS, Windows and x86-64 Linux and about 1.0x for bulky records.
- **Exported sentinel errors**: `pkg/tunnel` and `pkg/chkem` export the errors they return (`ErrServerKeyMismatch`, `ErrUnsupportedKEMSuite`, `ErrPoolClosed`, `ErrInvalidPublicKey` and others), so callers outside the module can match them with `errors.Is`.
- **Throughput bench flags**: `--chunk` sets the record size, `--baseline` runs plain TCP with the same records and reports the tunnel's share and CPU cost, and `--serve` and `--connect` (with `--plain` for a bare TCP reference) run the test across two hosts.
- **Docs**: a throughput table by record size with a 10 GiB run, cross-platform batching numbers from the bench workflow, a refreshed threat model (T9 to T11) and audit readiness for protocol 6.0, and the KEM suite options in the configuration guide.

### Changed
- **Bench output**: throughput is decimal MB/s (it printed MiB/s under an MB/s label), receive timing starts at the first byte, sizes accept the `KiB` forms and `TB` and reject unknown units, and `--cipher chacha20` exits with an error instead of running AES-GCM under another label.

### Fixed
- **Tests under load**: the datagram tamper test responder gets a retry budget that survives a stalled runner, a data race on the datagram test fault model is gone, a pool lifecycle assertion no longer races the pool's own bookkeeping, and allocation-count tests are no longer thrown off by background goroutines.
- **Untracked test files**: a `.gitignore` rule that also matched the `cmd/quantum-tunnel` directory kept new files there, and one existing test file, out of git; it now matches only the root binary.

## [0.0.20][] - 2026-11-08

**Theme:** Extensible suites. Code outside the module can now register a KEM suite and a client can choose which suite it offers first. A shared conformance battery and benchmark set hold every suite to the same bar, and a review of the new registry closed a FIPS gating gap before it could be reached. There is no wire change.

### Added
- **`chkem.RegisterSuite`**: external KEM suites register at ids from `0x8000`, at most 16. Built-ins stay first and preferred, and FIPS mode drops suites that are not FIPS approved. `NewSuiteKeyPair`, `NewSuitePublicKey`, `NewSuiteCiphertext` and `KeyPair.Handle` let an external suite build its values.
- **`suitetest.Run` and `suitetest.Bench`**: a conformance battery (sizes, round trip, tampering, wrong key, cross-suite and nil inputs, seed determinism) and keygen, encapsulate and decapsulate benchmarks with wire sizes, runnable against any suite.
- **`TransportConfig.KEMSuite` and datagram `WithKEMSuite`**: a client chooses the suite it offers first, default CH-KEM-v1. An id the peer would not offer fails with `ErrUnsupportedKEMSuite`. Pool connections still start on the default suite.
- **Tests**: the 60-case handshake matrix runs every built-in suite the registry offers.

### Fixed
- **FIPS gating on the first-flight suite**: a responder resolved the client's suite without the FIPS filter, so a registered suite that is not FIPS approved would have been accepted. It now resolves only suites it would offer.
- **Flaky tests under load**: data races on the datagram fault model, a pool lifecycle assertion that raced the pool's own bookkeeping, and allocation counts polluted by background goroutines.

### Changed
- **ProVerif image**: the formal verification base image is pinned by digest.

## [0.0.19][] - 2026-11-05

**Theme:** Test depth and two concurrency fixes. A push to exercise the code no test reached (handshake error paths, the connection pool, stream and datagram fault injection, rekey under loss, entropy and self-test failure) found three bugs in the connection pool and a record-ordering race in the stream transport during a rekey, all fixed here. There is no wire change.

### Fixed
- **Stream records could reorder across a rekey**: `Send` sealed a record and wrote it under separate locks, so with concurrent senders an old-key record could reach the wire after a new-key one and fail to open at a peer that had already switched keys. Sealing and writing now happen under one lock.
- **Pool grew past `MaxConns` under concurrency**: the limit was checked before dialing with the lock released, so concurrent callers all dialed. A slot is now reserved before the dial.
- **Pool waiter starved after an unhealthy close**: a caller queued behind a connection closed as unhealthy waited until its timeout although a slot had freed. It is now woken and dials a replacement.
- **Pool gauges drifted**: `Stats` reports total, idle and in-use connections from the pool's own lists instead of incremental counters.

### Added
- **Tests**: handshake error paths and tampering through real sockets, a 60-case handshake matrix over key suite, authentication and transport, stream fault injection, datagram rekey under loss, rollover, replay and the old-epoch window, pool lifecycle and concurrency, entropy and self-test failure, and microbenchmarks with allocation assertions for the documented zero-allocation send.
- **`scripts/loc.sh`**: counts library lines of code (core 8,364 at this release).
- **FIPS coverage**: CI uploads the `-tags fips` coverage profile to Codecov under the `fips` flag.

## [0.0.18][] - 2026-10-31

**Theme:** Correctness and discoverability. This release fixes a data race on the datagram session pointer and two health checks that never checked anything, makes concurrent sends safe and the stream accept limit configurable, and makes the package pages on pkg.go.dev readable: one clear synopsis per package, runnable examples, a corrected Quick Start and a sourced comparison guide. There is no wire change.

### Added
- **`TransportConfig.MaxPendingHandshakes`**: the number of stream connections a `Listener` holds mid-handshake or waiting for `Accept` at once is configurable (default 1024, as before). Connections beyond it are closed on arrival.
- **Runnable examples and package documentation**: `go doc` and pkg.go.dev now show one clear synopsis for each package (several packages previously concatenated per-file comments, so `pkg/tunnel` was described as "datagram.go is the connectionless UDP/datagram transport endpoint"), and runnable `Example` functions for the stream tunnel, `SendBatch` and `chkem`.
- **`docs/COMPARISON.md`**: Quantum-Go next to WireGuard, Rosenpass, NordVPN and Mullvad, IKEv2 with RFC 9370 and hybrid TLS, with a source for every claim about another project, a section on where Quantum-Go is behind, and guidance on when to choose what. Measured performance moved to `docs/PERFORMANCE.md` and the README is a short front page.
- **More fuzz targets and a stress check for tests**: fuzzing for the fragment reassembler, the endpoint's whole datagram receive path and the HelloRetryRequest, Finished, rekey and data-header decoders, and a CI job that re-runs added or edited tests shuffled, under CPU load, with the race detector and the `fips` tag.

### Fixed
- **`MemoryCheck` and `ConnectivityCheck` health checks now check something**: both were placeholders that always returned nil, so a readiness endpoint using them reported healthy even with the heap over its limit or the peer unreachable. `MemoryCheck` now fails when the heap in use exceeds the threshold, and `ConnectivityCheck` fails when a TCP connection cannot be opened within the timeout.
- **Data race on the datagram session pointer**: the handshake goroutine published an established session while the receive loop read it, with no synchronization. The race window was the moment a responder completed the handshake while data for it was arriving; it is now an atomic pointer, and a regression test fails under the race detector without the fix.

### Changed
- **`DatagramConn.Send` and `SendBatch` are safe for concurrent use**: calls are serialized with a lock instead of requiring a single caller, so concurrent misuse can no longer corrupt the shared frame buffer.
- **Resumption documentation corrected**: the ticket API is described as an experimental low-level building block. `Dial`, `Listen` and the datagram transport do not issue or use tickets, and a resumed handshake still performs the key exchange.

## [0.0.17][] - 2026-10-31

**Theme:** Speed and server robustness. Protocol 6.0 merges the server's two handshake messages so a client is keyed after one round trip on both transports, the datagram transport gains batched sends with UDP segmentation offload, and several server-side stalls and blocking paths are removed. Protocol 6.0 is wire-incompatible with 5.x peers, which reject the mismatch cleanly at the handshake. Releases are now signed with cosign and carry a build-provenance attestation.

### Added
- **Per-client PSKs and `RequirePSK`**: a server can hold one pre-shared key per client identity (`TransportConfig.PSKLookup`, datagram `WithPSKLookup`) and admit only clients that hold one (`RequirePSK`, `WithRequirePSK`). A missing or unknown identity is not refused early: the server folds a random key, so the handshake fails at the Finished check exactly like a wrong key, and a prober cannot tell the two apart. Symmetric only, no wire change. `RequirePSK` without a key or lookup fails closed with `ErrPSKMisconfigured`.
- **`DatagramConn.SendBatch` and UDP segmentation offload**: sends several datagrams at once. With `WithDatagramOffload()` on Linux, runs of equal-size datagrams go out in a single syscall using `UDP_SEGMENT`, and the receive side coalesces them with `UDP_GRO`. Sizes, sequence numbers and the wire format are unchanged. A kernel or NIC that refuses segmentation falls back to plain sends with no loss. Measured single-flow goodput on Linux CI runners: 701 MB/s on x86-64 and 528 MB/s on arm64, against 196 and 304 MB/s for one `Send` per datagram.
- **Signed, attested releases**: the release workflow signs every archive and the checksum file with cosign (`.sigstore.json` bundles), attaches a GitHub build-provenance attestation, and runs a ScanCode license scan whose result ships with the release. Archives and the container image now include `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES.md`. Pull requests are checked for DCO sign-off.
- **Benchmarks workflow** (`bench.yml`): runs handshake CPU, handshake latency over a simulated link, single-flow datagram goodput and a same-source redial soak on Linux x86-64, Linux arm64, macOS and Windows, and uploads the results.

### Fixed
- **Datagram data that beats ClientFinished is kept, not dropped**: with the one-round-trip handshake the initiator sends data right after ClientFinished, so a reordered or lost ClientFinished let data reach a responder that was not keyed yet. The responder now holds up to 4 such datagrams per handshake and replays them once ClientFinished keys it. Targeted loss tests cover a lost ClientFinished, ServerFinished, and ServerHello end to end.
- **ClientFinished and other handshake records go out in one write**: the length prefix and body shared two writes, so they could land in two TCP segments.
- **Datagram rekey now also fires on epoch age**: the datagram path rekeyed on packet count only, so a slow long-lived session never renewed its keys. The initiator now also rekeys once the current epoch is a session lifetime old (3600 s), matching the stream path.
- **Reordered datagram server flight no longer costs a retransmit timer**: ServerHello and ServerFinished travel as one flight, so a network that delivered them swapped dropped the ServerFinished and the client waited out the 500 ms retransmit timer. The initiator now holds one early ServerFinished and applies it when the ServerHello completes.
- **Same-source redial stall**: a client that redialed from the same address right after establishing could have its next ClientHello routed to the previous responder session and discarded, costing a full retransmit timeout. The responder now re-dispatches such a hello, and a late byte-identical duplicate of a finished handshake's ClientHello is dropped instead of building a throwaway responder.
- **Pre-authentication reassembly memory**: the per-message coverage tracker is a bitset instead of a byte per message byte, about 8 times smaller on that part.

### Changed
- **One-round-trip handshake (protocol 6.0, wire-incompatible)**: ServerHello and ServerFinished now travel as one server flight, so the initiator is keyed after a single round trip instead of two. `server_verify_data` covers the transcript through ServerHello and `client_verify_data` covers through ServerFinished. The responder is keyed on verifying ClientFinished. On the datagram transport the initiator now lingers to replay a lost ClientFinished, and the responder no longer lingers. A datagram data packet that arrives before the responder has processed ClientFinished is dropped like any other lost datagram. The ClientHello SessionID field is capped at 255 bytes (its one-byte wire length previously truncated larger values silently).
- **Stream `Listener.Accept` runs handshakes concurrently**: each accepted connection handshakes in its own goroutine, so one stalled peer no longer blocks the others for up to the 30 s handshake timeout. In-flight connections are capped at 1,024 and extra connections are closed on arrival. Rate-limit and handshake errors are still returned from `Accept`, now in the order connections finish.
- **Responder skips the unused ephemeral keypair**: saves about 100 µs of CPU per handshake and removes pre-authentication work.
- **Dependencies and toolchain**: `golang.org/x/crypto` 0.58.0, `golang.org/x/net` 0.62.0 and `golang.org/x/sys` 0.49.0, and the `go` directive is 1.26.9, which carries the standard library fixes for the advisories reported against 1.26.0. Workflow actions and container base images are pinned by digest and workflow tokens default to read-only.
- **Documentation**: the README is a short front page; measured performance moves to `docs/PERFORMANCE.md`, scope to `docs/SCOPE.md`, and the liability text to `docs/compliance/COMPLIANCE_NOTICE.md`.

## 0.0.16 - 2026-06-20

**Theme:** Assurance and verification. This release adds the evidence that turns a working library into an auditable one: a written wire-protocol specification, published cross-implementation conformance vectors, machine-checked formal security proofs, and an audit-readiness package. There is no wire or default-behavior change; the only new library API is seed-injected encapsulation for deterministic test vectors.

### Added
- **Wire protocol specification** (`docs/PROTOCOL.md`): a descriptive interop profile of the handshake, KEM-suite negotiation (CH-KEM-v1 and X-Wing with their combiner constructions), HelloRetryRequest and the RFC 8446 4.4.1 synthetic-hash transcript, the key schedule and Finished MAC, the authentication folds, the AEAD record layer, rekey, and the datagram transport, with normative references. An independent implementation can interoperate from it.
- **Published conformance test vectors** (`testdata/conformance/`): machine-checkable known-answer vectors for the KEM suites, the combiner, the key schedule, the wire encoding, and the record layer, reproducible from the spec plus FIPS 203 / RFC 7748 / FIPS 202 / the X-Wing draft. Adds `crypto.MLKEMEncapsulateWithSeed` and exports `crypto.XWingEncapsulateWithSeed` for deterministic encapsulation; both are additive and leave the handshake unchanged.
- **Machine-checked formal verification** (`docs/formal/`): ProVerif symbolic proofs of session-key secrecy, the hybrid "secure if either leg holds" guarantee, forward secrecy, and injective server authentication, with planted-flaw negative tests for non-vacuity and a path-filtered CI gate that never blocks ordinary commits.
- **Audit-readiness package** (`docs/compliance/AUDIT_READINESS.md`): audit scope, a cryptographic inventory, a claims-to-evidence map, the supply-chain posture, known limitations, and one-command reproduction. Adds a `govulncheck` CI job (supply-chain scan, currently reporting no known vulnerabilities).

## 0.0.15 - 2026-06-20

**Theme:** Crypto-agility and X-Wing. The hardcoded CH-KEM becomes a negotiated, pluggable KEM suite, and the standardized X-Wing KEM (ML-KEM-768 + X25519) lands as a second, interop-friendly suite. Peers negotiate the suite on the wire with a HelloRetryRequest fallback and a downgrade-safe synthetic-hash transcript, and the wire length-prefixes the now suite-sized KEM material (protocol 5.0). The default handshake stays on CH-KEM-v1 and is byte-identical, so the change is opt-in.

### Added
- **KEM-suite abstraction (foundation for crypto-agility)**: `pkg/chkem` now exposes a `Suite` interface, a `SuiteID` wire identifier, and a registry, with the existing CH-KEM (ML-KEM-1024 + X25519 + SHAKE-256) registered as `SuiteCHKEMv1` (the default). The v1 suite delegates to the existing functions, so output is byte-for-byte unchanged; this is the additive first step toward negotiated, pluggable KEMs (X-Wing interop, HQC diversification). No wire or behavior change yet.
- **HelloRetryRequest for KEM-suite negotiation**: when a server does not support the KEM suite a client's key share used, it now replies with a HelloRetryRequest naming a mutually-supported suite and the client retries once, on both the stream and datagram transports, instead of failing the handshake. The retry rewrites the handshake transcript with the RFC 8446 4.4.1 synthetic message hash, so tampering with the first ClientHello breaks the Finished MAC (downgrade-safe).
- **X-Wing KEM suite**: the standardized X-Wing KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem) is now a registered, negotiable suite (`SuiteXWing`), wrapping cloudflare/circl's certified implementation for byte-exact interop. A client that leads with X-Wing negotiates it end to end on both transports; static-key authentication works with an X-Wing identity independent of the negotiated ephemeral suite. `quantum-tunnel keygen --suite x-wing` mints an X-Wing identity, and key/pin files are tagged with their suite (`chkem.ParseTaggedKeyPair` / `ParseTaggedPublicKey`). The default client still leads with CH-KEM-v1, so existing handshakes are unchanged.

### Changed
- **Length-prefixed KEM material on the wire (protocol 5.0, wire-incompatible)**: the ClientHello public key and static ciphertext, the ServerHello ciphertext, and the rekey payload now carry a 2-byte length prefix instead of a fixed CH-KEM-v1 size, so the wire can carry suite-dependent key and ciphertext sizes (X-Wing's smaller key share, future suites). The KEM suite validates the exact size when it parses the material. This bumps the protocol version to 5.0; both 4.0 and 5.0 are pre-release, so the double major bump is cosmetic (no tagged build ships 4.0).
- **KEM-suite negotiation on the wire (protocol 4.0, wire-incompatible)**: the ClientHello and ServerHello now carry the negotiated KEM suite id (the ClientHello also lists every suite the client supports). The server adopts the suite the client's key share uses and echoes it; the client rejects a mismatched echo, and the suite is bound into the handshake transcript, so a downgrade also fails the Finished MAC. Only `SuiteCHKEMv1` is registered, so behavior is unchanged, but the wire is now suite-aware. The added fields bump the protocol version to 4.0; `IsCompatible` is major-only, so a 3.x and a 4.0 peer reject each other at the handshake. HelloRetryRequest (for a server that lacks the client's suite) and variable-size suites (length-prefixed material) follow with X-Wing.
- **License changed from MIT to Apache License 2.0.** Apache 2.0 adds an express patent grant and patent-retaliation clause, which matters in the patent-heavy post-quantum cryptography space, and is the standard for cryptographic and infrastructure libraries. Added a `NOTICE` file. The library stays permissive and commercial-friendly.

## 0.0.14 - 2026-06-19

**Theme:** Stream security parity. Two stream/TCP hardening changes bring the stream path level with the datagram path: a session-bound derived AEAD nonce (no longer transmitted) and a 1024-entry replay window. The nonce change is wire-incompatible and moves the protocol version to 3.0.

### Changed
- **Session-bound, non-transmitted stream AEAD nonce (wire-incompatible, protocol 3.0)**: the stream/TCP data record no longer carries the 12-byte AEAD nonce. Both peers derive a per-direction nonce prefix from the master secret (`crypto.DeriveStreamNoncePrefixes`) and build `nonce = prefix || seq`, exactly like the datagram path. The nonce is now bound to the session and to the sequence the AEAD already authenticates, so a receiver no longer trusts a wire-supplied nonce and two sessions can never share a nonce sequence (closes the "AEAD nonce prefix is zero" limitation). Records shrink by 12 bytes. Because the stream now seals with `SealWithNonce`, the AEAD's internal counter no longer tracks per-key usage, so the key-wear rekey trigger moves to `seq - sendEpochStartSeq` (mirroring the datagram). The wire format change bumps the protocol version to 3.0; `IsCompatible` is major-only, so a 2.x and a 3.0 peer reject each other at the handshake rather than corrupting data. The datagram path, session tickets, and the handshake are unaffected.
- **Stream replay window widened from 64 to 1024 sequence numbers**: the stream `ReplayWindow` now reuses the same multi-word sliding bitmap as the datagram path, so it tolerates much deeper out-of-order delivery before dropping a packet as too old (at ~83,000 pps the old 64-packet window gave under 1 ms of reordering tolerance). The live receive path keeps the window across a rekey (the trial-decrypt cipher promotion does not reset it), so the rekey-boundary replay guard is unchanged. The check stays O(1) (~37 ns in-order at the new width, negligible against the per-record AEAD).

## 0.0.13 - 2026-06-19

**Theme:** Mutual authentication. PSK-based mutual auth and a server-side require-auth switch complete the endpoint-authentication arc started in v0.0.12. The data plane and the default (unconfigured) handshake are unchanged; authenticated handshakes add bounded cost (static-key roughly one extra CH-KEM leg, PSK a single negligible KDF fold).

### Added
- **PSK mutual authentication (`TransportConfig.PSK`/`PSKIdentity`, datagram `WithPSK`)**: both peers can share a 32-byte pre-shared key that folds into the master secret, so only holders of the same PSK derive matching handshake keys (mutual, unlike server-only static-key pinning). The client advertises an opaque identity label in a new optional `ClientHello` field so the server selects the matching key; a wrong, mismatched, or stripped PSK fails closed at the Finished MAC, and an unknown identity simply skips the fold (no identity oracle). The PSK leg composes with static-key pinning (both fold). Forward secrecy holds (the ephemeral leg stays mandatory). The wire field is additive and presence-flagged; the protocol version moves to 2.2 (major-compatible, so 2.0, 2.1, and 2.2 peers interoperate, folding only the auth legs they share). Unconfigured, the handshake is byte-for-byte unchanged.
- **Server-side require-auth (`TransportConfig.RequireStaticAuth`, datagram `WithRequireStaticAuth`)**: a server that holds a static identity can now reject any client that does not authenticate it via static-key pinning, instead of admitting unpinned clients alongside pinned ones. On the stream path an unpinned client fails closed with `ErrStaticAuthRequired`; on the datagram path the responder drops the unauthenticated ClientHello and the dial fails at the retry ceiling. Requiring auth without a `StaticKeyPair` is a misconfiguration that fails closed with `ErrStaticAuthMisconfigured` (the stream listener at `Accept`, the datagram endpoint at construction). Default is unchanged: unpinned clients are still served.

## 0.0.12 - 2026-06-19

**Theme:** Endpoint authentication. Opt-in static-key server pinning on both the stream and datagram paths, a `quantum-tunnel keygen` CLI to mint and distribute identities, role and protocol-version transcript binding, and CI security hardening.

### Added
- **Static-key endpoint authentication (stream/TCP path, opt-in)**: the server can hold a long-term CH-KEM static key (`TransportConfig.StaticKeyPair`, generated and persisted via `chkem.GenerateStaticKeyPair`/`ParseKeyPair` as a 96-byte seed) and the client can pin its public key (`TransportConfig.PinnedServerKey`). The client adds a second CH-KEM leg, encapsulating to the pinned key in a new optional `ClientHello` field and folding the result into the master secret, so only the holder of the static private key derives matching handshake keys; a wrong, absent, or stripped key fails closed with `ErrServerKeyMismatch`. This stops an active relaying MitM for the pinned-server case (stronger than role binding alone) while preserving forward secrecy (the ephemeral leg stays a mandatory input). The wire alert stays generic (no pin-probe oracle). The wire field is additive and presence-flagged; the protocol version is bumped to `2.1` (major-compatible, so 2.0 and 2.1 peers still interoperate unauthenticated). Unconfigured, behavior is unchanged.
- **Static-key endpoint authentication (datagram/UDP path)**: the same authentication now works over the datagram transport via `WithStaticIdentity(kp)` (responder) and `WithPinnedServerKey(pub)` (initiator) endpoint options. The datagram handshake reuses the stream handshake builders, so the static-key fold, transcript binding, no-oracle, and forward-secrecy properties are identical; the larger authenticated ClientHello is fragmented and reassembled normally. One difference: a wrong/absent/stripped pin fails closed as a retry-ceiling timeout (the server drops the undecryptable ClientFinished as if lost), so `DialDatagram` returns `ErrServerKeyMismatch` only after the handshake times out, rather than fail-fast.
- **`quantum-tunnel keygen` CLI**: generates a long-term CH-KEM server identity for static-key endpoint authentication. It writes the secret seed to `<prefix>.key` (base64, mode 0600) and the public pin to `<prefix>.pub` (base64), refuses to clobber an existing file without `--force`, and prints an SSH-style `SHA256:` pin fingerprint for out-of-band verification. `--pub-from <keyfile>` re-derives the public pin from an existing secret seed.

### Security
- **Role and protocol-version binding in the CH-KEM transcript**: `Encapsulate`/`Decapsulate` now bind the protocol version and the encapsulating (responder) role into the transcript hash, so a reflected or role-confused handshake derives a non-matching secret and fails closed at the Finished MAC. This is composition hardening, not peer authentication, and does not stop an active relaying MitM (endpoint authentication is tracked separately). The derived secret changed, so this is wire-incompatible with prior builds; `ProtocolVersion` is bumped to `0x0002` and the wire version to `2.0` so a mismatched peer is rejected cleanly rather than failing later at the MAC. `Encapsulate` and `Decapsulate` take a new `chkem.Role` argument (breaking API, pre-1.0). Measured cost is about +1% per KEM operation (a few extra hashed bytes), no allocation change, and no data-plane impact.

### Changed
- **Threat model**: the former `docs/compliance/RISK_ASSESSMENT.md` is reframed as `docs/technical/THREAT_MODEL.md`, an honest self-authored analysis (NIST SP 800-30 methodology), with the governance scaffolding that implied a team or audit process removed.
- **CI security hardening**: gosec now fails CI on findings (dropped `-no-fail`); all current findings are triaged with justified `#nosec` annotations (bounded integer conversions, KAT nonce) and one replay cast rewritten to drop the conversion. Added a FIPS build/test job (`go test -tags fips -race ./...`) and a `go vet` step.

## 0.0.11 - 2026-06-01

**Theme:** Connectionless UDP/datagram transport (reliable handshake, encrypted data plane, reliable rekey, anti-DoS, Linux receive scaling and offload) and datagram performance, plus two stream-path hardening fixes.

### Added
- **UDP/datagram transport (handshake)**: a connectionless transport alongside the TCP/stream one, demultiplexed by a random per-session connection index rather than source address (survives NAT rebind and roaming). It carries the full CH-KEM handshake over a lossy link: the large post-quantum Hellos are fragmented across datagrams and reassembled (`pkg/tunnel/reassembly.go`), and a transport-agnostic state machine plus reliability driver (`pkg/tunnel/dgram_handshake_{fsm,driver,wire}.go`) add retransmission with exponential backoff, a retry ceiling, duplicate/replay handling, and a responder linger that recovers a lost final flight. A bad or forged datagram drops rather than failing the handshake. The responder runs no decapsulation and sends no ServerHello until a full ClientHello arrives and a per-source half-open slot is granted, so it never sends more than it received from an unvalidated source. `DialDatagram` performs the initiator handshake and returns an established session.
- **Datagram handshake benchmark**: `quantum-tunnel bench --datagram-handshakes N` measures the datagram handshake rate over loopback UDP (~1,300/sec, ~760 us each on an M1 Pro, vs ~1,450/sec for the stream path).
- **UDP/datagram transport (encrypted data path)**: an established datagram session now carries application data. `DatagramConn` (returned by `DialDatagram` and `DatagramEndpoint.Accept`) exposes message-oriented `Send`/`Recv` and an authenticated `Close`. The AEAD nonce is derived (`prefix || seq`) and never transmitted, the per-frame epoch selects the receive cipher (the previous epoch is retained briefly so reordered packets still decrypt), and a wide, never-reset replay window tolerates datagram reordering. The receive path rejects obvious replays before decrypting and only records a sequence after authentication, so replays skip the AEAD work and a spoofed sequence cannot poison the window. A CLOSE is dropped unless its AEAD tag verifies, so an off-path party that learns the connection index cannot tear the session down; idle sessions are reaped on a timer.
- **UDP/datagram transport (rekey)**: long-lived datagram sessions rotate keys with fresh forward secrecy. Because the CH-KEM public key and ciphertext exceed the MTU, the rekey is a small fragmented two-message exchange (`RekeyInit`/`RekeyResponse`) reusing the handshake fragmenter and reassembler, authenticated under the current epoch so an off-path party cannot inject it. The initiator drives the exchange and retransmits with backoff until the response arrives; the responder answers reactively and caches its sealed response, replaying it verbatim on a retransmit rather than re-encapsulating (which would desync the epochs). The initiator starts a rekey in the background before the per-epoch key budget is exhausted; `DatagramConn.Rekey` also triggers one on demand.

### Changed
- **Rebranded to "tunnel"**, the precise term for this project. The CLI binary is now `quantum-tunnel`, the Prometheus metric namespace `quantum_vpn` is now `quantum_tunnel`, and the CH-KEM protocol and key-derivation labels move to `CH-KEM-Tunnel-*`.

### Performance
- **Datagram data plane**: zero-alloc steady-state send (in-place AEAD into a reused buffer), batched `recvmmsg`/`sendmmsg` on Linux, `SO_REUSEPORT` multi-socket receive that spreads demux and AEAD-open across cores, and a coarse activity clock that drops per-datagram `time.Now()`. Measured on an 8-core arm64 Linux container (loopback, indicative): single-flow delivered goodput ~280 MB/s (~2.2 Gb/s); a single receive goroutine tops out ~365 MB/s aggregate, which `SO_REUSEPORT` lifts ~1.6x to ~565 MB/s across 8 sockets; isolated send ~1.2 GB/s; batched receive ~1030 MB/s. Reaching the ~2.5 GB/s aggregate mark needs more cores plus GSO/GRO offload (roadmap).
- **Datagram receive offload (Linux)**: `WithDatagramOffload()` enables `UDP_GRO`, so the kernel coalesces a same-flow datagram burst into one buffer and the receive loop re-splits it, cutting receive syscalls on a busy flow. Off by default and Linux-only; a no-op on other platforms, non-UDP conns, or kernels without `UDP_GRO`. Send-side `UDP_SEGMENT` (GSO) is not yet wired.

### Security
- **Handshake timeout on the stream Accept path**: `Listener.performHandshake` set no deadline around `ResponderHandshake`, so a peer that connected and stalled mid-handshake pinned a goroutine and session indefinitely (slow-loris). `TransportConfig.HandshakeTimeout` (default 30s) now bounds it; the datagram path already had timeouts.
- **Honest module-integrity self-test**: `crypto.CheckModuleIntegrity` no longer hardcodes `Verified: true`. It pins the SHA-256 of the embedded KAT vectors and reports a real comparison, scoped in the docs as KAT-vector integrity, not binary `.text` integrity (which stays future FIPS work).

### Deferred (stream-path hardening, a later release)
- Role binding in the CH-KEM transcript (reflection-attack resistance; affects the shared crypto core).
- Resumption ticket server binding (`SHA-256(server public key)` in the ticket plaintext). Moot: the resumption API was removed in v0.0.26.
- Stream-path session-bound AEAD nonce prefix and 1024-bit replay window (the datagram path already has both).
- Real binary/`.text` module integrity (the KAT-vector check landed; full module integrity is future FIPS work).
- CI security: drop the Gosec `-no-fail`, add a FIPS build/test job.

## 0.0.10 - 2026-05-30

**Theme:** Data-plane rekey reliability and sustained high-throughput.

### Fixed
- **Rekey self-deadlock**: `Send` no longer holds the write lock while triggering an automatic rekey. `CheckAndRekey` -> `SendRekey` re-acquired the non-reentrant `writeMu`, deadlocking the connection the first time the rekey threshold was crossed (deterministically at ~1 GiB sent). The locked write is isolated in `writeFrame`, released before the rekey check.
- **Rekey activation race**: replaced the fixed `+16` sequence-offset activation with dual-cipher trial decryption. At speed the sender outran the rekey round-trip, so the responder switched its receive key while the initiator was still sending under the old key, dropping the connection on authentication failure. Each side now switches its send cipher explicitly (initiator in `ProcessRekeyResponse`; responder in `ActivateRekeySend`, after its response is sent under the old key) and promotes its receive cipher lazily on the first packet that decrypts under the new key. No wire-format change.
- **Replay protection across rekey**: the replay window is no longer reset when the receive cipher is promoted. The reset re-armed a fresh window (whose first check accepts any sequence), letting an on-path attacker replay the rekey-boundary packet once. Sequence numbers are global and monotonic across a rekey, so the existing window stays valid.

### Changed
- **Rekey cadence**: `MaxBytesBeforeRekey` raised from 1 GiB to 64 GiB. At multi-gigabit speeds a 1 GiB limit forced a full CH-KEM rekey roughly once per second; sequential-nonce AES-GCM/ChaCha20-Poly1305 are safe well beyond this. Packet and time rekey limits are unchanged.
- **Transcript/key derivation hashing**: `pkg/crypto/kdf.go` switched from `golang.org/x/crypto/sha3` to the standard-library `crypto/sha3` (Go 1.24+). Output is identical (FIPS 202 SHA-3/SHAKE-256), verified by the existing KATs, and stdlib SHA-3 is part of the Go FIPS 140-3 module.

### Performance
- Single-tunnel throughput now sustains across automatic rekeys (previously capped/deadlocked at the 1 GiB rekey boundary). Measured ~690 MB/s end-to-end (AES-256-GCM, single TCP tunnel, Apple M1 Pro, Go 1.26.3); raw AEAD cipher rate ~2.5 GB/s AES / ~0.7 GB/s ChaCha20. Transport is TCP-only.
- `Session.Encrypt` runs ~3% faster (644 -> 626 ns/op, p=0.000, n=12, Apple M1 Pro) after removing a per-packet lock from the send path; allocations unchanged (3/op).

### Internal
- Full-duplex throughput benchmark so mid-stream rekey completes; regression tests for the deadlock, activation-race timing, and boundary-packet replay; `writeFrame` reused across control-message send paths; `binary.BigEndian.PutUint64` for the sequence AAD; `ActivatePendingKeys` delegates to `finalizeRekeyStateLocked`.

## [0.0.9][] - 2026-03-13

### Security
- **Session Resumption Forward Secrecy**: Resumed sessions now perform a fresh CH-KEM exchange and mix the PSK (ticket secret) with the fresh KEM shared secret via `DeriveResumptionSecret`, following the TLS 1.3 PSK+ECDHE model. Prevents nonce reuse and ensures forward secrecy for resumed sessions.
- **Verify Data Shared Secret Binding**: `ClientFinished`/`ServerFinished` verify_data now incorporates the shared secret via `DeriveKeyMultiple`, providing independent proof that both sides hold the same key material. Previously derived from transcript (public data) only.
- **Rekey Message Authentication**: Rekey payloads are now sealed with the session's AEAD cipher before transmission, providing confidentiality and MITM resistance alongside replay protection inherited from the session nonce management.
- **Key Material Zeroization**: `Zeroize()` now uses `runtime.KeepAlive` to prevent dead store elimination by the compiler. `ConstantTimeCompare` replaced with `crypto/subtle.ConstantTimeCompare`. Fixed aliased slice zeroization in `deriveHandshakeKeys`, `InitializeKeys`, and `Rekey`.
- **Iterative Message Handling**: `Receive()` replaced recursive dispatch with an iterative loop, preventing stack overflow DoS from unbounded control messages (e.g., 10,000+ consecutive Pings).
- **Rekey Forward Secrecy**: Rekey now ratchets secrets via `DeriveRekeySecret(oldMaster, freshKEM)` instead of using the raw KEM output. Compromise of a single rekey exchange no longer exposes all subsequent traffic.
- **KDF Error Handling**: `TranscriptHash` no longer panics on overflow -- returns errors instead. Prevents DoS via malformed peer data crashing the tunnel process.
- **Alert Sanitization**: Handshake alerts no longer send `err.Error()` to remote peers. All 8 alert locations now send generic "handshake failed" description. IP addresses in rate limit logs are masked (`192***100`). Crypto material removed from test log output.
- **Dependency Upgrades**: `golang.org/x/crypto` v0.47.0 -> v0.49.0 (SSH CVE fixes), `go.opentelemetry.io/otel` v1.39.0 -> v1.42.0, `golang.org/x/sys` v0.40.0 -> v0.42.0, `cloudflare/circl` v1.6.2 -> v1.6.3

### Changed
- **Go version**: Bumped minimum to Go 1.26 for `runtime/secret` secure erasure, ~18% faster ML-KEM, Green Tea GC (10-40% less GC overhead), and improved FIPS 140-3 module support
- **Wire format**: Rekey messages now use `[Type(1B)] [Len(4B)] [Seq(8B)] [AEAD-Ciphertext]` format instead of plaintext payload
- **Session resumption**: Server always performs KEM encapsulation (no more all-zeros ciphertext path)
- **`Resume()` no longer calls `InitializeKeys()`** - returns PSK only, keys are derived after fresh KEM exchange

### Fixed
- **Lint**: Use `fmt.Fprintf` instead of `WriteString(Sprintf)` in `pkg/metrics/logger.go` (staticcheck QF1012)

### Documentation
- **Legal**: Add "No Legal Advice" and "User Responsibility" sections to README
- **Roadmap**: Add v0.0.9 and v0.0.10 security hardening milestones based on internal protocol audit
- Updated ARCHITECTURE.md, SECURITY.md, and README.md to reflect v0.0.9 protocol changes and Go 1.26 performance numbers

## [0.0.8][] - 2026-01-22

### Added
- **Regulatory Documentation** (`docs/ROADMAP.md`)
  - EU Dual-Use Regulation open source exemption status documented
  - Project origin (Spain/EU) and applicable regulations clarified
  - User deployment guidance for 15+ jurisdictions
  - Clear distinction between developer obligations and user responsibilities

### Changed
- **Regulatory Section**: Reframed from developer action items to user deployment guidance
- **US/BIS Guidance**: Reframed as user deployment consideration (not developer obligation)
- **All "Action:" items**: Changed to "User Action:" to clarify responsibility lies with deployers
- **Restricted Zones**: Broadened language from region-specific to "highly regulated zones"

### Documentation
- Updated README.md with v0.0.8 status and FIPS features
- Condensed compliance section with clearer liability terms

## [0.0.7][] - 2026-01-22

### Added
- **FIPS 140-3 Compliance** (`pkg/crypto/`)
  - FIPS build mode via `//go:build fips` conditional compilation
  - Runtime FIPS mode detection with `crypto.FIPSMode()`
  - ChaCha20-Poly1305 disabled in FIPS mode (AES-256-GCM only)
  - FIPS mode indicator in session statistics and transport
  - Comprehensive FIPS deployment documentation (`docs/FIPS.md`)

- **Power-On Self-Tests (POST)** (`pkg/crypto/post.go`)
  - Known Answer Tests (KAT) for SHAKE-256, AES-256-GCM, ML-KEM-1024
  - Automatic execution on package initialization
  - Module integrity check mechanism
  - FIPS mode: failures cause panic; Standard mode: failures logged
  - `POSTRan()`, `POSTPassed()`, `RunPOST()`, `CheckModuleIntegrity()` API

- **Conditional Self-Tests (CST)** (`pkg/crypto/cst.go`)
  - Pairwise consistency tests for X25519 and ML-KEM key generation
  - DRBG/RNG continuous health check
  - Configurable via `CSTConfig` struct
  - `GenerateX25519KeyPairWithCST()`, `GenerateMLKEMKeyPairWithCST()`
  - `SecureRandomWithCST()` with continuous RNG test
  - FIPS mode: enabled by default with panic on failure
  - Standard mode: disabled by default with error return on failure

- **FIPS Cipher Suite Validation** (`pkg/protocol/`, `pkg/tunnel/`)
  - `CipherSuite.IsFIPSApproved()` method
  - `Session.IsFIPSCompliant()` for compliance verification
  - Session ticket rejection for non-FIPS cipher suites in FIPS mode
  - `ErrCipherSuiteNotFIPSApproved` error type

### Changed
- **Cipher negotiation**: In FIPS mode, only AES-256-GCM is offered/accepted
- **Session stats**: Added `FIPSMode` and `CipherSuite` fields to `Stats` struct

### Security
- FIPS 140-3 compliant self-test implementation
- Cryptographic algorithm validation at module load time
- Continuous RNG health monitoring prevents use of degraded randomness
- Pairwise consistency tests catch key generation failures before use

## [0.0.6][] - 2026-01-22

### Added
- **Connection Pooling** (`pkg/tunnel/pool*.go`)
  - Reusable `*Tunnel` connection pool reducing handshake overhead
  - Configurable pool size (MinConns, MaxConns)
  - Idle connection timeout and max lifetime
  - Background health checking with configurable interval
  - Wait timeout for exhausted pools
  - LIFO ordering for better cache locality
  - Comprehensive statistics (gauges, counters, histograms)
  - `PoolObserver` interface for metrics integration
  - Thread-safe with proper locking and atomic operations

- **Buffer Pooling** (`pkg/crypto/buffer_pool.go`, `pkg/protocol/buffer_pool.go`)
  - `sync.Pool`-based buffer reuse for message encoding/decoding
  - Size-class pooling (256B, 4KB, 64KB, 2MB for protocol; optimized for crypto)
  - Security zeroing of crypto buffers before returning to pool
  - `SealPooled()` method for zero-allocation encryption
  - 75%+ reduction in allocations for typical workloads
  - Parallel-safe with minimal contention

- **Rate Limiting & DoS Protection** (`pkg/tunnel/limiter.go`)
  - Per-IP connection rate limiting
  - Global handshake rate limiting with token bucket
  - Configurable via `TransportConfig.RateLimit`
  - Metrics for rate limit events

- **Metrics & Observability** (`pkg/metrics/`)
  - Prometheus-compatible metrics export
  - OpenTelemetry tracing support
  - Structured logging with levels
  - Health check endpoint
  - Pool metrics observer (`PoolMetricsObserver`)

### Changed
- **Performance**: Buffer pooling reduces GC pressure by 75%+ in high-throughput scenarios
- **Pool errors**: Added `ErrPoolClosed`, `ErrPoolTimeout`, `ErrPoolExhausted` to `internal/errors`

### Fixed
- **Integer overflow**: Fixed potential int64→uint64 overflow in pool statistics

### Performance
Benchmark results (Apple Silicon M1 Pro, Go 1.26):

| Operation | Non-Pooled | Pooled | Improvement |
|-----------|------------|--------|-------------|
| Seal 1KB | 384 ns, 1168 B/op | 322 ns, 48 B/op | 16% faster, 96% less alloc |
| Seal 16KB | 4505 ns, 18448 B/op | 3310 ns, 48 B/op | 26% faster, 99% less alloc |
| Encode 1KB | 192 ns, 1152 B/op | 43 ns, 24 B/op | 78% faster, 98% less alloc |
| Buffer 1MB | 43200 ns | 27 ns | 1600x faster |

## [0.0.5][] - 2026-01-21

### Added
- **Global Compliance**: Comprehensive regulatory documentation for 15+ jurisdictions (docs/ROADMAP.md) and strict liability guidelines.
- **Protocol Hardening**: Added `pkg/version` for semantic versioning and build metadata.
- **Test Coverage**: New error-path test suite (`coverage_test.go`), pushing core package coverage >90%.
- **Documentation**: Refactored `README.md` into modular usage guides (`docs/usage/`).

### Fixed
- **Security**: Fixed potential panic in benchmark tool (G602 bounds check).
- **Code Quality**: Resolved all `errcheck` lint errors in integration tests.
- **Stability**: Improved connection tear-down stability in transport layer.


## [0.0.4][] - 2026-01-20

### Added
- **Expanded test coverage** across core packages
  - pkg/crypto: 66.9% -> 86.4% (+19.5%)
  - pkg/protocol: 89.8% -> 96.0% (+6.2%)
  - pkg/tunnel: 73.2% -> 75.0% (+1.8%)
- **New crypto tests**: AEAD methods (SetCounter, NeedsRekey, Suite, Overhead, NonceSize, SealWithNonce/OpenWithNonce), ML-KEM (NewMLKEMKeyPairFromSeed, ParseMLKEMPublicKey, Zeroize), X25519 (NewX25519KeyPairFromBytes, Zeroize), random utilities (MustSecureRandom, MustSecureRandomBytes)
- **New protocol tests**: Version serialization (Bytes, Uint16, ParseVersion, String), cipher suite helpers (SupportedCipherSuites, PreferredCipherSuite), Finished message validation (ClientFinished, ServerFinished)
- **New tunnel tests**: SessionState.String(), role constants, session state edge cases (encrypt/decrypt before established, invalid cipher suite)
- **CodeQL Advanced Security Analysis** for deep semantic code analysis

### Fixed
- **Data race in Session**: Fixed concurrent access to `LastActivity` field in Encrypt/Decrypt methods by adding proper mutex synchronization
- **CI compatibility**: Fixed test runner for cross-platform execution
- **Code quality**: Resolved all static analysis warnings in test files

## [0.0.3][] - 2026-01-19

### Added
- **Command-line tool** (`quantum-tunnel`) with demo, benchmark, and example modes
  - Demo mode: Interactive client/server demonstration
  - Benchmark mode: Handshake and throughput performance testing
  - Example mode: 6 interactive code examples with explanations
- **Build automation**
  - Makefile with 30+ commands for building, testing, and releasing
  - `build.sh` portable shell script as alternative to Make
  - Cross-platform compilation (Linux, macOS, Windows; amd64, arm64)
  - Docker support with multi-stage builds
  - Automated release packaging with checksums
- **CI/CD workflows**
  - GitHub Actions for continuous integration (Linux, macOS, Windows)
  - Automated releases on version tags
  - Security scanning with Gosec
  - Code coverage reporting to Codecov
  - Docker image publishing
- **Comprehensive test suite**
  - Increased coverage from 70.7% to 76.3%
  - 14 new high-level API tests (Dial/Listen/Accept)
  - 10 new transport error path tests
  - 10 new error package tests
  - 3 new constants validation tests
- **Documentation**
  - SECURITY.md: Security policy, threat model, disclosure process
  - CONTRIBUTING.md: Development setup and contribution guidelines
  - BUILD.md: Comprehensive build instructions
  - CHANGELOG.md: Version history tracking
  - Updated README with command-line tool documentation

### Changed
- **Go version requirement**: Updated to Go 1.24 for security and performance
  - Benefits from Go 1.24's native ML-KEM support
  - FIPS 140-3 module support
  - Faster crypto/rand.Read with getrandom VDSO
  - Fixed multiple crypto/x509 CVEs
- **Module path**: Corrected to `github.com/sara-star-quant/quantum-go`
- **All imports**: Updated across 21 files for correct module path

### Fixed
- Protocol codec panic on malformed input (missing payload length validation)
- Alert description truncation overflow (256 → 255 bytes)
- Critical handshake deadlock (missing encrypted record framing)
- Transport.Close() blocking with net.Pipe() (added timeout)
- Division by zero in benchmark with small iteration counts

### Security
- All tests pass with race detection enabled
- Fuzz tests added for security-critical parsers
- Known Answer Tests (KATs) for cryptographic correctness
- Security audit recommendations in SECURITY.md

## [0.0.2][] - 2026-01-19

### Added
- Initial public release
- ML-KEM-1024 + X25519 hybrid KEM implementation
- AES-256-GCM and ChaCha20-Poly1305 cipher suites
- 4-message handshake protocol
- Replay protection with sliding window
- Automatic session rekeying
- LICENSE (MIT)
- doc.go for pkg.go.dev

### Security
- NIST Category 5 security level
- Forward secrecy with ephemeral keys
- Hybrid guarantee (secure if either algorithm is secure)

## [0.0.1][] - 2026-01-18

### Added
- Initial development version
- Core CH-KEM implementation
- Basic tunnel API
- Unit tests for crypto primitives

[Unreleased]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.49...HEAD
[0.0.49]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.48...v0.0.49
[0.0.48]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.47...v0.0.48
[0.0.47]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.46...v0.0.47
[0.0.46]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.45...v0.0.46
[0.0.45]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.44...v0.0.45
[0.0.44]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.43...v0.0.44
[0.0.43]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.42...v0.0.43
[0.0.42]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.41...v0.0.42
[0.0.41]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.40...v0.0.41
[0.0.40]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.39...v0.0.40
[0.0.39]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.38...v0.0.39
[0.0.38]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.37...v0.0.38
[0.0.37]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.36...v0.0.37
[0.0.36]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.35...v0.0.36
[0.0.35]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.34...v0.0.35
[0.0.34]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.33...v0.0.34
[0.0.33]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.32...v0.0.33
[0.0.32]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.31...v0.0.32
[0.0.31]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.30...v0.0.31
[0.0.30]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.29...v0.0.30
[0.0.29]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.28...v0.0.29
[0.0.28]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.27...v0.0.28
[0.0.27]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.26...v0.0.27
[0.0.26]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.25...v0.0.26
[0.0.25]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.24...v0.0.25
[0.0.24]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.23...v0.0.24
[0.0.23]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.21...v0.0.23
[0.0.22]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.21...v0.0.22
[0.0.21]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.20...v0.0.21
[0.0.20]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.19...v0.0.20
[0.0.19]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.18...v0.0.19
[0.0.18]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.17...v0.0.18
[0.0.17]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.9...v0.0.17
[0.0.9]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.8...v0.0.9
[0.0.8]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.7...v0.0.8
[0.0.7]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.6...v0.0.7
[0.0.6]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/sara-star-quant/quantum-go/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/sara-star-quant/quantum-go/releases/tag/v0.0.1
