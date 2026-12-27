# Quantum-Go Wire Protocol Specification

**Status:** Interop profile, descriptive of the current implementation.
**Wire protocol version:** 6.3
**Describes:** release v0.0.46 and the unreleased 6.3 datagram frames
**Last updated:** 2026-12-27

This document specifies the Quantum-Go tunnel handshake and KEM negotiation on the wire, so that an
independent implementation can interoperate and so the construction maps to published cryptographic
standards. It covers the handshake and key schedule (Sections 1-6), the record layer, rekey, and the
datagram transport (Sections 7-9), with further operational detail in `docs/datagram-transport.md` and
`docs/datagram-dos.md`. This is a profile of an existing implementation, not an IETF standards-track
document. It specifies the wire and does not itself claim security properties: each security claim the project
makes, with its status and evidence, is in `docs/technical/CLAIMS.md`.

## 1. Scope and versions

Two independent version numbers appear and MUST NOT be conflated:

- **Wire protocol version** `protocol.Current = 6.3` (major 6, minor 3). Carried in ClientHello and
  ServerHello. Compatibility is major-only: a peer accepts another peer iff the major versions match. Major
  5 length-prefixes the KEM material so the wire carries suite-dependent key and ciphertext sizes.
- **KEM combiner version** `0x0002`. A fixed 2-byte tag bound into the CH-KEM-v1 combiner transcript for
  domain separation of the KEM construction itself (Section 4.1). It is internal to the combiner and is not
  negotiated.

Roles: the **initiator** (client) decapsulates; the **responder** (server) encapsulates. The role is bound
into the combiner transcript for reflection resistance (Section 4.1).

## 2. Cryptographic primitives and notation

- `SHAKE-256` (FIPS 202): the extendable-output function used for all key derivation.
- `SHA3-256` (FIPS 202): the fixed-output hash used for transcript hashing.
- `||` denotes concatenation. `len32(x)` is the 4-byte big-endian length of `x`. `len16`, `len8` likewise.

Two framing functions are normative:

- `KDF(domain, [in_1, ..., in_n], L)` = `SHAKE-256( len32(|domain|) || domain || len32(n) ||
  len32(|in_1|) || in_1 || ... || len32(|in_n|) || in_n )` read for `L` bytes. (`DeriveKeyMultiple`.)
- `KDF1(domain, in, L)` = `SHAKE-256( len32(|domain|) || domain || len32(|in|) || in )` read for `L` bytes,
  the single-input form (`DeriveKey`). It has no `len32(n)` count field, so `KDF1(d, x, L)` differs from
  `KDF(d, [x], L)`. Section 5.4 uses `KDF1`.
- `TH(c_1, ..., c_m)` = `SHA3-256( len32(m) || len32(|c_1|) || c_1 || ... || len32(|c_m|) || c_m )`.
  (`TranscriptHash`.)

All key-schedule labels are ASCII domain-separation strings, listed in Section 10.

## 3. KEM suites

A KEM suite is identified by a 2-byte `SuiteID` and produces a 32-byte shared secret. The shared-secret
size is uniform across suites, so the key schedule (Section 5) is suite-independent; only the public-key
and ciphertext sizes and the internal construction differ.

| SuiteID | Name | Construction | Pubkey | Ciphertext | NIST cat | FIPS |
| ------- | ---- | ------------ | ------ | ---------- | -------- | ---- |
| 0x0001  | CH-KEM-v1 | ML-KEM-1024 + X25519, SHAKE-256 combiner | 1600 | 1600 | 5 | yes (operational) |
| 0x0002  | X-Wing | ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem | 1216 | 1120 | 1 (draft target) | yes (operational) |

CH-KEM-v1 is the mandatory-to-implement default: any two conforming peers share it, so negotiation always
succeeds. "FIPS (operational)" means the suite is permitted in the FIPS build; it is a hybrid that uses
X25519, so it is an operational posture, not a strict FIPS 140-3 algorithm claim.

### 3.1 CH-KEM-v1 (0x0001)

A cascaded hybrid of ML-KEM-1024 (FIPS 203) and X25519 (RFC 7748). Serialized public key and ciphertext
are the 32-byte X25519 part followed by the 1568-byte ML-KEM part. The combiner is specified in Section
4.1. The construction follows the combiner direction of the X-Wing proposal and the CFRG hybrid-KEM drafts, which
are Internet-Drafts and not standards: both shares are bound, together with the public keys and ciphertexts, into a SHA3 transcript
that feeds the final SHAKE-256 derivation. It keeps ML-KEM-1024 (Category 5) rather than adopting X-Wing
verbatim (which fixes ML-KEM-768).

### 3.2 X-Wing (0x0002)

The X-Wing KEM (ML-KEM-768 + X25519) as defined by draft-connolly-cfrg-xwing-kem, an Internet-Draft (revision
11, 23 September 2026) that is not an IETF standard, wrapped byte-for-byte from the circl implementation, so its
outputs match any other peer that follows the draft. X-Wing's
combiner is fixed by its specification; role and version binding therefore come from the handshake
transcript (Section 5), not from the KEM. X-Wing is the interop profile; the draft targets 128-bit security (NIST level 1).

## 4. KEM operations

`Encapsulate(recipient_pk, role) -> (ciphertext, shared_secret)` and
`Decapsulate(ciphertext, key_pair, role) -> shared_secret`.

### 4.1 CH-KEM-v1 combiner

Let `K_x` be the X25519 shared secret (RFC 7748 Diffie-Hellman between the ephemeral and recipient keys)
and `K_m` the ML-KEM-1024 shared secret. Both peers compute the same transcript hash:

```
transcript = TH( pk_x25519, pk_mlkem, ct_x25519_ephemeral, ct_mlkem, 0x0002, role )
```

where `0x0002` is the 2-byte KEM combiner version and `role` is a single byte (initiator = 0x01,
responder = 0x02). The encapsulator binds its own role; the decapsulator binds the peer's role, so a
reflected or same-role exchange does not match. In the one-round-trip handshake the responder encapsulates
(it binds 0x02) and the initiator decapsulates (it also uses 0x02, the peer's role). The shared secret is:

```
shared_secret = KDF( "CH-KEM-v1-SharedSecret", [ K_x, K_m, transcript ], 32 )
```

ML-KEM-1024's Fujisaki-Okamoto transform provides IND-CCA2 with implicit rejection: a wrong key yields a
pseudo-random secret with no error, so the mismatch surfaces only at the Finished MAC (Section 5) and not as a
decapsulation error. For the static pinned key of Section 5.5 that MAC check is observable to a client that
built the ciphertext itself, one bit per online attempt; the analysis of that exposure is tracked in #276.
X25519 contributes classical hardness. That the hybrid stays secure if either the structured lattice or the
elliptic-curve assumption holds is argued, not proven (`docs/technical/CLAIMS.md`, C-03).

### 4.2 X-Wing

X-Wing encapsulation and decapsulation are exactly as specified by draft-connolly-cfrg-xwing-kem; the
`role` argument is ignored (the combiner is spec-fixed). The 32-byte shared secret enters the key schedule
identically to CH-KEM-v1. Byte layouts, as the draft defines them: the public key is the ML-KEM-768
encapsulation key (1184 bytes) followed by the X25519 public key (32 bytes), 1216 bytes in all; the
ciphertext is the ML-KEM-768 ciphertext (1088 bytes) followed by the X25519 ephemeral public key (32 bytes),
1120 bytes in all; the shared secret is `SHA3-256( ss_M || ss_X || ct_X || pk_X || "\.//^\" )`.

## 5. Handshake

### 5.1 Message flow

```
initiator (client)                          responder (server)
  ClientHello            -------->
                         <--------           HelloRetryRequest    (optional, suite mismatch)
  ClientHello (retry)    -------->
                         <--------           ServerHello
                         <--------           ServerFinished       (encrypted, same flight)
  ClientFinished         -------->           (encrypted)
```

The server sends ServerHello and ServerFinished as one flight, so the initiator derives the handshake keys,
verifies ServerFinished, and is keyed after a single round trip. It sends ClientFinished next and may follow
it with application data. The responder is keyed once it verifies ClientFinished, which is its key
confirmation.

Message types: ClientHello 0x01, ServerHello 0x02, ClientFinished 0x03, ServerFinished 0x04,
HelloRetryRequest 0x05.

Over a stream transport, ClientHello, ServerHello, and HelloRetryRequest are framed as
`type(1) || len32(payload) || payload`. ClientFinished and ServerFinished are sent as encrypted records,
`len32(L) || nonce(12) || aead_ct`, where `aead_ct` is the AEAD seal of the framed Finished message
(`type(1) || len32(32) || verify_data`) under the sender's direction of the handshake key, with empty AAD:
ClientFinished uses `init_key` and ServerFinished uses `resp_key` (Section 5.4). Over the datagram transport
the sender appends its own connection index (Section 9), so the message is
`type(1) || len32(36) || verify_data(32) || index(4)`. A receiver takes `verify_data` from the first 32 bytes
of the payload and ignores bytes it does not know.
Unlike the data plane, the 12-byte nonce travels in the record: it is a 4-byte zero prefix followed by an
8-byte big-endian counter that starts at 0 for each direction, so both Finished records carry an all-zero
nonce. The handshake IVs of Section 5.4 are not used for these records. `L` is the length of
`nonce || aead_ct`. Over the datagram transport the same logical messages are fragmented and
reassembled (see `docs/datagram-transport.md`).

#### Message layouts

All multi-byte integers are big-endian. Each message is framed as `type(1) || len32(payload) || payload`;
the payloads are:

```
ClientHello:
  version(2) || random(32) || len8 sid || sid(<=255) ||
  kem_suite(2) || len8 n || n * suite(2) ||               (the share's suite, then the supported list)
  len16 pk_len || pk ||                                   (the KEM public key of kem_suite)
  len16 c || c * cipher(2) ||                             (cipher suites, Section 6)
  static_flag(1) [ len16 ct_len || ct ] ||                (flag 0: absent; flag 1: followed by the static-auth ciphertext)
  psk_flag(1)    [ len8 id_len || id ]                    (flag 0: absent; flag 1: followed by the PSK identity)

ServerHello:
  version(2) || random(32) || len8 sid || sid ||
  kem_suite(2) || len16 ct_len || ct || cipher(2)         (the sid is the server's own, not an echo)

HelloRetryRequest:
  version(2) || kem_suite(2)                              (frame header 05 00000004)
```

`version` is `major(1) || minor(1)`; protocol 6.3 is `06 03`. For CH-KEM-v1, `pk` is `x25519(32) ||
mlkem1024(1568)` and `ct` is `x25519_ephemeral(32) || mlkem1024_ct(1568)`. The two flags are the last two
fields of the payload, in the order shown, and both are required. Each flag is 0 or 1; any other value fails the
handshake with a generic alert, as do a missing flag, an empty `kem_suites` list and a field placed anywhere else.

Extension rule: a ClientHello at the minor version the receiver implements ends exactly after `psk_flag`, and any
byte after it fails the handshake. A ClientHello with a higher minor version may append fields after `psk_flag`;
the receiver reads the fields it knows and skips the rest. A new field therefore needs a minor version bump, and a
sender must not rely on a peer at the old minor accepting it. Every protocol 6.x release before this rule sent both
flags, so no released client changes behavior. The conformance vectors hold one
encoded example of each message.

### 5.2 KEM-suite negotiation and HelloRetryRequest

The ClientHello carries the `KEMSuite` the client's key share uses, plus `KEMSuites`, the full list of
suites the client supports (in preference order). The KEM public key, the optional static-auth ciphertext,
the ServerHello ciphertext, and the rekey public key are each 2-byte length-prefixed (protocol 5.0 and later), so the
wire carries suite-dependent sizes.

If the responder does not support the client's `KEMSuite`, it replies with a HelloRetryRequest naming a
mutually-supported suite chosen from the client's `KEMSuites` in the responder's preference order (or fails
if there is no overlap). The client adopts the named suite, regenerates its key share, and resends one
ClientHello; `clientRandom`, `SessionID`, and the `KEMSuites` list stay stable across the retry. The
exchange is bounded to a single HelloRetryRequest per handshake.

The HelloRetryRequest is bound into the transcript using the RFC 8446 Section 4.4.1 synthetic message hash:
on a retry the transcript becomes `TH(ClientHello1) || HelloRetryRequest || ClientHello2 || ...`
instead of `ClientHello1 || ...`. `TH` is the function of Section 2 over the single framed ClientHello1 (its
5-byte header included), so the 32 bytes written are `SHA3-256( len32(1) || len32(|CH1|) || CH1 )`, not a plain
hash of the message. They go into the transcript with no message header, unlike RFC 8446's `message_hash`, and
the HelloRetryRequest and ClientHello2 follow framed. Both peers compute the same substitution, so tampering with the first
ClientHello (a downgrade attempt) diverges the two transcripts and fails the Finished MAC.

The server decides to retry from the key share's suite id alone: it does not parse that key share, and it does not
require the share's suite to appear in the supported list or the list to be in any order. Tightening this is tracked
in [#251](https://github.com/sara-star-quant/Quantum-Go/issues/251).

The responder echoes the negotiated `KEMSuite` in ServerHello; the initiator rejects a mismatched echo.
The suite is therefore bound both by the explicit echo and by the transcript.

### 5.3 Transcript and Finished

The transcript is the concatenation of the handshake messages in order: the framed ClientHello(s) and
ServerHello, then the plaintext Finished messages in the order ServerFinished, ClientFinished (Section 5.1), with the
HelloRetryRequest substitution of Section 5.2 when a retry occurs. "Framed" means each message with its
5-byte header (`type || len32(payload)`). A Finished message in the transcript is the whole plaintext before
encryption, the datagram connection index included (Section 5.1).

```
server_verify_data = KDF( "CH-KEM-Tunnel-ServerFinished", [ master_secret, transcript_through_ServerHello ], 32 )
client_verify_data = KDF( "CH-KEM-Tunnel-ClientFinished", [ master_secret, transcript_through_ServerFinished ], 32 )
```

Each peer recomputes and compares the other's `verify_data` in constant time. A mismatch aborts the
handshake. Because `verify_data` binds both the master secret and the full transcript, it authenticates the
negotiated suite, versions, randoms, and (when present) the authentication folds of Section 5.5.

### 5.4 Key schedule

Let `ss` be the KEM shared secret from Section 4. The master secret is `ss` after the optional
authentication folds of Section 5.5 (in the unauthenticated case `master_secret = ss`). Keys derive from
the master secret:

```
handshake keys = KDF1( "CH-KEM-Tunnel-Handshake",    master_secret, 88 )
                 = init_key(32) || resp_key(32) || init_iv(12) || resp_iv(12)
traffic   keys = KDF1( "CH-KEM-Tunnel-Traffic",      master_secret, 64 )
                 = init_key(32) || resp_key(32)
nonce prefixes = KDF1( "CH-KEM-Tunnel-Stream-Nonce",  master_secret,  8 )   (stream)
               = KDF1( "CH-KEM-Tunnel-Datagram-Nonce", master_secret,  8 )  (datagram)
                 = init_prefix(4) || resp_prefix(4)
```

These use the single-input `KDF1` of Section 2, not `KDF`.

The handshake keys protect the Finished messages; the traffic keys protect the data plane. Per-direction
AEAD nonce prefixes derive from the master secret with `"CH-KEM-Tunnel-Stream-Nonce"` (stream) and
`"CH-KEM-Tunnel-Datagram-Nonce"` (datagram); the nonce is the derived prefix concatenated with the record
sequence number and is not transmitted.

An application binds its own authentication to the tunnel with an exporter. The exporter secret is
`KDF1( "CH-KEM-Tunnel-Exporter-Secret", master_secret, 32 )`, taken from the master secret at the end of the
handshake. An export of `n` bytes is
`KDF( "CH-KEM-Tunnel-Exporter", [ exporter_secret, label, context, n as uint32 ], n )` with a non-empty
label. The length is an input, so a short export is never a prefix of a longer one. The exporter secret does
not change at a rekey, so a value bound earlier stays valid for the life of the session. An exported
value has no forward secrecy beyond the first session keys. A nil and an empty context give the same bytes.
Both transports use it unchanged.

### 5.5 Optional authentication (opt-in)

- **Static-key server pinning.** The client encapsulates to a pinned server static key (in that key's own
  suite, independent of the negotiated ephemeral suite) and folds the result:
  `master_secret = KDF( "CH-KEM-Tunnel-Authentication", [ ss, static_secret ], 32 )`. Only the holder of the
  matching private key derives the same secret; a wrong pin fails closed at the Finished MAC. The client is the
  encapsulator for this leg, so it binds its own role, `0x01`, and the server decapsulates with the same value
  (the ephemeral leg of Section 4.1 is the opposite: the server encapsulates and both bind `0x02`). A server
  holding a static key that receives a ClientHello with `static_flag` 0 does not continue: it answers with a
  fatal alert (Section 7) and sends no ServerHello, which tells a prober that the server requires a pin. The
  pin and key files `quantum-tunnel keygen` writes are base64 text: the `.key` file holds
  `suite(2) || seed`, with a 96-byte seed for CH-KEM-v1 (X25519 scalar, then the 64-byte ML-KEM key seed) and a
  32-byte seed for X-Wing, and the `.pub` file holds `suite(2) || public key` (1,600 bytes for CH-KEM-v1, 1,216
  for X-Wing). The suite id is the key's own and is independent of the negotiated ephemeral suite.
- **Pre-shared key (mutual).** When both peers hold a PSK and the client advertises the matching identity
  (the `psk_flag` field of the ClientHello, Section 5.1), the PSK folds after any static fold:
  `master_secret = KDF( "CH-KEM-Tunnel-PSK", [ master_secret_so_far, psk ], 32 )`, with the two inputs in that
  order and `psk` the 32-byte key. The identity is a label that selects the key; it is not an input to the
  derivation. An unknown or absent identity means no fold, so a client that
  expected a PSK fails closed at the Finished MAC with no identity oracle. A responder may keep one PSK per
  client identity (a lookup) and may require a PSK. Under require, a client with no identity or an unknown one
  is not refused early: the responder folds a random key of the same size, so the handshake costs the same and
  fails at the Finished MAC, indistinguishable by response or timing from a client holding the wrong key.

Both folds occur before key derivation and the Finished MAC, so they authenticate the whole handshake.

## 6. Cipher suites (AEAD)

| CipherSuite | AEAD | FIPS-approved |
| ----------- | ---- | ------------- |
| 0x0001 | AES-256-GCM (NIST SP 800-38D) | yes |
| 0x0002 | ChaCha20-Poly1305 (RFC 8439) | no |

The ClientHello lists supported cipher suites; the responder selects one and echoes it in ServerHello. The
FIPS build restricts selection to AES-256-GCM.

## 7. Record layer (data plane)

After the handshake, application data flows as encrypted records under the traffic keys (Section 5.4).
Each direction has its own key and 4-byte nonce prefix.

A Data record (type 0x10) on the stream is:

```
0x10 || len32(8 + |aead_ct|) || seq(8) || aead_ct
```

where `seq` is the 64-bit big-endian record sequence number (global and monotonic within the session) and
`aead_ct` is the AEAD seal of the application plaintext. The 12-byte AEAD nonce is
`nonce = nonce_prefix(4) || seq(8)`; the prefix derives from the master secret (Section 5.4) and is never
transmitted, so the receiver reconstructs the nonce from the on-wire `seq` and its own derived prefix. The
AAD is the 8-byte big-endian `seq`. The sequence number therefore both names the nonce and is
authenticated, so a record cannot be given a different number.

Replay protection: the receiver tracks a 1024-bit sliding window over `seq`; a sequence below the window
(too old) or already seen is rejected. The window persists across a rekey (the trial-decrypt cipher
promotion of Section 8 does not reset it), so a replay of a rekey-boundary record fails.

Order: the receiver requires each record, rekey records included, to carry the number after the previous one, starting at 0. The check follows authentication, so a forged record cannot move the counter. A record with any other number ends the tunnel, so the receiver detects a deleted or reordered record. The close record below carries the next number too, so between 6.1 peers it also shows that no record before it is missing.

Rekey record type: a data record's AAD is `seq` alone. The record type byte travels in the clear. Between peers
that both announce minor 2 or higher, a Rekey record's AAD is `0x11 || seq(8)`, so a relay cannot turn it into a
data record. With a 6.1 or 6.0 peer the Rekey record keeps the AAD `seq`. That connection does not have this
protection.

Key wear: an epoch's key seals at most `MaxPacketsBeforeRekey` (2^28) records. The implementation starts a
rekey well before that; reaching the cap aborts rather than overrunning the key's safe usage.

Sequence numbers start at 0 in each direction. The first data record a sender emits carries `seq` 0.

Keepalive and shutdown: Ping (0x12) / Pong (0x13) keepalives, the Close record (0x14) and an Alert (0xF0) all share
the framing of the record layer.

An endpoint whose peer announced minor 1 or higher ends a stream with a Close record:
`0x14 || len32(8 + 16) || seq(8) || tag(16)`. It is the AEAD seal of an empty plaintext under the current send key,
with the next record number and the nonce of Section 7. Its AAD is `0x14 || seq(8)`, so a data record, whose AAD is
`seq` alone, cannot be retyped into one. A receiver of such a peer reports a clean end only for a Close record that
authenticates and is next in turn. A `close_notify` alert, a Close without a record number, or a connection that ends
first is a truncated stream. The sender gives the record up to 5 seconds to leave, so a receiver that is behind still gets it. Each side learns the other's version from the hellos, which the transcript covers.

With a 6.0 peer an endpoint sends the `close_notify` alert, and a `close_notify`, a Close type or the end of the
connection all mean closed. That close carries no authentication.

A rekey record or a pong can arrive after the sender closed. Closing the socket on it would reset the connection and drop
data still on the way. So when a rekey or a ping is unanswered, or when the responder's session is due for one within 30
seconds, `Close` half-closes the connection after the notice, discards what arrives and closes when the peer does,
after 30 seconds at most. At most 128 sockets wait like this at once; past that `Close` closes at once.

This covers the records a side can foresee. A rekey or a ping the other application starts by itself can still reach a
closed socket, as can a rekey record when the receiver falls more than 30 seconds behind the close. The connection then
resets and the receiver gets an error with less than was sent, while the sender may have seen none.

An Alert is framed like any message and sent in the clear, not under the traffic key, both during the handshake
and after it. Its payload is `level(1) || code(1) || len8 text || text`. Levels: `0x01` warning, `0x02` fatal.
Codes: `0x01` unexpected message, `0x02` bad ciphertext, `0x03` handshake failure, `0x04` unsupported version,
`0x05` unsupported cipher, `0x06` decryption failed, `0x07` internal error, `0x08` close notify. A graceful close
is level `0x01`, code `0x08`, text `connection closed`; a failed handshake is level `0x02`, code `0x03`, text
`handshake failed`. Alert text stays generic so a prober learns nothing.

## 8. Rekey (key rotation with forward secrecy)

A long-lived session rotates keys before the per-epoch limit. A rekey is a fresh KEM exchange ratcheted
into the current master secret, so it is forward-secret in the symbolic model (claims register, C-09). That it
stays secure if either the old master or the fresh KEM holds is argued, not proven.

Stream rekey:

1. The initiator generates a fresh KEM key pair in the session's suite and sends its public key plus an
   activation sequence (`current_send_seq + 16`, leaving room for in-flight records) in a Rekey record
   (type 0x11) sealed under the current key. The inner payload is `len16(|pubkey|) || pubkey ||
   activation_seq(8)`.
2. The responder encapsulates to the fresh public key, derives
   `new_master = KDF("CH-KEM-Tunnel-Rekey", [ old_master, fresh_kem_secret ], 32)`, derives new traffic
   keys, and returns the KEM ciphertext sealed under the current key.
3. The initiator decapsulates and computes the same `new_master`. The responder switches its send cipher
   after sending the response; the initiator switches on processing it.

The receiver promotes keys by trial decryption: it keeps the current and the pending cipher and accepts a
record under whichever opens it, so a record straddling the activation boundary is not lost. The replay
window carries across the promotion (Section 7).

Datagram rekey uses dedicated message types (DatagramRekeyInit 0x15, DatagramRekeyResponse 0x16) and is
epoch-based: each rekey increments the epoch, the new keys derive from `new_master` as above, and the
per-frame AAD binds the epoch, so a cross-epoch replay fails.

### 8.1 AEAD usage limits

One key must not seal or reject too much. The limits come from the CFRG AEAD usage-limits draft (draft-irtf-cfrg-aead-limits) and RFC 9001 section 6.6.

- Confidentiality of AES-GCM: the advantage is at most (s + q + 1)^2 / 2^129, with s the 16-byte blocks of plaintext and associated data and q the messages under one key. TLS 1.3 aims for 2^-60, which holds while s + q + 1 is at most 2^34.5. A datagram key at its hard cap of 2^28 packets of at most 1,200 bytes reaches about 2^34.27 (advantage about 2^-60.5). A stream key at its cap of 2^36 bytes reaches about 2^32.17 (about 2^-64.7). A test fails if a cap or the datagram size grows past the bound (C-22).
- Integrity: a forged datagram that fails authentication is a forgery attempt. A datagram session counts failures across all epochs, data frames and rekey control messages alike, and closes at the RFC 9001 integrity limit of the session's AEAD: 2^36 for ChaCha20-Poly1305, 2^52 for AES-GCM (C-21). The stream transport needs no counter: the first record that fails a check closes the tunnel without a close notice, so one tunnel gives an attacker one attempt. A read timeout between records does not close it. A timeout partway through a record loses the position in the stream, so close and dial again.
- ChaCha20-Poly1305 confidentiality needs no packet limit at these sizes (RFC 9001 gives 2^62).

## 9. Datagram transport

The datagram (UDP) transport carries the same handshake and record semantics over an unreliable, unordered
medium, adding fragmentation, reassembly, and return-routability anti-DoS. Full detail is in
`docs/datagram-transport.md` and `docs/datagram-dos.md`; the wire-relevant points:

- MTU budget 1200 bytes per datagram. A logical handshake message larger than one datagram is split into
  fragments, each carrying `senderIndex`, `msgType`, `fragOffset`, `fragLength`, `totalLength`, and an
  optional cookie, and reassembled from a per-message coverage map. The reassembler bounds the declared
  total size (`DatagramMaxHandshakeMessageSize`, 4096), the concurrent in-progress messages per source,
  and a per-message timeout.
- Return-routability cookie: under half-open pressure the responder answers an unknown source with a
  stateless Retry frame carrying a cookie the initiator must echo in its next ClientHello, proving it can
  receive at its claimed address before the responder commits handshake state. The Retry is sent only when
  the triggering datagram is at least as large as the Retry, so it cannot amplify.
- Anti-amplification: until an address completes the handshake, the responder sends it at most three times the
  handshake bytes it received from that address (a message another address sends to the same index adds nothing). The count covers the cached flight and every timer retransmit, in
  wire bytes (a padded frame costs a full datagram). A ClientHello the initiator retransmits is new input. After it sends ClientFinished, an initiator sends it again
  four times on its handshake backoff, so a lost ClientFinished does not depend on the responder's retransmits.
- Records use the same `nonce_prefix || seq` AEAD nonce (the datagram prefix label, Section 5.4) with the
  epoch bound into the AAD (Section 8). Optional per-frame padding to the MTU resists traffic-analysis
  fingerprinting, and an authenticated source-address change (roaming) is accepted without a new handshake.
- The header's `senderIndex` sits outside the handshake's authentication. Each side therefore also sends its
  index inside its Finished message (Section 5.1), where the AEAD covers it. A receiver that finds it there sends to
  that index, whatever later headers say. The header decides before that message. It also decides for a peer
  that sends no index.
- An endpoint drops a Finished message whose header `senderIndex` differs from that of every accepted ClientHello
  or ServerHello from the peer. A ServerFinished that arrives before the ServerHello is held and used only if the
  two headers name the same index. An endpoint records four indices and then accepts a Finished with any, so copies
  of a Hello cannot lock the peer out. With a peer that sends no index in its Finished, an attacker who adds a copy
  of a Hello and one of a Finished, both naming the same index, can redirect one direction of the session.
- CLOSE is not acknowledged, so closing a connection sends it three times. A session also ends on the peer's CLOSE, at
  the forgery limit, when the endpoint closes or when it sits idle for 120 s (below).
- PING (frame type 0x05) and PONG (0x06) exist from 6.3. Both use the common header with an empty sealed body, like CLOSE,
  and pass the same authentication and replay checks. An endpoint answers each fresh PING with one PONG and never answers
  a PONG. It sends a PING only to a peer that announced 6.3 or later, while application data waits for an answer and
  the peer has been silent for at least 30 s. It checks every 30 s. For such a peer only fresh authenticated DATA,
  PING and PONG frames from it count. The 120 s run from the last such frame or, if data waits, from the first
  send after it. A peer that has gone therefore costs one timeout plus at most one check. For an older peer the timer counts
  datagrams in both directions, so a sender stays open while it keeps sending: close it from the application.

## 10. Key-schedule labels (domain separation)

All labels are ASCII. `KDF` and `TH` are defined in Section 2.

| Label | Use |
| ----- | --- |
| `CH-KEM-v1-SharedSecret` | CH-KEM-v1 combiner output (Section 4.1) |
| `CH-KEM-Tunnel-ClientFinished` / `CH-KEM-Tunnel-ServerFinished` | Finished verify_data (Section 5.3) |
| `CH-KEM-Tunnel-Handshake` | handshake key + IV derivation |
| `CH-KEM-Tunnel-Traffic` | traffic key derivation |
| `CH-KEM-Tunnel-Stream-Nonce` / `CH-KEM-Tunnel-Datagram-Nonce` | per-direction AEAD nonce prefixes |
| `CH-KEM-Tunnel-Authentication` | static-key auth fold (Section 5.5) |
| `CH-KEM-Tunnel-PSK` | pre-shared-key fold (Section 5.5) |
| `CH-KEM-Tunnel-Rekey` | rekey secret derivation (Section 8) |
| `CH-KEM-Tunnel-Exporter-Secret` / `CH-KEM-Tunnel-Exporter` | exporter secret and exported keying material (Section 5.4) |

## 11. Conformance

A conforming implementation MUST implement CH-KEM-v1 (0x0001), reject a peer with a different major wire
version, and bind the negotiated suite, versions, and transcript into the Finished MAC as in Section 5. It
SHOULD implement HelloRetryRequest (Section 5.2) so it can negotiate with a peer that leads with a
different suite. The X-Wing suite (0x0002) MUST be byte-exact with draft-connolly-cfrg-xwing-kem; the
implementation gates it against the published X-Wing test vectors (the SHAKE-128 digest of the spec
vectors) and against the three vectors printed in Appendix C of draft revision 11 (September 2026), as
conformance checks. The draft is still moving, so a later revision can change the vectors.

Published known-answer vectors live in `testdata/conformance/vectors.json` (see
`testdata/conformance/README.md`). They cover the KEM suites (seed to public key; encapsulation coins to
ciphertext and shared secret), the combiner, the key schedule and Finished verify_data, the authentication
folds, the wire encoding of each handshake message, and the record layer. The vectors are reproducible from
this specification plus FIPS 203, RFC 7748, FIPS 202, and the X-Wing draft, so an independent implementation
can validate against them byte-for-byte.

## 12. Normative references

- FIPS 203 - Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM).
- FIPS 202 - SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (SHA3-256, SHAKE-256).
- RFC 7748 - Elliptic Curves for Security (X25519).
- draft-connolly-cfrg-xwing-kem - X-Wing: general-purpose hybrid post-quantum KEM.
- RFC 8446 - The Transport Layer Security (TLS) Protocol Version 1.3 (Section 4.4.1 synthetic message hash).
- NIST SP 800-38D - Galois/Counter Mode (AES-256-GCM).
- RFC 8439 - ChaCha20 and Poly1305 for IETF Protocols.

See also `docs/DESIGN_INFLUENCES.md` Section 2.8 for the hybrid-KEM combiner direction.
