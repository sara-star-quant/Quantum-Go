# Quantum-Go Development Roadmap

**Version:** 4.3
**Last Updated:** 2026-06-20

---

## Current Status: v0.0.40

Pre-1.0 and unaudited. The goal now is a smaller, better evidenced core, not more features: reduce what a reviewer has to trust, then widen adoption. Every item below has a GitHub issue or is a documented decision; items without an issue yet are marked "to file".

### Scope discipline

- **Reviewable core.** The protocol and crypto path (`pkg/chkem`, `pkg/crypto`, `pkg/protocol`, `pkg/tunnel`, `internal`) is about 9,500 lines of Go outside tests, blanks and comments (`scripts/loc.sh`). CI now fails if it passes 10,000. The planned additions (peer identity, exporter, stricter parsing, device keys) come to roughly 700 lines, so the budget leaves about 600 lines of headroom. Lines of code rank last: correctness and clarity first, a small attack surface second, auditability third, performance fourth. A cleaner 9,500 lines beats a cleverer 8,000.
- **Optional layers stay outside that count and out of the core:** `pkg/metrics`, `cmd/`, the forward mode and the benchmarks.
- **No new transports, KEMs, AEADs or authentication systems** until the existing ones have stable failure semantics, tests and a review. Features that would add protocol surface wait for pilot evidence.
- **Not planned:** UDP forwarding and QUIC (TLS 1.3 stacks already carry hybrid post-quantum key exchange), X.509 and enterprise PKI integration, a central policy or key-management service, a managed control plane, signed policy distribution, bridges to IPsec or WireGuard, and session resumption (removed in v0.0.26). These need a customer to ask for them, a separate product boundary and their own security review; none belongs in the core.

### Now: assurance and security evidence

1. Peer identity on the server session: shipped in v0.0.28 ([#232](https://github.com/sara-star-quant/Quantum-Go/issues/232)).
2. Test hardening for the forwarder and close paths: rekey after a peer's EOF, close races on both transports, resets, an early upstream close, a slow reader and SIGHUP end to end shipped in v0.0.31. The accept-loop backoff and a fuzz target for the forwarder's frame handler remain ([#238](https://github.com/sara-star-quant/Quantum-Go/issues/238)).
3. A second implementation checked against the vectors: two spec-only passes are done and fixed spec and vector defects and two server bugs; a real outside implementer stays wanted ([#145](https://github.com/sara-star-quant/Quantum-Go/issues/145)).
4. Formal models: negotiation, downgrade, the rekey ratchet and the datagram cookie are proven or modelled (v0.0.30, [#252](https://github.com/sara-star-quant/Quantum-Go/issues/252)). The replay window stays an abstraction in ProVerif; its stateful model, the KEM binding check and a second verifier are tracked in [#280](https://github.com/sara-star-quant/Quantum-Go/issues/280).
5. Continuous fuzzing: a weekly fuzz workflow with a persisted corpus and a differential ML-KEM target shipped in v0.0.30. OSS-Fuzz needs a significant user base, so it waits for pilots; a fuzz target for every state transition remains ([#253](https://github.com/sara-star-quant/Quantum-Go/issues/253)).
6. Two pilots to learn what blocks adoption ([#240](https://github.com/sara-star-quant/Quantum-Go/issues/240)). The one-page guide and the feedback form shipped in v0.0.32; the pilots themselves depend on outreach.

### Next: contract, strictness and operations

1. A written contract: which API is settled, evolving or internal, the enforced bounds and what each error means ([STABILITY](STABILITY.md), done). Still open: shrinking the exported surface of `pkg/tunnel`. The authentication default and the strict ClientHello shipped in v0.0.29.
2. Strict ClientHello parsing with an explicit extension rule: shipped in v0.0.29 ([#251](https://github.com/sara-star-quant/Quantum-Go/issues/251)).
3. ML-KEM-1024 runs on Go's standard library, inside its FIPS 140-3 module, in `-tags fips` builds (v0.0.30); default builds keep circl because the module costs 1.1 to 1.5x the handshake CPU. X-Wing still uses circl ([#250](https://github.com/sara-star-quant/Quantum-Go/issues/250)). This is the main certification step that is realistic now.
4. The authorize hook for stream listeners ([#233](https://github.com/sara-star-quant/Quantum-Go/issues/233)) and revoke on reload with a session lifetime cap ([#234](https://github.com/sara-star-quant/Quantum-Go/issues/234)) shipped in v0.0.32; the datagram hook is part of [#305](https://github.com/sara-star-quant/Quantum-Go/issues/305). Key exporter ([#235](https://github.com/sara-star-quant/Quantum-Go/issues/235)) remains.
5. Forward operations: the loopback metrics and health endpoint and the graceful drain shipped in v0.0.30 ([#254](https://github.com/sara-star-quant/Quantum-Go/issues/254)), with a Docker Compose demo. Still open: a tested container image and sidecar example, a runbook ([#205](https://github.com/sara-star-quant/Quantum-Go/issues/205)).
6. Evidence for operators: datagram loss visibility ([#195](https://github.com/sara-star-quant/Quantum-Go/issues/195)), handshake latency across cloud zones ([#189](https://github.com/sara-star-quant/Quantum-Go/issues/189)), service levels ([#203](https://github.com/sara-star-quant/Quantum-Go/issues/203)), soak and kernel settings on real clouds ([#204](https://github.com/sara-star-quant/Quantum-Go/issues/204)), path-MTU discovery ([#144](https://github.com/sara-star-quant/Quantum-Go/issues/144)), and shrinking duplicated code ([#192](https://github.com/sara-star-quant/Quantum-Go/issues/192)).
7. Supply chain: shipped in v0.0.28 (signed SBOM per release, reproducible binaries checked in CI, an automatic rerun when a macOS runner is lost). Still open: a second machine confirming a reproduction, and a hermetic toolchain pin.
8. Adoption layers that live outside the audited core (each small, none changes the protocol): a `net.Conn` adapter in its own package so Go services can run HTTP, gRPC and database drivers over a tunnel ([#219](https://github.com/sara-star-quant/Quantum-Go/issues/219), designed around real `net.Conn` semantics: partial reads, deadlines, half-close, concurrency); the Unix-socket listener for the plain side of the forwarder and the `quantum-tunnel inventory` command shipped in v0.0.28.
9. The KEM suite allowlist shipped in v0.0.28, so an operator can require ML-KEM-1024 only. That is the whole of "crypto policy" needed before pilots: a local setting enforced at the handshake, with no distribution service.
10. Client device keys with mutual authentication ([#236](https://github.com/sara-star-quant/Quantum-Go/issues/236)): the one new capability that removes a real risk, because a server holding every client's PSK is a single point of failure. It adds protocol surface, so it starts only with a written spec and a formal model, after the pilots say it is needed.
11. Authenticated close: a close record sealed under the session key, so `Receive` can tell a finished stream from one cut short (protocol 6.1, shipped in v0.0.40, [#397](https://github.com/sara-star-quant/Quantum-Go/issues/397)).

### Later: after pilots or a review

PROXY protocol v2 with identity ([#237](https://github.com/sara-star-quant/Quantum-Go/issues/237)), traffic profiles and labels ([#222](https://github.com/sara-star-quant/Quantum-Go/issues/222)), a gRPC credential on top of the adapter, the two-core stream split ([#193](https://github.com/sara-star-quant/Quantum-Go/issues/193)), HSM-backed keys ([#19](https://github.com/sara-star-quant/Quantum-Go/issues/19)), deployment tooling ([#20](https://github.com/sara-star-quant/Quantum-Go/issues/20)), optional long-horizon KEM suites ([#158](https://github.com/sara-star-quant/Quantum-Go/issues/158)), moving the benchmark and demo commands into their own binary, and X-Wing key reuse ([#239](https://github.com/sara-star-quant/Quantum-Go/issues/239)).

### Third-party review and validation

A paid audit and FIPS 140-3 validation wait until the protocol and API settle. Until then: prepare the audit dossier, ask applied-cryptography researchers for a design review, and apply for a sponsored audit (OSTIF sets a funding goal per project, so it needs sponsors). Using Go's validated module for the primitives is the route we can take without a certificate of our own. Do not claim CNSA 2.0 alignment from ML-KEM-1024 alone: its published suite also names the hash (SHA-384 or SHA-512) and the authentication algorithms, while this protocol derives keys with SHAKE-256 and SHA3-256 and mixes in X25519. Check NSA's own document before any such statement.

Release plans from before 0.0.38, the completed-feature list and the phased UDP plan moved to [ROADMAP_HISTORY.md](ROADMAP_HISTORY.md). It is a record of old plans, not the current one. What shipped in each release is in the [CHANGELOG](../CHANGELOG.md).

---

## Global Compliance & Regulatory Considerations

> **CAUTION**
> **Advisory Only**: The following compliance information is based on public regulatory documentation and is provided for **informational purposes only**. It does **NOT** constitute legal advice. Organizations must consult with their own legal counsel and trade compliance officers before deploying this software.

> **Note for Users**: This section describes regulatory considerations for **users deploying** Quantum-Go in various jurisdictions. As an open-source project publicly available on GitHub, the software may be eligible for export control exemptions under "public domain" provisions in some jurisdictions, but this determination depends on specific circumstances and applicable law.

### Cryptographic Export Controls

#### European Union (Project Origin)
- **Dual-Use Regulation (EU 2021/821)**: Governs encryption exports from EU member states.
- **Open Source Exemption**: Article 2(2) provides a potential exemption for software "in the public domain" (publicly available without restrictions).
- **Status**: Quantum-Go is Apache-2.0-licensed open source on GitHub and may be eligible for this exemption. Deployers should verify applicability with legal counsel.

#### United States
- **EAR (Export Administration Regulations)**: ECCN 5D002 applies to encryption software.
- **License Exception TSU**: Publicly available open-source software may qualify for exemption.
- **For US-based deployers**: Commercial use may require BIS notification; consult compliance counsel.

#### For Users Deploying in Regulated Jurisdictions

The following jurisdictions have specific requirements for **users deploying** encryption software:

#### China
- **Commercial Cryptography Regulations**: Foreign cryptographic products may require certification for commercial use.
- **User Action**: Organizations deploying in China should consult local compliance counsel.

#### Russia
- **FSB Certification**: Required for cryptographic products in certain regulated sectors.
- **User Action**: Quantum-Go is not certified for regulated use in Russia.

#### Australia
- **Defence Trade Controls Act (DTCA)**: Controls supply of DSGL technology.
- **Wassenaar Arrangement**: Australia is a signatory; strong encryption is controlled.
- **User Action**: Deployers should verify DSGL status for their use case.

#### France
- **ANSSI Regulations**: Commercial supply may require declaration or authorization.
- **User Action**: Commercial deployers should verify ANSSI requirements.

#### India
- **Department of Telecommunications (DoT)**: ISP/Telecom licenses may have encryption restrictions.
- **DPDP Act 2023**: Mandates security but government retains decryption/interception powers.
- **User Action**: Deployers should understand "traceability" requirements for substantial intermediaries.

#### Latin America (LATAM)
- **Brazil (ANATEL)**: Act 77/21 prohibits hardcoded keys/backdoors in telecom equipment.
- **Mexico**: Wassenaar signatory with dual-use controls.
- **User Action**: Commercial deployers should verify local requirements.

#### United Kingdom
- **Post-Brexit**: Retained EU Dual-Use Regulation (2021/821).
- **NCSC Guidance**: CPA recommended for government use.
- **User Action**: Open source may be covered by OGEL; commercial use may differ. Verify with legal counsel.

#### Israel
- **Defense Export Control**: Strictly regulated; commercial/defense distinction is critical.
- **User Action**: Defense sector use requires separate licensing.

#### Asia-Pacific (APAC)
- **Japan (METI)**: Encryption is a controlled item under catch-all controls.
- **Singapore**: Strategic Goods (Control) Act applies.
- **User Action**: Commercial deployers should assess licensing requirements.

#### Middle East
- **UAE & Saudi Arabia**: tunnel usage to bypass telecom restrictions is illegal.
- **Data Residency**: In-country data storage often mandated.
- **User Action**: Must not be used to bypass telecommunications regulations.

### Data Sovereignty

- [ ] Add deployment guidance for data residency requirements
- [ ] Document key storage location considerations
- [ ] Add region-specific configuration examples

### Industry Compliance

#### Financial Services
- [ ] PCI DSS compliance documentation
- [ ] SOC 2 Type II relevant controls
- [ ] Banking regulatory alignment (OCC, FCA, MAS)

#### Healthcare
- [ ] HIPAA technical safeguards mapping
- [ ] HITECH Act considerations

#### Government
- [ ] FedRAMP readiness assessment
- [ ] NATO RESTRICTED / EU RESTRICTED suitability

---

## Future Considerations (v1.1.0+)

### Potential Features
- **ML-KEM-768 support** - NIST Category 3 for constrained environments
- **Certificate-based authentication** - X.509 with PQ signatures (ML-DSA)
- **Multi-path transport** - Redundant connections for reliability
- **Hardware acceleration** - AES-NI and AVX optimization verification
- **WebSocket transport** - For firewall traversal

### Research Items
- **ML-DSA integration** - Post-quantum signatures for authentication
- **Hybrid certificates** - Dual classical/PQ certificate chains
- **SLH-DSA (SPHINCS+)** - Stateless hash-based signatures as alternative
- **CH-KEM v2: code-based KEM diversification (HQC)** - Add a third, family-diverse
  KEM member so the cascade is secure if ANY of {structured lattice (ML-KEM),
  code-based (HQC), classical ECDH (X25519)} holds, hedging a hypothetical
  lattice-family break. HQC is NIST's selected code-based backup KEM (March 2025);
  it is the code-based option with workable
  sizes, although its NIST standard is not published yet (Classic McEliece's
  ~1 MB public key is impractical for the datagram handshake; BIKE was not selected).
  Status: (1) the KEM-agility interface in `pkg/chkem` shipped in v0.0.15 (pluggable,
  negotiated suites with CH-KEM-v1 and X-Wing), so adding a third cascade member is
  now a small, well-scoped change, not a refactor. (2) HQC-256 (Category 5) carries a
  ~7 KB public key and ~14.5 KB ciphertext - the datagram handshake would grow from
  ~2 fragments to ~13+, leaning harder on the fragmenter/reassembler and the cap
  (`DatagramMaxHandshakeMessageSize`), and is more loss-sensitive. (3) BLOCKED on the
  primitive: HQC is absent from `cloudflare/circl` (verified against v1.6.3 and `main`),
  so sourcing it needs either CGO (liboqs-go, which breaks the pure-Go release and FIPS
  builds unless build-tagged) or a hand-vetted pure-Go port - both deferred. Revisit when
  circl ships `kem/hqc` or a pure-Go HQC clears an independent audit. X25519 covers only a
  classical weakness in ML-KEM. Against a quantum computer ML-KEM is the only public-key protection,
  so a practical quantum attack on it would leave no public-key fallback. Outside review of the
  November 2026 module-lattice result ([CIRG](https://cirg.org/statements/1/)) puts that attack far
  beyond practical cost for ML-KEM parameters and expects it to improve.

### Adapted Research Directions

Techniques adapted from published PQ cryptography research. See [Design Influences](DESIGN_INFLUENCES.md) for full attribution and differentiation.

| Technique | Target | Source |
|-----------|--------|--------|
| Labeled component hashing (KEM binding) | v0.0.10 | Cremers et al. CCS '24 |
| Two-tier rekey cadence (KDF ratchet + full KEM) | v0.0.11 | Rosenpass (Varner et al.) |
| CPA-only ephemeral KEM for lightweight rekey | v0.0.11 | Kudelski/Stebila-Mosca |
| Formal verification in ProVerif/Tamarin | v0.1.0 | Lafourcade et al. USENIX Sec '25 |
| 3-message handshake optimization (done, protocol 6.0) | Unreleased | Schwabe et al. IEEE S&P '21 |
| Stateless responder / DoS resilience cookie | v1.0.0+ | Rosenpass biscuit pattern |
| Hybrid KEM combiner interop: X-Wing opt-in (shipped v0.0.15); default stays CH-KEM-v1 | decided | X-Wing (Barbosa et al. '24), CFRG hybrid-KEM drafts |

---

## Contributing

See [CONTRIBUTING.md](../CONTRIBUTING.md) for development setup and contribution guidelines.

When picking up a task:
1. Create an issue or comment on existing one
2. Create a feature branch from `develop`
3. Implement with tests
4. Submit PR with description referencing this roadmap

---

*Document Version: 4.2*
*Last Updated: 2026-06-19*
