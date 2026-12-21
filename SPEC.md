# ANS Swift SDK Specification

This package exposes one library product, `ANS`.

| Item | Requirement |
| --- | --- |
| Swift tools version | 6.4 snapshot `2026-07-17` or newer compatible 6.4 snapshot |
| Product | `ANS` |
| Module | `ANS` |
| Namespace style | Module namespace, no wrapper `ANS` type |
| Core dependency | `swift-crypto` |
| Test framework | Swift Testing |
| File naming | Primitive names without redundant package prefixes |

## Runtime Shape

```mermaid
flowchart LR
  App["Application / firmware / WASM host"] --> ANS["ANS module"]
  ANS --> Values["Name, Host, Version, Fingerprint"]
  ANS --> Evidence["Badge, Outcome, Verifier"]
  ANS --> Cache["Cache"]
  ANS --> Protocols["Transport, Registry, TransparencyLog"]
```

The core must compile for Apple platforms, WebAssembly, and Embedded-oriented
Swift SDKs. The core must not require URLSession, FoundationNetworking,
DispatchQueue, or platform certificate stores.

## Foundation Compatibility

| Environment | Behavior |
| --- | --- |
| `FoundationEssentials` available | Use it for `Bytes`, Data interoperability, and JSON APIs |
| `Foundation` available | Compile the same surface against Foundation |
| Neither available | Use array-backed `Bytes`; Data and JSON APIs are unavailable |

Embedded Swift does not expose `Codable`, `Encoder`, or `Decoder`. For that
reason JSON conveniences and Codable conformances are compiled only outside
Embedded. Embedded keeps the same validated values and synchronous local badge
verification path.

| API surface | Apple / WASM | Embedded |
| --- | --- | --- |
| Values | available | available |
| `Bytes` storage and zero-copy slices | available | available |
| `Fingerprint.sha256(bytes:)` | available | available |
| `Fingerprint.sha256(der:)` | available when Data exists | available when Data exists |
| Codable conformances | available | unavailable |
| JSON helper | available | unavailable |
| Async capability protocols | available | available |
| `BadgeVerifier` | available | available |
| `Cache` | available with `Mutex` | available with the same `Mutex` contract and injected monotonic time |
| `Caching` protocol | available | available |
| Concrete Foundation/JSON clients | available when serialization exists | unavailable |
| SCITT policy and verification protocols | available | available |

## Core Types

| Type | Responsibility |
| --- | --- |
| `Bytes` | Shared owned binary storage with bounded zero-copy slices |
| `Version` | Numeric `major.minor.patch` version |
| `Host` | Strict FQDN validation |
| `Name` | `ans://{host}` or `ans://v{major}.{minor}.{patch}.{host}` identifier (ANS-2) |
| `URI` | Portable URI authority parser for endpoint and transport values |
| `Fingerprint` | Canonical certificate fingerprint, currently `SHA256:<hex>` |
| `WireValue` | Unknown-preserving protocol string value |
| `Badge` | Current ANS evidence for a host |
| `Outcome` | Typed verification result |
| `Cache` | TTL and stale-retention cache for badge evidence |
| `FailurePolicy` | Infrastructure-failure behavior for async verification |

## Verification

`BadgeVerifier` performs synchronous local verification from already supplied
evidence. `Verifier` is an actor because it crosses an async evidence-provider
boundary.

```mermaid
flowchart TB
  Host["Host"] --> Badge["Badge"]
  Fingerprint["Server fingerprint"] --> Badge
  Badge --> Status["Status check"]
  Status --> Match["Fingerprint match"]
  Match --> Outcome["Outcome"]
```

`Verifier` checks fresh cached badges before calling `BadgeProviding`. A
fingerprint mismatch in cache does not reject immediately; it triggers a fresh
provider lookup so certificate rotation can recover. If the provider throws,
`FailurePolicy.failOpenWithCache` may accept a stale cached badge only after the
badge is re-verified against the requested host and fingerprint.

Successful outcomes carry explicit `Outcome.Evidence`: `.pki`, `.badge`, or
`.scitt`. Degraded outcomes retain any evidence that was actually verified.
The verification tier is derived from that evidence; infrastructure fail-open
without evidence does not claim badge verification.

`Cache` stores entries by host and by host-version. Defaults align with the Go
and Rust SDKs: 1000 entries, 5 minute TTL, 1 minute refresh threshold, and 10
minute stale retention. Every target stores the same `State` in
`Synchronization.Mutex<State>` and uses the same `withLock` read and mutation
entry points because the critical section is short and contains no suspension.
The bounded cache indexes are array-backed because the pinned Swift 6.4
regular-WASI runtime traps when allocating `Dictionary` storage for the ANS
composite entry types; `maxEntries` bounds the linear scan cost.
The fixed Embedded SDK does not expose `ContinuousClock`, so Embedded hosts
supply monotonic nanoseconds for TTL behavior without weakening synchronization.
The Embedded initializer requires that clock explicitly and has no frozen-time
fallback. Manual refresh callbacks return typed `Result` failures on every
target. The convenience background timer remains outside Embedded because the
fixed SDK does not expose a sleeping clock API. A
refresh replaces an entry only when the entry generation captured before the
await is still current.

## Protocol Boundaries

All throwing protocol requirements use `throws(ANSFailure)`. Concrete parsing,
validation, certificate, cryptographic, SCITT, HTTP, and serialization errors
are preserved as distinct enum cases. External implementations can convert a
dependency error with `ANSFailure(capturing:)`; this conversion never changes a
failure into a success value.

| Protocol | Capability |
| --- | --- |
| `BadgeProviding` | Fetch current badge evidence for a host (`VersionedBadgeProviding`, `MultiBadgeProviding` for multi-agent hosts) |
| `Caching` | Cache abstraction with the same Sendable and synchronization contract on every target |
| `Transport` | Send runtime-provided HTTP-like requests |
| `Registry` | Registry workflow boundary |
| `TransparencyLog` | Transparency-log evidence boundary |

Concrete network, DNS, certificate, and storage adapters can be added without
changing domain values.

## Cross-Language Feature Inventory

The Swift surface is derived from the public Go, Rust, Java, registry, and
transparency-log implementations. Package-manager repositories are not protocol
SDKs and are intentionally excluded.

| Feature group | Go | Rust | Java | Registry/TL spec | Swift surface |
| --- | --- | --- | --- | --- | --- |
| Core ANS values (`Name`, `Host`, `Version`, fingerprint) | yes | yes | yes | yes | `Name`, `Host`, `Version`, `Fingerprint` |
| Endpoint/function/registration models | yes | yes | yes | yes | `Endpoint`, `Function`, `Registration` |
| Legacy registry workflow | yes | yes | yes | v1 | `Registry` / `RegistryClient` |
| v2 agent management | spec | spec | spec | `/ans/agents` | `registerAgent`, multi-status/host `listAgents`, `agentDetails`, v2 validation, v2 revoke |
| Certificate retrieval and CSR status | yes | yes | yes | v1/v2 | `Certificate`, `CSR`, `submitCSR`, `csrStatus` |
| Server certificate renewal | spec | spec | spec | v2 | `Renewal`, `submitServerCertificateRenewal`, status, cancel, verify ACME |
| Verified Identity management | spec | spec | spec | v2 optional | `Identity.ChallengeRound`, `Identity.Details`, register/list/rotate/verify/revoke/link/unlink |
| Registry event stream | yes | yes | yes | v1 | `Event`, `EventPage` |
| DNS badge discovery | yes | yes | yes | ANS-3 | `BadgeRecord`, `BadgeDiscovery`, `DNSResolving` |
| RA badge and trusted RA URL validation | yes | yes | yes | ANS-3 | `BadgeURLValidator`, `_ra-badge` source |
| DANE/TLSA | yes | yes | yes | ANS-3 | `TLSARecord`, `DANE`, `DANEPolicy` |
| Certificate identity extraction | yes | yes | yes | ANS-2 / ANS-6 | `CertificateIdentity` (DER X.509 SAN, validity, KeyUsage, EKU, SPKI, RFC 9525 wildcard) |
| Badge cache with stale retention | yes | yes | yes | verifier behavior | `Cache`, `Caching` |
| Server/client badge verification | yes | yes | yes | ANS-2/3/5/6 | `BadgeVerifier`, `Verifier` (`expectedAgentID`, `expectedName`, multi-badge hosts) |
| SCITT headers | yes | yes | yes | ANS-6 / TL v2 | `SCITTHeaders`, `Response.headerList` (duplicate-header rejection, size bounds) |
| SCITT COSE/CBOR receipt verification | yes | yes | yes | ANS-6 / TL v2 | `COSESign1` (tag 18), `CBOR`, `SCITTVerifier`, `MerkleProof` (RFC 9162) |
| SCITT status-token verification | yes | yes | yes | ANS-6 / TL v2 | `StatusTokenPayload`, `VerifiedStatusToken` |
| SCITT root-key store | yes | yes | yes | ANS-6 `/root-keys` | `RootKey`, `SCITTKeyStore` (key-hash recomputation, SPKI collision detection) |
| SCITT verification policy modes | yes | yes | yes | ANS-6 §5.2 | `SCITTPolicy`, `ReceiptPolicy` (strict forged-receipt rejection) |
| SCITT artifact/key caches | yes | yes | yes | verifier behavior | `SCITTReceiptCache`, `SCITTStatusTokenCache`, `SCITTVerificationCache`, `SCITTRefreshableKeyStore` |
| Agent-side outgoing SCITT headers | yes | yes | yes | verifier behavior | `SCITTHeaderSupplier`, `SCITTOutgoingHeaders` |
| Application-layer client identity (Method B / DPoP) | spec | spec | spec | ANS-6 §7 / RFC 9449 | `DPoP.Signer`, `DPoP.Verifier`, `DPoP.VerifiedCaller`, `DPoPReplayCache`, `DPoPError` |
| Agent HTTP client with post-response verification | yes | partial | yes | verifier behavior | `AgentClient` |
| Transparency badge/audit/checkpoint/schema | yes | yes | yes | `/v1/agents`, `/v1/log` | `TransparencyLogClient` |
| Transparency receipts/status/root keys | yes | yes | yes | `/receipt`, `/status-token`, `/root-keys` | `receipt`, `statusToken`, `rootKeys` |
| Transparency identity reads | spec | spec | spec | `/v1/identities` | `identityBadge`, `identityAudit`, `identityReceipt`, joins |
| C2SP checkpoint and tiles | spec | spec | spec | `/checkpoint`, `/tile/*` | `rawCheckpoint`, `tile`, `entryTile` |
| EC key generation | yes | examples/tests | yes | registration support | `KeyGenerator.p256/p384/p521` |
| Server and identity CSR generation | submit only | submit only | yes | registration support | `CSRGenerator.serverCSR`, `identityCSR` |

## Registry Surface

`Registry` is the authenticated management boundary. It covers both the current
v1 Go/Rust client surface and the v2 optional management surfaces defined in
the registry OpenAPI contract.

```mermaid
flowchart TB
  Registry["Registry"] --> Agent["Agent registration"]
  Registry --> Certificate["Certificates and CSR status"]
  Registry --> Renewal["Server renewal"]
  Registry --> Identity["Verified Identity"]
  Registry --> Events["Events and revocation"]
```

| Operation family | Swift API |
| --- | --- |
| Register and validate agent | `register`, `challengeDetails`, `verifyACME`, `verifyDNS` |
| v2 agent management | `registerAgent`, `listAgents`, `agentDetails`, `validateRegistration`, `startDomainValidation`, `verifyDomainChallenge`, `verifyDNSRecords`, `revokeAgent` |
| Discover registered agents | `agent`, `search`, `resolve` |
| Certificates | `certificates`, `submitCSR`, `csrStatus`, `agentCertificates`, `submitAgentCSR`, `submitIdentityCertificate`, `retireCertificate`, `agentCSRStatus` |
| Server renewal | `submitServerCertificateRenewal`, `serverCertificateRenewalStatus`, `cancelServerCertificateRenewal`, `verifyRenewalACME` |
| Verified Identity | `registerIdentity`, `listIdentities`, `identity`, `rotateIdentity`, `verifyIdentityControl` (signed proofs & Ethereum EIP-191/EIP-712), `revokeIdentity`, `linkIdentity`, `unlinkIdentity` |
| Lifecycle | `events`, `revoke` |

`URI.appending(path:)` preserves a base path. This is required because v2
registry deployments use a base URI such as `https://host/v2` with paths under
`/ans/...`.

The v2 registration DTO carries `discoveryProfiles` (defaulting to `ANS_DNSAID`
when omitted), optional `version`, and optional Identity BYOC fields
(`identityCertificatePEM`, `identityCertificateChainPEM`), while v1 remains
pinned to `ANS_TXT` and requires `version` and `identityCsrPEM`. Endpoint
`metaDataHash` is preserved in both request and response directions.
`listAgents` emits repeated `status` query items and the `agentHost` exact-match
filter defined by the v2 contract.

## Transparency Log Surface

`TransparencyLog` exposes verifier reads only. It does not include producer or
admin ingest routes.

| Operation family | Swift API |
| --- | --- |
| Agent badge and audit | `badge(for:)`, `audit` |
| Agent SCITT artifacts | `receipt`, `statusToken` |
| Log metadata | `checkpoint`, `checkpointHistory`, `schema` |
| C2SP artifacts | `rawCheckpoint`, `rootKeys`, `tile`, `partialTile`, `entryTile`, `partialEntryTile` |
| Identity public reads | `identityBadge`, `identityAudit`, `identityReceipt` |
| Identity computed joins | `identityAgents`, `agentIdentities`, `agentIdentityHistory` |

Identity badge and audit reads use `TransparencyRecord` rather than `Badge`
because identity events are not guaranteed to carry agent host and certificate
fields.

## Crypto Surface

The crypto surface is intentionally small and registration-focused. It has no
file I/O requirement and can be used by WASM hosts and embedded firmware that
provide entropy through Swift Crypto.

| Type | Responsibility |
| --- | --- |
| `KeyGenerating` | Abstract key-generation boundary |
| `KeyGenerator` | Default EC signing key generator |
| `KeyPair` | P-256, P-384, or P-521 signing key pair with DER/PEM views |
| `CSRGenerating` | Abstract CSR-generation boundary |
| `CSRGenerator` | PKCS#10 server and identity CSR generation |
| `CertificateSigningRequest` | DER plus PEM representation |

Server CSRs include CN and DNS SAN for the agent host. Identity CSRs include CN,
DNS SAN, and URI SAN carrying the `ans://v{version}.{host}` name.

RSA key generation exists in the Go and Java utilities for legacy
interoperability. The common Swift core exposes EC signing keys because they are
the cross-runtime path needed for ANS CSRs and SCITT verification. A platform
adapter can add RSA without changing `Registry` or `CSRGenerating`.

## SCITT Operational Surface

SCITT verification has two cache layers:

```mermaid
flowchart LR
  Headers["SCITT headers"] --> Content["Status-token cache plus optional receipt cache"]
  Content --> Outcome["Certificate + token + optional receipt outcome cache"]
  Root["Root keys"] --> Refresh["Refreshable key store"]
  Supplier["Header supplier"] --> Headers
```

| Surface | Responsibility |
| --- | --- |
| `SCITTReceiptCache` | Agent-keyed verified receipt cache with fixed TTL |
| `SCITTStatusTokenCache` | Agent-keyed verified status-token cache using token `exp` |
| `SCITTVerificationCache` | Verifier-side content and outcome cache |
| `SCITTRefreshableKeyStore` | Static or refreshable root-key lookup with cooldown-gated refresh |
| `SCITTHeaderSupplier` | Fetch, verify, cache, and expose an agent's own outgoing SCITT headers |
| `SCITTPolicy` | Select fallback, required-SCITT, or badge-first enhancement verification |

`X-ANS-Status-Token` is the minimum SCITT proof for a connection.
`X-SCITT-Receipt` is optional and upgrades the proof when present, but receipt
absence must not invalidate an otherwise valid status token.

Receipt handling has three explicit policies: optional enhancement, strict
validation when presented, and required presence. All `SCITTPolicy` modes use
strict-present semantics when a receipt is supplied, because presented SCITT
evidence that fails signature, Merkle proof, subject, or same-TL checks must
reject rather than silently downgrade (ANS-6 §5.2, §9.7). A full-SCITT result
requires the verified receipt event's `ansId`, `ansName`, and trusted TL origin
to match the verified status token. Outcome cache keys preserve the exact
token/receipt evidence tuple, so a full receipt result cannot elevate a later
token-only connection.

Badge fallback is allowed when SCITT headers are completely absent or no SCITT
verifier is configured. Once SCITT evidence is presented to a configured
verifier, a status-token failure is final and cannot downgrade to badge.
Outgoing suppliers emit a receipt only alongside a fresh, subject-matching
status token.

SCITT caches use `Mutex` because they are short in-memory critical sections
with no suspension. `SCITTHeaderSupplier` uses an actor because it fetches
artifacts and verifies them asynchronously. Root-key lookup remains synchronous
behind `Mutex`, while a dedicated actor single-flights network refreshes.
The SCITT caches use bounded array-backed entries to avoid the same pinned
regular-WASI `Dictionary` runtime defect while preserving insertion-order
eviction.

### Shared-state review matrix

| Logical state | Native storage / isolation | WASM storage / isolation | Embedded storage / isolation | Read / mutation / release |
| --- | --- | --- | --- | --- |
| Badge cache | `Mutex<Cache.State>` | `Mutex<Cache.State>` | `Mutex<Cache.State>` | `withLock` helpers / `withLock` helpers / owner lifetime |
| SCITT receipt cache | `Mutex<State>` | `Mutex<State>` | API unavailable | `withLock` / `withLock` / owner lifetime |
| SCITT status-token cache | `Mutex<State>` | `Mutex<State>` | API unavailable | `withLock` / `withLock` / owner lifetime |
| SCITT verification cache | `Mutex<State>` | `Mutex<State>` | API unavailable | `withLock` / `withLock` / owner lifetime |
| SCITT key refresh | actor plus `Mutex<State>` snapshot | actor plus `Mutex<State>` snapshot | API unavailable | actor access / actor plus `withLock` / task completion |

No mutex critical section performs `await`, I/O, or an external callback.

CBOR and DER readers reject arithmetic overflow, duplicate CBOR map keys, and
non-canonical DER lengths. COSE parsing keeps protected headers, payloads, and
signatures as `Bytes` slices of the original input. Signature verification
streams the CBOR `Sig_structure` into SHA-256 rather than materializing a
concatenated copy. Request, response, certificate, key, SCITT, and transparency
payloads use `Bytes`, so `Data` and `[UInt8]` storage are retained without an
intermediate representation conversion. `copyBytes()` and `detached()` are the
explicit ownership-copy operations. CSR DER encoding computes node lengths
before writing and emits each final buffer once rather than concatenating
intermediate arrays.
