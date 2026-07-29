# ANS Swift SDK Philosophy

`ans-sdk-swift` is a Swift-native trust SDK for Agent Name Service. The module
name is the namespace, so public types use primitive names such as `Name`,
`Host`, `Verifier`, and `Client`.

```mermaid
flowchart LR
  Values["Validated values"] --> Capabilities["Protocol capabilities"]
  Capabilities --> Effects["Isolated effects"]
  Effects --> Outcomes["Typed outcomes"]
```

## Principles

| Principle | Design consequence |
| --- | --- |
| The module is the namespace | Use `ANS.Name`; use `ANS::Name` only for collisions |
| Values first | Parse protocol evidence into validated value types early |
| Protocol boundaries | External systems are capabilities, not base classes |
| Effects are explicit | Network, DNS, storage, and certificate inspection live behind protocols |
| Portable by default | Core verification does not require URLSession, Dispatch, or platform stores |
| Fail closed | Ambiguous evidence returns typed rejection or absence outcomes |
| Preserve evidence | Fingerprints, wire statuses, and unknown values keep their exact meaning |

## Foundation Model

The `ANS` target is a single shared core. `FoundationEssentials` is the preferred
portable Data and serialization substrate, while `Crypto` supplies portable
hashing and signatures. A `Foundation` import provides the same surface when it
is the available module. SDKs without either surface retain standard-library
array storage through the same `Bytes` value. None of these choices makes
URLSession, FoundationNetworking, or platform certificate stores mandatory.

Binary ownership is explicit. `Bytes` preserves the storage supplied by a host,
and parsers retain bounded views into that storage. A copy is introduced only
when a value must detach from a larger input or an external API requires a new
owned representation. This keeps portability and predictable ownership aligned
instead of treating zero-copy behavior as a platform optimization.

```mermaid
flowchart TB
  Core["ANS core values"] --> Crypto["swift-crypto"]
  Core --> Verify["Badge verification"]
  FoundationEssentials["FoundationEssentials"] --> Bytes["Bytes / Data storage"]
  Foundation["Foundation fallback"] --> Bytes
  Bytes --> JSON["JSON serialization"]
  Runtime["Host runtime"] --> Transport["Transport protocol"]
  Transport --> Core
```

## Operating Sentence

ANS for Swift should be small validated values, protocol-defined capabilities,
portable crypto primitives, and explicit trust outcomes.
