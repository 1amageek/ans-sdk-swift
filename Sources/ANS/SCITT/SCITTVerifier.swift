#if canImport(FoundationEssentials)
import FoundationEssentials
#elseif canImport(Foundation)
import Foundation
#endif

#if !hasFeature(Embedded)
public struct SCITTVerifier: SCITTVerifying, Sendable {
    private let keyLookup: any SCITTKeyLookup
    private let refreshableKeyStore: SCITTRefreshableKeyStore?
    private let currentUnixTime: @Sendable () -> Int64
    private let clockSkewSeconds: Int64

    public init(
        keyLookup: any SCITTKeyLookup,
        clockSkew: Duration = .seconds(60),
        currentUnixTime: @escaping @Sendable () -> Int64 = SCITTVerifier.defaultUnixTime
    ) {
        self.keyLookup = keyLookup
        self.refreshableKeyStore = keyLookup as? SCITTRefreshableKeyStore
        self.currentUnixTime = currentUnixTime
        self.clockSkewSeconds = Self.seconds(from: clockSkew)
    }

    public init(
        rootKeys: [RootKey],
        clockSkew: Duration = .seconds(60),
        currentUnixTime: @escaping @Sendable () -> Int64 = SCITTVerifier.defaultUnixTime
    ) throws(ANSFailure) {
        let keyLookup = try withANSFailure {
            try SCITTKeyStore(rootKeys: rootKeys)
        }
        self.init(
            keyLookup: keyLookup,
            clockSkew: clockSkew,
            currentUnixTime: currentUnixTime
        )
    }

    public init(
        refreshableKeyStore: SCITTRefreshableKeyStore,
        clockSkew: Duration = .seconds(60),
        currentUnixTime: @escaping @Sendable () -> Int64 = SCITTVerifier.defaultUnixTime
    ) {
        self.keyLookup = refreshableKeyStore
        self.refreshableKeyStore = refreshableKeyStore
        self.currentUnixTime = currentUnixTime
        self.clockSkewSeconds = Self.seconds(from: clockSkew)
    }

    public func verifyReceipt(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedReceipt {
        try await withANSFailure {
            let cose = try COSESign1(bytes: bytes)
            guard cose.protectedHeader.vds == 1 else {
                throw SCITTError.invalidToken("SCITT receipt must use RFC9162 vds=1")
            }
            let key = try await key(for: cose.protectedHeader.keyID)
            try cose.verifySignature(with: key)
            if let issuer = cose.protectedHeader.issuer, issuer != key.name {
                throw SCITTError.invalidToken("SCITT receipt issuer does not match trusted key origin")
            }
            let proof = try Self.extractProof(from: cose.unprotected, eventBytes: cose.payload)
            let eventBytes = cose.payload
            let subject = try Self.decodeReceiptSubject(eventBytes)
            return try VerifiedReceipt(
                treeSize: proof.treeSize,
                leafIndex: proof.leafIndex,
                rootHash: proof.rootHash,
                eventBytes: eventBytes,
                subject: subject,
                keyID: cose.protectedHeader.keyID,
                keyOrigin: key.name,
                issuer: cose.protectedHeader.issuer,
                issuedAt: cose.protectedHeader.issuedAt
            )
        }
    }

    public func verifyStatusToken(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedStatusToken {
        try await withANSFailure {
            let cose = try COSESign1(bytes: bytes)
            if let contentType = cose.protectedHeader.contentType,
               contentType != "application/ans-status-token+cbor" {
                throw SCITTError.invalidToken("Unexpected SCITT status token content type: \(contentType)")
            }
            let key = try await key(for: cose.protectedHeader.keyID)
            try cose.verifySignature(with: key)
            if let issuer = cose.protectedHeader.issuer, issuer != key.name {
                throw SCITTError.invalidToken("SCITT status token issuer does not match trusted key origin")
            }
            let payload = try Self.decodeStatusPayload(cose.payload)

            let now = currentUnixTime()
            if now > Self.saturatingAdd(payload.expiresAt, clockSkewSeconds) {
                throw SCITTError.invalidToken("SCITT status token expired")
            }
            if payload.issuedAt > Self.saturatingAdd(now, clockSkewSeconds) {
                throw SCITTError.invalidToken("SCITT status token is not valid yet")
            }
            guard !payload.status.shouldReject else {
                throw SCITTError.invalidStatus(payload.status)
            }

            return try VerifiedStatusToken(
                payload: payload,
                keyID: cose.protectedHeader.keyID.detached(),
                keyOrigin: key.name
            )
        }
    }

    private func key(for keyID: Bytes) async throws(ANSFailure) -> TrustedSCITTKey {
        let first = lookupKey(for: keyID)
        switch first {
        case .success(let key):
            return key
        case .failure(let error):
            guard case .unknownKeyID = error, let refreshableKeyStore else {
                throw .scitt(error)
            }
            _ = try await refreshableKeyStore.refreshIfCooldownElapsed()
            return try withANSFailure {
                try keyLookup.key(for: keyID)
            }
        }
    }

    private func lookupKey(for keyID: Bytes) -> Result<TrustedSCITTKey, SCITTError> {
        do {
            return .success(try keyLookup.key(for: keyID))
        } catch {
            return .failure(error)
        }
    }

    private static func extractProof(from unprotected: CBOR.Item, eventBytes: Bytes) throws(SCITTError) -> (
        treeSize: UInt64,
        leafIndex: UInt64,
        rootHash: Bytes
    ) {
        guard case .map(let map) = unprotected.value,
              let vdp = map[.int(396)],
              case .map(let proofMap) = vdp.value else {
            throw .invalidToken("SCITT receipt missing VDP proof")
        }
        guard let treeSize = proofMap[.int(-1)]?.value.uint64Value,
              let leafIndex = proofMap[.int(-2)]?.value.uint64Value else {
            throw .invalidToken("SCITT receipt VDP missing tree_size or leaf_index")
        }

        var path: [Bytes] = []
        if let pathItem = proofMap[.int(-3)] {
            guard case .array(let items) = pathItem.value else {
                throw .invalidToken("SCITT receipt inclusion path must be an array")
            }
            guard items.count <= 63 else {
                throw .invalidToken("SCITT receipt inclusion path is too long")
            }
            for item in items {
                guard let hash = item.value.bytesSlice, hash.count == 32 else {
                    throw .invalidToken("SCITT receipt inclusion path entries must be 32 bytes")
                }
                path.append(hash)
            }
        }

        let rootHash = try walkInclusionPath(eventBytes: eventBytes, leafIndex: leafIndex, treeSize: treeSize, path: path)
        return (treeSize, leafIndex, rootHash)
    }

    static func decodeStatusPayload(_ bytes: Bytes) throws(SCITTError) -> StatusTokenPayload {
        let item: CBOR.Item
        do {
            item = try CBOR.decode(bytes)
        } catch {
            throw .invalidToken("Invalid status token payload CBOR: \(error)")
        }
        guard case .map(let map) = item.value else {
            throw .invalidToken("Status token payload must be a map")
        }

        guard let statusText = try text(in: map, intKey: 2, textKey: "status") else {
            throw .invalidToken("Status token missing status")
        }
        guard let nameText = try text(in: map, intKey: 5, textKey: "ans_name") else {
            throw .invalidToken("Status token missing ans_name")
        }

        let name: Name
        do {
            name = try Name(rawValue: nameText)
        } catch {
            throw .invalidToken("Invalid ans_name in status token")
        }

        guard let agentIDText = try text(in: map, intKey: 1, textKey: "agent_id"), !agentIDText.isEmpty else {
            throw .invalidToken("Status token missing agent_id")
        }
        guard let status = StatusTokenPayload.Status(rawValue: statusText) else {
            throw .invalidToken("Status token contains an unknown status")
        }
        guard Agent.ID(rawValue: agentIDText).isUUID else {
            throw .invalidToken("Status token agent_id must be a UUID")
        }
        guard let issuedAt = try int(in: map, intKey: 3, textKey: "iat") else {
            throw .invalidToken("Status token missing iat")
        }
        guard let expiresAt = try int(in: map, intKey: 4, textKey: "exp") else {
            throw .invalidToken("Status token missing exp")
        }
        guard issuedAt < expiresAt else {
            throw .invalidToken("Status token exp must be after iat")
        }

        return try StatusTokenPayload(
            agentID: Agent.ID(rawValue: agentIDText),
            name: name,
            status: status,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            validIdentityCertificates: try certificateEntries(
                in: map,
                intKey: 6,
                textKey: "valid_identity_certs",
                role: .identity
            ),
            validServerCertificates: try certificateEntries(
                in: map,
                intKey: 7,
                textKey: "valid_server_certs",
                role: .server
            ),
            metadataHashes: try metadataHashes(in: map, intKey: 8, textKey: "metadata_hashes")
        )
    }

    private static func certificateEntries(
        in map: [CBOR.Key: CBOR.Item],
        intKey: Int64,
        textKey: String,
        role: SCITTConnectionVerifier.Role
    ) throws(SCITTError) -> [SCITTCertificateEntry] {
        guard let item = try field(in: map, intKey: intKey, textKey: textKey) else {
            return []
        }
        guard case .array(let values) = item.value else {
            throw .invalidToken("Status token certificate field must be an array")
        }
        guard values.count <= 128 else {
            throw .invalidToken("Status token certificate array is too long")
        }

        var entries: [SCITTCertificateEntry] = []
        for value in values {
            guard case .map(let certMap) = value.value else {
                throw .invalidToken("Status token certificate entry must be a map")
            }
            let fingerprint = try fingerprint(in: certMap, intKey: 1, textKey: "fingerprint")
            guard let certType = try text(in: certMap, intKey: 2, textKey: "cert_type"),
                  !certType.isEmpty else {
                throw .invalidToken("Status token certificate entry has an invalid cert_type")
            }
            let kind = SCITTCertificateEntry.Kind(rawValue: certType)
            let isCompatible: Bool
            switch role {
            case .server:
                isCompatible = kind.isCompatibleWithServer
            case .identity:
                isCompatible = kind.isCompatibleWithIdentity
            }
            guard isCompatible else {
                throw .invalidToken("Status token certificate entry is in the wrong certificate set")
            }
            entries.append(SCITTCertificateEntry(fingerprint: fingerprint, kind: kind))
        }
        return entries
    }

    private static func fingerprint(
        in map: [CBOR.Key: CBOR.Item],
        intKey: Int64,
        textKey: String
    ) throws(SCITTError) -> Fingerprint {
        guard let item = try field(in: map, intKey: intKey, textKey: textKey) else {
            throw .invalidToken("Status token certificate entry is missing fingerprint")
        }
        if let bytes = item.value.bytesSlice {
            guard bytes.count == 32 else {
                throw .invalidToken("Status token SHA-256 fingerprint must be 32 bytes")
            }
            do {
                return try Fingerprint(algorithm: .sha256, bytes: bytes)
            } catch {
                throw .invalidToken("Status token certificate fingerprint is invalid")
            }
        }
        guard let text = item.value.textValue else {
            throw .invalidToken("Status token certificate fingerprint must be text or bytes")
        }
        do {
            if text.lowercased().hasPrefix("sha256:") {
                return try Fingerprint(rawValue: text)
            }
            return try Fingerprint(rawValue: "SHA256:\(text)")
        } catch {
            throw .invalidToken("Status token certificate fingerprint is invalid")
        }
    }

    private static func metadataHashes(
        in map: [CBOR.Key: CBOR.Item],
        intKey: Int64,
        textKey: String
    ) throws(SCITTError) -> [String: String] {
        guard let item = try field(in: map, intKey: intKey, textKey: textKey) else {
            return [:]
        }
        guard case .map(let values) = item.value else {
            throw .invalidToken("Status token metadata_hashes must be a map")
        }
        guard values.count <= 256 else {
            throw .invalidToken("Status token metadata_hashes is too large")
        }

        var output: [String: String] = [:]
        for (key, value) in values {
            guard case .text(let name) = key, let hash = value.value.textValue else {
                throw .invalidToken("Status token metadata_hashes entries must be text")
            }
            output[name] = hash
        }
        return output
    }

    static func decodeReceiptSubject(_ bytes: Bytes) throws(SCITTError) -> ReceiptSubject {
#if canImport(FoundationEssentials) || canImport(Foundation)
        let envelope: ReceiptEnvelope
        do {
            envelope = try JSON.decode(ReceiptEnvelope.self, from: bytes)
        } catch {
            throw .invalidToken("SCITT receipt event payload must be valid ANS event JSON")
        }

        guard let event = envelope.event,
              Agent.ID(rawValue: event.agentID).isUUID else {
            throw .invalidToken("SCITT receipt event is missing a valid ansId")
        }
        let name: Name
        do {
            name = try Name(rawValue: event.name)
        } catch {
            throw .invalidToken("SCITT receipt event contains an invalid ansName")
        }
        return ReceiptSubject(agentID: Agent.ID(rawValue: event.agentID), name: name)
#else
        throw .invalidToken("SCITT receipt event decoding requires FoundationEssentials")
#endif
    }

    private static func text(
        in map: [CBOR.Key: CBOR.Item],
        intKey: Int64,
        textKey: String
    ) throws(SCITTError) -> String? {
        try field(in: map, intKey: intKey, textKey: textKey)?.value.textValue
    }

    private static func int(
        in map: [CBOR.Key: CBOR.Item],
        intKey: Int64,
        textKey: String
    ) throws(SCITTError) -> Int64? {
        try field(in: map, intKey: intKey, textKey: textKey)?.value.intValue
    }

    private static func field(
        in map: [CBOR.Key: CBOR.Item],
        intKey: Int64,
        textKey: String
    ) throws(SCITTError) -> CBOR.Item? {
        let integerField = map[.int(intKey)]
        let textField = map[.text(textKey)]
        guard integerField == nil || textField == nil else {
            throw .invalidToken("Status token field \(textKey) is duplicated by integer and text keys")
        }
        return integerField ?? textField
    }

    private static func walkInclusionPath(
        eventBytes: Bytes,
        leafIndex: UInt64,
        treeSize: UInt64,
        path: [Bytes]
    ) throws(SCITTError) -> Bytes {
        guard treeSize > 0, leafIndex < treeSize else {
            throw .invalidToken("Invalid SCITT Merkle proof bounds")
        }

        var fn = leafIndex
        var sn = treeSize - 1
        var root = MerkleProof.leafHash(eventBytes)

        for node in path {
            guard sn != 0 else {
                throw .invalidToken("SCITT Merkle proof has excess path elements")
            }
            if fn & 1 == 1 || fn == sn {
                root = MerkleProof.nodeHash(left: node, right: root)
                while fn & 1 == 0 && fn != 0 {
                    fn >>= 1
                    sn >>= 1
                }
            } else {
                root = MerkleProof.nodeHash(left: root, right: node)
            }
            fn >>= 1
            sn >>= 1
        }

        guard sn == 0 else {
            throw .invalidToken("SCITT Merkle proof has insufficient path elements")
        }
        return root
    }

    private static func seconds(from duration: Duration) -> Int64 {
        let components = duration.components
        let seconds = components.seconds
        if seconds < 0 {
            return 0
        }
        if seconds > 600 {
            return 600
        }
        return seconds
    }

    private static func saturatingAdd(_ lhs: Int64, _ rhs: Int64) -> Int64 {
        let (value, overflow) = lhs.addingReportingOverflow(rhs)
        return overflow ? Int64.max : value
    }

    public static func defaultUnixTime() -> Int64 {
        SCITTClock.unixTime()
    }

    private struct ReceiptEnvelope: Decodable {
        let ansId: String?
        let ansName: String?
        let payload: ReceiptPayload?

        var event: ReceiptEvent? {
            if let ansId, let ansName {
                return ReceiptEvent(agentID: ansId, name: ansName)
            }
            return payload?.producer.event.value
        }
    }

    private struct ReceiptPayload: Decodable {
        let producer: ReceiptProducer
    }

    private struct ReceiptProducer: Decodable {
        let event: ReceiptEventDTO
    }

    private struct ReceiptEventDTO: Decodable {
        let ansId: String
        let ansName: String

        var value: ReceiptEvent {
            ReceiptEvent(agentID: ansId, name: ansName)
        }
    }

    private struct ReceiptEvent {
        let agentID: String
        let name: String
    }
}

private extension CBOR.Value {
    var uint64Value: UInt64? {
        if case .unsigned(let value) = self {
            return value
        }
        return nil
    }
}
#endif
