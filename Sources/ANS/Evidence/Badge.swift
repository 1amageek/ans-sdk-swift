public struct Badge: Sendable, Hashable {
    public struct Status: Sendable, Hashable, RawRepresentable, CustomStringConvertible {
        public let rawValue: String

        public var description: String {
            rawValue
        }

        public init(rawValue: String) {
            self.rawValue = rawValue.uppercased()
        }

        public static let active = Self(rawValue: "ACTIVE")
        public static let warning = Self(rawValue: "WARNING")
        public static let deprecated = Self(rawValue: "DEPRECATED")
        public static let expired = Self(rawValue: "EXPIRED")
        public static let revoked = Self(rawValue: "REVOKED")
        public static let verified = Self(rawValue: "VERIFIED")
        public static let unknown = Self(rawValue: "UNKNOWN")

        /// ANS-6 §4.1: Strict agent verification accepts ACTIVE and WARNING only.
        public var isAcceptableForStrictVerification: Bool {
            self == .active || self == .warning
        }

        /// ANS-6 §4.1: Connection-eligible agent statuses are ACTIVE, WARNING, and DEPRECATED.
        public var allowsConnection: Bool {
            self == .active || self == .warning || self == .deprecated
        }

        public var shouldReject: Bool {
            !allowsConnection
        }
    }

    public let agentID: Agent.ID?
    public let name: Name?
    public let host: Host
    public let status: Status
    public let serverFingerprints: [Fingerprint]
    public let identityFingerprints: [Fingerprint]
    public let metadataHashes: [String: String]
    public let expiresAt: String?
    public let eventType: WireValue?
    public let schemaVersion: WireValue?
    public let merkleProof: MerkleProof?

    public var serverFingerprint: Fingerprint? {
        serverFingerprints.first
    }

    public var identityFingerprint: Fingerprint? {
        identityFingerprints.first
    }

    public init(
        agentID: Agent.ID? = nil,
        name: Name? = nil,
        host: Host,
        status: Status,
        serverFingerprints: [Fingerprint],
        identityFingerprints: [Fingerprint] = [],
        metadataHashes: [String: String] = [:],
        expiresAt: String? = nil,
        eventType: WireValue? = nil,
        schemaVersion: WireValue? = nil,
        merkleProof: MerkleProof? = nil
    ) {
        self.agentID = agentID
        self.name = name
        self.host = host
        self.status = status
        self.serverFingerprints = serverFingerprints
        self.identityFingerprints = identityFingerprints
        self.metadataHashes = metadataHashes
        self.expiresAt = expiresAt
        self.eventType = eventType
        self.schemaVersion = schemaVersion
        self.merkleProof = merkleProof
    }

    public init(
        agentID: Agent.ID? = nil,
        name: Name? = nil,
        host: Host,
        status: Status,
        serverFingerprint: Fingerprint? = nil,
        identityFingerprint: Fingerprint? = nil,
        metadataHashes: [String: String] = [:],
        expiresAt: String? = nil,
        eventType: WireValue? = nil,
        schemaVersion: WireValue? = nil,
        merkleProof: MerkleProof? = nil
    ) {
        self.init(
            agentID: agentID,
            name: name,
            host: host,
            status: status,
            serverFingerprints: serverFingerprint.map { [$0] } ?? [],
            identityFingerprints: identityFingerprint.map { [$0] } ?? [],
            metadataHashes: metadataHashes,
            expiresAt: expiresAt,
            eventType: eventType,
            schemaVersion: schemaVersion,
            merkleProof: merkleProof
        )
    }

    public func matchesServerFingerprint(_ fingerprint: Fingerprint) -> Bool {
        serverFingerprints.contains { $0.constantTimeEquals(fingerprint) }
    }

    public func matchesIdentityFingerprint(_ fingerprint: Fingerprint) -> Bool {
        identityFingerprints.contains { $0.constantTimeEquals(fingerprint) }
    }
}

#if !hasFeature(Embedded)
extension Badge.Status: Codable {}
extension Badge: Codable {
    private enum CodingKeys: String, CodingKey {
        case agentID = "agentId"
        case name
        case host
        case status
        case serverFingerprint
        case identityFingerprint
        case serverFingerprints
        case identityFingerprints
        case metadataHashes
        case expiresAt
        case eventType
        case schemaVersion
        case merkleProof
        case payload
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let status = try container.decode(Status.self, forKey: .status)
        let schemaVersion = try container.decodeIfPresent(WireValue.self, forKey: .schemaVersion)
        let merkleProof = try container.decodeIfPresent(MerkleProof.self, forKey: .merkleProof)

        if let payload = try container.decodeIfPresent(BadgePayloadDTO.self, forKey: .payload) {
            if let schemaVersion {
                let normalizedSchema = schemaVersion.rawValue.uppercased()
                guard normalizedSchema == "V0" || normalizedSchema == "V1" || normalizedSchema == "V2" || normalizedSchema == "V3" else {
                    throw DecodingError.dataCorruptedError(
                        forKey: .schemaVersion,
                        in: container,
                        debugDescription: "Unsupported badge schema version: \(schemaVersion.rawValue)"
                    )
                }
            }

            let event = payload.producer.event
            let name = try Name(rawValue: event.ansName)
            let serverFingerprints = try event.attestations?.resolvedServerFingerprints(schemaVersion: schemaVersion) ?? []
            let identityFingerprints = try event.attestations?.resolvedIdentityFingerprints(schemaVersion: schemaVersion) ?? []
            self.init(
                agentID: Agent.ID(rawValue: event.ansId),
                name: name,
                host: try Host(rawValue: event.agent.host),
                status: status,
                serverFingerprints: serverFingerprints,
                identityFingerprints: identityFingerprints,
                metadataHashes: event.attestations?.metadataHashes ?? [:],
                expiresAt: event.expiresAt,
                eventType: WireValue(event.eventType),
                schemaVersion: schemaVersion,
                merkleProof: merkleProof
            )
            return
        }

        let serverFingerprints: [Fingerprint]
        if let list = try container.decodeIfPresent([Fingerprint].self, forKey: .serverFingerprints) {
            serverFingerprints = list
        } else if let single = try container.decodeIfPresent(Fingerprint.self, forKey: .serverFingerprint) {
            serverFingerprints = [single]
        } else {
            serverFingerprints = []
        }

        let identityFingerprints: [Fingerprint]
        if let list = try container.decodeIfPresent([Fingerprint].self, forKey: .identityFingerprints) {
            identityFingerprints = list
        } else if let single = try container.decodeIfPresent(Fingerprint.self, forKey: .identityFingerprint) {
            identityFingerprints = [single]
        } else {
            identityFingerprints = []
        }

        self.init(
            agentID: try container.decodeIfPresent(Agent.ID.self, forKey: .agentID),
            name: try container.decodeIfPresent(Name.self, forKey: .name),
            host: try container.decode(Host.self, forKey: .host),
            status: status,
            serverFingerprints: serverFingerprints,
            identityFingerprints: identityFingerprints,
            metadataHashes: try container.decodeIfPresent([String: String].self, forKey: .metadataHashes) ?? [:],
            expiresAt: try container.decodeIfPresent(String.self, forKey: .expiresAt),
            eventType: try container.decodeIfPresent(WireValue.self, forKey: .eventType),
            schemaVersion: schemaVersion,
            merkleProof: merkleProof
        )
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(agentID, forKey: .agentID)
        try container.encodeIfPresent(name, forKey: .name)
        try container.encode(host, forKey: .host)
        try container.encode(status, forKey: .status)
        if !serverFingerprints.isEmpty {
            try container.encode(serverFingerprints, forKey: .serverFingerprints)
            try container.encode(serverFingerprints[0], forKey: .serverFingerprint)
        }
        if !identityFingerprints.isEmpty {
            try container.encode(identityFingerprints, forKey: .identityFingerprints)
            try container.encode(identityFingerprints[0], forKey: .identityFingerprint)
        }
        if !metadataHashes.isEmpty {
            try container.encode(metadataHashes, forKey: .metadataHashes)
        }
        try container.encodeIfPresent(expiresAt, forKey: .expiresAt)
        try container.encodeIfPresent(eventType, forKey: .eventType)
        try container.encodeIfPresent(schemaVersion, forKey: .schemaVersion)
        try container.encodeIfPresent(merkleProof, forKey: .merkleProof)
    }
}

private struct BadgePayloadDTO: Decodable {
    let producer: BadgeProducerDTO
}

private struct BadgeProducerDTO: Decodable {
    let event: BadgeEventDTO
}

private struct BadgeEventDTO: Decodable {
    let ansId: String
    let ansName: String
    let eventType: String
    let expiresAt: String?
    let agent: BadgeAgentDTO
    let attestations: BadgeAttestationsDTO?
}

private struct BadgeAgentDTO: Decodable {
    let host: String
    let name: String?
    let version: String?
}

private struct BadgeAttestationsDTO: Decodable {
    let identityCert: BadgeCertificateDTO?
    let serverCert: BadgeCertificateDTO?
    let validIdentityCerts: [BadgeCertificateDTO]?
    let validServerCerts: [BadgeCertificateDTO]?
    let identityCerts: [BadgeCertificateDTO]?
    let serverCerts: [BadgeCertificateDTO]?
    let metadataHashes: [String: String]?

    func resolvedServerFingerprints(schemaVersion: WireValue?) throws(ParsingError) -> [Fingerprint] {
        let normalized = schemaVersion?.rawValue.uppercased()
        if normalized == "V2" || normalized == "V3" {
            return try Self.fingerprints(from: serverCerts)
        }
        if let serverCerts, !serverCerts.isEmpty {
            return try Self.fingerprints(from: serverCerts)
        }
        if let validServerCerts, !validServerCerts.isEmpty {
            return try Self.fingerprints(from: validServerCerts)
        }
        if let serverCert {
            return [try serverCert.fingerprintValue()]
        }
        return []
    }

    func resolvedIdentityFingerprints(schemaVersion: WireValue?) throws(ParsingError) -> [Fingerprint] {
        let normalized = schemaVersion?.rawValue.uppercased()
        if normalized == "V2" || normalized == "V3" {
            return try Self.fingerprints(from: identityCerts)
        }
        if let identityCerts, !identityCerts.isEmpty {
            return try Self.fingerprints(from: identityCerts)
        }
        if let validIdentityCerts, !validIdentityCerts.isEmpty {
            return try Self.fingerprints(from: validIdentityCerts)
        }
        if let identityCert {
            return [try identityCert.fingerprintValue()]
        }
        return []
    }

    private static func fingerprints(from certs: [BadgeCertificateDTO]?) throws(ParsingError) -> [Fingerprint] {
        guard let certs else {
            return []
        }
        var result: [Fingerprint] = []
        result.reserveCapacity(certs.count)
        for cert in certs {
            result.append(try cert.fingerprintValue())
        }
        return result
    }
}

private struct BadgeCertificateDTO: Decodable {
    let fingerprint: String

    func fingerprintValue() throws(ParsingError) -> Fingerprint {
        try Fingerprint(rawValue: fingerprint)
    }
}
#endif
