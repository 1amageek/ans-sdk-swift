public struct StatusTokenPayload: Sendable, Hashable {
    public enum Status: String, Sendable, Hashable {
        case active = "ACTIVE"
        case warning = "WARNING"
        case deprecated = "DEPRECATED"
        case expired = "EXPIRED"
        case revoked = "REVOKED"

        public var allowsConnection: Bool {
            self == .active || self == .warning || self == .deprecated
        }

        public var shouldReject: Bool {
            !allowsConnection
        }
    }

    public let agentID: Agent.ID
    public let name: Name
    public let status: Status
    public let issuedAt: Int64
    public let expiresAt: Int64
    public let validIdentityCertificates: [SCITTCertificateEntry]
    public let validServerCertificates: [SCITTCertificateEntry]
    public let metadataHashes: [String: String]

    public init(
        agentID: Agent.ID,
        name: Name,
        status: Status,
        issuedAt: Int64,
        expiresAt: Int64,
        validIdentityCertificates: [SCITTCertificateEntry] = [],
        validServerCertificates: [SCITTCertificateEntry] = [],
        metadataHashes: [String: String] = [:]
    ) throws(SCITTError) {
        guard agentID.isUUID else {
            throw .invalidToken("Status token agent_id must be a UUID")
        }
        guard issuedAt < expiresAt else {
            throw .invalidToken("Status token exp must be after iat")
        }
        guard validIdentityCertificates.allSatisfy({ $0.kind.isCompatibleWithIdentity }) else {
            throw .invalidToken("Identity certificate set contains a non-identity certificate")
        }
        guard validServerCertificates.allSatisfy({ $0.kind.isCompatibleWithServer }) else {
            throw .invalidToken("Server certificate set contains a non-server certificate")
        }
        self.agentID = agentID
        self.name = name
        self.status = status
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.validIdentityCertificates = validIdentityCertificates
        self.validServerCertificates = validServerCertificates
        self.metadataHashes = metadataHashes
    }

    public func matchesServerCertificate(_ fingerprint: Fingerprint) -> Bool {
        validServerCertificates.contains { $0.fingerprint.constantTimeEquals(fingerprint) }
    }

    public func matchesIdentityCertificate(_ fingerprint: Fingerprint) -> Bool {
        validIdentityCertificates.contains { $0.fingerprint.constantTimeEquals(fingerprint) }
    }
}

#if !hasFeature(Embedded)
extension StatusTokenPayload.Status: Codable {}

extension StatusTokenPayload: Codable {
    private enum CodingKeys: String, CodingKey {
        case agentID
        case name
        case status
        case issuedAt
        case expiresAt
        case validIdentityCertificates
        case validServerCertificates
        case metadataHashes
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        do {
            try self.init(
                agentID: container.decode(Agent.ID.self, forKey: .agentID),
                name: container.decode(Name.self, forKey: .name),
                status: container.decode(Status.self, forKey: .status),
                issuedAt: container.decode(Int64.self, forKey: .issuedAt),
                expiresAt: container.decode(Int64.self, forKey: .expiresAt),
                validIdentityCertificates: container.decode(
                    [SCITTCertificateEntry].self,
                    forKey: .validIdentityCertificates
                ),
                validServerCertificates: container.decode(
                    [SCITTCertificateEntry].self,
                    forKey: .validServerCertificates
                ),
                metadataHashes: container.decode([String: String].self, forKey: .metadataHashes)
            )
        } catch let error as DecodingError {
            throw error
        } catch {
            throw DecodingError.dataCorrupted(
                .init(codingPath: decoder.codingPath, debugDescription: "\(error)")
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(agentID, forKey: .agentID)
        try container.encode(name, forKey: .name)
        try container.encode(status, forKey: .status)
        try container.encode(issuedAt, forKey: .issuedAt)
        try container.encode(expiresAt, forKey: .expiresAt)
        try container.encode(validIdentityCertificates, forKey: .validIdentityCertificates)
        try container.encode(validServerCertificates, forKey: .validServerCertificates)
        try container.encode(metadataHashes, forKey: .metadataHashes)
    }
}
#endif
