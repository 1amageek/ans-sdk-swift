public struct Checkpoint: Sendable, Hashable {
    public struct Signature: Sendable, Hashable {
        public let signerName: String
        public let signatureType: WireValue
        public let algorithm: WireValue
        public let rawSignature: String
        public let keyHash: String?
        public let kmsKeyID: String?
        public let jwsSignature: String?
        public let timestamp: String?
        public let valid: Bool?

        public init(
            signerName: String,
            signatureType: WireValue,
            algorithm: WireValue,
            rawSignature: String,
            keyHash: String? = nil,
            kmsKeyID: String? = nil,
            jwsSignature: String? = nil,
            timestamp: String? = nil,
            valid: Bool? = nil
        ) {
            self.signerName = signerName
            self.signatureType = signatureType
            self.algorithm = algorithm
            self.rawSignature = rawSignature
            self.keyHash = keyHash
            self.kmsKeyID = kmsKeyID
            self.jwsSignature = jwsSignature
            self.timestamp = timestamp
            self.valid = valid
        }
    }

    public let logSize: Int?
    public let treeHeight: Int?
    public let rootHash: String?
    public let originName: String?
    public let checkpointFormat: String?
    public let checkpointText: String?
    public let publicKeyPEM: String?
    public let createdAt: String?
    public let signatures: [Signature]

    public init(
        logSize: Int? = nil,
        treeHeight: Int? = nil,
        rootHash: String? = nil,
        originName: String? = nil,
        checkpointFormat: String? = nil,
        checkpointText: String? = nil,
        publicKeyPEM: String? = nil,
        createdAt: String? = nil,
        signatures: [Signature] = []
    ) {
        self.logSize = logSize
        self.treeHeight = treeHeight
        self.rootHash = rootHash
        self.originName = originName
        self.checkpointFormat = checkpointFormat
        self.checkpointText = checkpointText
        self.publicKeyPEM = publicKeyPEM
        self.createdAt = createdAt
        self.signatures = signatures
    }
}

public struct CheckpointHistoryQuery: Sendable, Hashable {
    public let page: Page?
    public let fromSize: Int64?
    public let toSize: Int64?
    public let since: String?
    public let order: WireValue?

    public init(
        page: Page? = nil,
        fromSize: Int64? = nil,
        toSize: Int64? = nil,
        since: String? = nil,
        order: WireValue? = nil
    ) {
        self.page = page
        self.fromSize = fromSize
        self.toSize = toSize
        self.since = since
        self.order = order
    }
}

public struct CheckpointHistory: Sendable, Hashable {
    public let checkpoints: [Checkpoint]
    public let pagination: Page?

    public init(checkpoints: [Checkpoint], pagination: Page? = nil) {
        self.checkpoints = checkpoints
        self.pagination = pagination
    }
}

#if !hasFeature(Embedded)
extension Checkpoint.Signature: Codable {
    private enum CodingKeys: String, CodingKey {
        case signerName
        case signatureType
        case algorithm
        case rawSignature
        case keyHash
        case kmsKeyID = "kmsKeyId"
        case jwsSignature
        case timestamp
        case valid
    }
}
extension Checkpoint: Codable {
    private enum CodingKeys: String, CodingKey {
        case logSize
        case treeHeight
        case rootHash
        case originName
        case checkpointFormat
        case checkpointText
        case publicKeyPEM = "publicKeyPem"
        case createdAt
        case signatures
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            logSize: try container.decodeIfPresent(Int.self, forKey: .logSize),
            treeHeight: try container.decodeIfPresent(Int.self, forKey: .treeHeight),
            rootHash: try container.decodeIfPresent(String.self, forKey: .rootHash),
            originName: try container.decodeIfPresent(String.self, forKey: .originName),
            checkpointFormat: try container.decodeIfPresent(String.self, forKey: .checkpointFormat),
            checkpointText: try container.decodeIfPresent(String.self, forKey: .checkpointText),
            publicKeyPEM: try container.decodeIfPresent(String.self, forKey: .publicKeyPEM),
            createdAt: try container.decodeIfPresent(String.self, forKey: .createdAt),
            signatures: try container.decodeIfPresent([Signature].self, forKey: .signatures) ?? []
        )
    }
}
extension CheckpointHistory: Codable {}
#endif
