public struct VerifiedReceipt: Sendable, Hashable {
    public let treeSize: UInt64
    public let leafIndex: UInt64
    public let rootHash: Bytes
    public let eventBytes: Bytes
    public let subject: ReceiptSubject
    public let keyID: Bytes
    public let keyOrigin: String?
    public let issuer: String?
    public let issuedAt: Int64?

    public init(
        treeSize: UInt64,
        leafIndex: UInt64,
        rootHash: Bytes,
        eventBytes: Bytes,
        subject: ReceiptSubject,
        keyID: Bytes,
        keyOrigin: String? = nil,
        issuer: String? = nil,
        issuedAt: Int64? = nil
    ) throws(SCITTError) {
        guard treeSize > 0, leafIndex < treeSize else {
            throw .invalidToken("Verified receipt has invalid Merkle tree bounds")
        }
        guard rootHash.count == 32 else {
            throw .invalidToken("Verified receipt root hash must be 32 bytes")
        }
        guard !eventBytes.isEmpty else {
            throw .invalidToken("Verified receipt event must not be empty")
        }
        guard subject.agentID.isUUID else {
            throw .invalidToken("Verified receipt subject ansId must be a UUID")
        }
        guard keyID.count == 4 else {
            throw .invalidToken("Verified receipt key id must be 4 bytes")
        }
        self.treeSize = treeSize
        self.leafIndex = leafIndex
        self.rootHash = rootHash
        self.eventBytes = eventBytes
        self.subject = subject
        self.keyID = keyID
        self.keyOrigin = keyOrigin
        self.issuer = issuer
        self.issuedAt = issuedAt
    }
}
