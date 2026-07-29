public struct VerifiedStatusToken: Sendable, Hashable {
    public let payload: StatusTokenPayload
    public let keyID: Bytes

    public init(payload: StatusTokenPayload, keyID: Bytes) throws(SCITTError) {
        guard keyID.count == 4 else {
            throw .invalidToken("Verified status token key id must be 4 bytes")
        }
        self.payload = payload
        self.keyID = keyID
    }
}
