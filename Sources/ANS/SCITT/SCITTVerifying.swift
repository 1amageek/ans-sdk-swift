public protocol SCITTVerifying: Sendable {
    func verifyReceipt(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedReceipt
    func verifyStatusToken(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedStatusToken
}
