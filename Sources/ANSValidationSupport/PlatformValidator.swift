import ANS
import Crypto

public enum PlatformValidator {
    private enum ValidationError: Error {
        case cacheCount(expected: Int, actual: Int)
        case scittCacheRoundTrip
        case signatureRejected
        case tamperedSignatureAccepted
        case typedFailureMismatch
    }

    public static func run() async throws {
        try await validateConcurrentCacheAccess()
        try validateCryptography()
        try validateTypedFailure()
#if !hasFeature(Embedded)
        try validateSCITTCaches()
#endif
    }

    private static func validateCryptography() throws {
        let message: [UInt8] = [0x41, 0x4E, 0x53]
        let tamperedMessage: [UInt8] = [0x41, 0x4E, 0x54]
        let privateKey = P256.Signing.PrivateKey()
        let signature = try privateKey.signature(for: message)

        guard privateKey.publicKey.isValidSignature(signature, for: message) else {
            throw ValidationError.signatureRejected
        }
        guard !privateKey.publicKey.isValidSignature(signature, for: tamperedMessage) else {
            throw ValidationError.tamperedSignatureAccepted
        }
    }

    private static func validateTypedFailure() throws {
        let parsingError = ANS.ParsingError.invalidHost("invalid host")
        let captured = ANSFailure(capturing: parsingError)
        guard captured == .parsing(parsingError) else {
            throw ValidationError.typedFailureMismatch
        }
    }

    private static func validateConcurrentCacheAccess() async throws {
        let entryCount = 64
        let entries = try (0..<entryCount).map { index in
            let host = try Host(rawValue: "agent-\(index).example.com")
            let fingerprint = try Fingerprint.sha256(bytes: [UInt8(truncatingIfNeeded: index)])
            let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)
            return (host, badge)
        }
        let cache = Cache(configuration: .defaults, monotonicNanoseconds: { 0 })
        let caching: any Caching = cache

        await withTaskGroup(of: Void.self) { group in
            for (host, badge) in entries {
                group.addTask {
                    caching.insert(badge, for: host)
                    _ = caching.entry(for: host)
                }
            }
        }

        guard caching.count == entryCount else {
            throw ValidationError.cacheCount(expected: entryCount, actual: caching.count)
        }
    }

#if !hasFeature(Embedded)
    private static func validateSCITTCaches() throws {
        let agentID = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001")
        let host = try Host(rawValue: "agent.example.com")
        let name = Name(version: try Version("1.0.0"), host: host)
        let subject = ReceiptSubject(agentID: agentID, name: name)
        let token = try VerifiedStatusToken(
            payload: StatusTokenPayload(
                agentID: agentID,
                name: name,
                status: .active,
                issuedAt: 1,
                expiresAt: 100
            ),
            keyID: [1, 2, 3, 4]
        )
        let receipt = try VerifiedReceipt(
            treeSize: 1,
            leafIndex: 0,
            rootHash: Bytes(repeating: 1, count: 32),
            eventBytes: [1],
            subject: subject,
            keyID: [1, 2, 3, 4]
        )

        let statusCache = SCITTStatusTokenCache(currentUnixTime: { 1 })
        let receiptCache = SCITTReceiptCache(currentUnixTime: { 1 })
        let verificationCache = SCITTVerificationCache(currentUnixTime: { 1 })
        let tokenHash: Bytes = [5]
        let receiptHash: Bytes = [6]

        guard statusCache.insert(token) else {
            throw ValidationError.scittCacheRoundTrip
        }
        receiptCache.insert(receipt)
        guard verificationCache.insertVerifiedStatusToken(token, hash: tokenHash) else {
            throw ValidationError.scittCacheRoundTrip
        }
        verificationCache.insertVerifiedReceipt(receipt, hash: receiptHash)

        guard statusCache.token(for: agentID) == token,
              receiptCache.receipt(for: agentID) == receipt,
              verificationCache.verifiedStatusToken(hash: tokenHash) == token,
              verificationCache.verifiedReceipt(hash: receiptHash) == receipt else {
            throw ValidationError.scittCacheRoundTrip
        }
    }
#endif
}
