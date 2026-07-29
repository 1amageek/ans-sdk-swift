import Synchronization
import Testing
import ANS

@Suite("SCITTCache")
struct SCITTCacheTests {
    @Test(.timeLimit(.minutes(1)))
    func statusTokenCacheExpiresByTokenExp() throws {
        let clock = Mutex(Int64(100))
        let cache = SCITTStatusTokenCache(currentUnixTime: {
            clock.withLock { $0 }
        })
        let token = try verifiedToken(exp: 101)

        #expect(cache.insert(token))
        #expect(cache.token(for: token.payload.agentID) == token)

        clock.withLock { $0 = 102 }

        #expect(cache.token(for: token.payload.agentID) == nil)
    }

    @Test(.timeLimit(.minutes(1)))
    func statusTokenCacheRejectsExpiredTokens() throws {
        let cache = SCITTStatusTokenCache(currentUnixTime: { 200 })
        let token = try verifiedToken(exp: 200)

        #expect(!cache.insert(token))
        #expect(cache.token(for: token.payload.agentID) == nil)
        #expect(cache.count == 0)
    }

    @Test(.timeLimit(.minutes(1)))
    func statusTokenCacheEvictsInvalidatesAndClears() throws {
        let clock = Mutex(Int64(100))
        let cache = SCITTStatusTokenCache(configuration: try .init(maxEntries: 2), currentUnixTime: {
            clock.withLock { $0 }
        })
        let first = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001")
        let second = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000002")
        let third = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000003")

        #expect(cache.insert(try verifiedToken(agentID: first, exp: 200)))
        #expect(cache.insert(try verifiedToken(agentID: second, exp: 201)))
        #expect(cache.insert(try verifiedToken(agentID: third, exp: 202)))

        #expect(cache.token(for: first) == nil)
        #expect(cache.token(for: second) != nil)
        #expect(cache.token(for: third) != nil)
        #expect(cache.count == 2)

        cache.invalidate(agentID: second)
        #expect(cache.token(for: second) == nil)
        #expect(cache.count == 1)

        cache.removeAll()
        #expect(cache.count == 0)
    }

    @Test(.timeLimit(.minutes(1)))
    func receiptCacheExpiresByTTL() throws {
        let clock = Mutex(Int64(100))
        let cache = SCITTReceiptCache(configuration: try .init(ttl: .seconds(5)), currentUnixTime: {
            clock.withLock { $0 }
        })
        let agentID = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001")
        let receipt = try receipt(agentID: agentID, eventBytes: [2])

        cache.insert(receipt)
        #expect(cache.receipt(for: agentID) == receipt)

        clock.withLock { $0 = 106 }
        #expect(cache.receipt(for: agentID) == nil)
        #expect(cache.count == 0)
    }

    @Test(.timeLimit(.minutes(1)))
    func receiptCacheEvictsInvalidatesAndClears() throws {
        let cache = SCITTReceiptCache(configuration: try .init(maxEntries: 2))
        let first = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001")
        let second = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000002")
        let third = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000003")

        cache.insert(try receipt(agentID: first, eventBytes: [1], treeSize: 1))
        cache.insert(try receipt(agentID: second, eventBytes: [2], treeSize: 2))
        cache.insert(try receipt(agentID: third, eventBytes: [3], treeSize: 3))

        #expect(cache.receipt(for: first) == nil)
        #expect(cache.receipt(for: second) != nil)
        #expect(cache.receipt(for: third) != nil)
        #expect(cache.count == 2)

        cache.invalidate(agentID: second)
        #expect(cache.receipt(for: second) == nil)
        #expect(cache.count == 1)

        cache.removeAll()
        #expect(cache.count == 0)
    }

    @Test(.timeLimit(.minutes(1)))
    func verificationCacheStoresLayeredArtifacts() throws {
        let clock = Mutex(Int64(100))
        let cache = SCITTVerificationCache(currentUnixTime: {
            clock.withLock { $0 }
        })
        let token = try verifiedToken(exp: 200)
        let receipt = try receipt(agentID: token.payload.agentID, eventBytes: [2])
        let tokenHash = SCITTVerificationCache.hash([1, 2, 3])
        let receiptHash = SCITTVerificationCache.hash([4, 5, 6])
        let fingerprint = try Fingerprint.sha256(bytes: [9])
        let host = try Host(rawValue: "agent.example.com")
        let context = SCITTVerificationCache.OutcomeContext(
            certificateFingerprint: fingerprint,
            host: host,
            role: .server
        )

        #expect(cache.insertVerifiedStatusToken(token, hash: tokenHash))
        cache.insertVerifiedReceipt(receipt, hash: receiptHash)
        #expect(cache.insertOutcome(
            SCITTVerificationCache.CachedOutcome(
                outcome: .verified(
                    .scitt(
                        token: token,
                        tier: .fullSCITT,
                        matchedFingerprint: fingerprint,
                        badge: nil
                    )
                ),
                token: token,
                expiresAt: 200
            ),
            context: context,
            tokenHash: tokenHash,
            receiptHash: receiptHash
        ))

        #expect(cache.verifiedStatusToken(hash: tokenHash) == token)
        #expect(cache.verifiedReceipt(hash: receiptHash) == receipt)
        #expect(cache.outcome(context: context, tokenHash: tokenHash, receiptHash: receiptHash)?.outcome.verificationTier == .fullSCITT)
        #expect(cache.outcome(
            context: .init(certificateFingerprint: fingerprint, host: host, role: .identity),
            tokenHash: tokenHash,
            receiptHash: receiptHash
        ) == nil)

        clock.withLock { $0 = 201 }

        #expect(cache.verifiedStatusToken(hash: tokenHash) == nil)
        #expect(cache.outcome(context: context, tokenHash: tokenHash, receiptHash: receiptHash) == nil)
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsNegativeCacheConfiguration() {
        #expect(throws: SCITTStatusTokenCache.ConfigurationError.self) {
            _ = try SCITTStatusTokenCache.Configuration(maxEntries: -1)
        }
        #expect(throws: SCITTReceiptCache.ConfigurationError.self) {
            _ = try SCITTReceiptCache.Configuration(ttl: .seconds(-1))
        }
        #expect(throws: SCITTVerificationCache.ConfigurationError.self) {
            _ = try SCITTVerificationCache.Configuration(receiptTTL: .seconds(-1))
        }
    }
}

func verifiedToken(
    agentID: Agent.ID = Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001"),
    exp: Int64
) throws -> VerifiedStatusToken {
    let host = try Host(rawValue: "agent.example.com")
    let version = try Version("1.0.0")
    let name = Name(version: version, host: host)
    let payload = try StatusTokenPayload(
        agentID: agentID,
        name: name,
        status: .active,
        issuedAt: 100,
        expiresAt: exp
    )
    return try VerifiedStatusToken(payload: payload, keyID: [1, 2, 3, 4])
}

func receipt(
    agentID: Agent.ID,
    eventBytes: Bytes,
    treeSize: UInt64 = 1
) throws -> VerifiedReceipt {
    let host = try Host(rawValue: "agent.example.com")
    let version = try Version("1.0.0")
    let name = Name(version: version, host: host)
    return try VerifiedReceipt(
        treeSize: treeSize,
        leafIndex: 0,
        rootHash: Bytes(repeating: UInt8(truncatingIfNeeded: treeSize), count: 32),
        eventBytes: eventBytes,
        subject: ReceiptSubject(agentID: agentID, name: name),
        keyID: [1, 2, 3, 4]
    )
}
