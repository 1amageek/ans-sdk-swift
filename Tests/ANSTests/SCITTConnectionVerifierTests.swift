import Testing
import ANS

@Suite("SCITTConnectionVerifier")
struct SCITTConnectionVerifierTests {
    private let statusTokenBytes: Bytes = [4, 5, 6]

    @Test(.timeLimit(.minutes(1)))
    func verifiesStatusTokenOnlyHeaders() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let verifier = try ConnectionSCITTVerifier(token: token)
        let connectionVerifier = SCITTConnectionVerifier(verifier: verifier)

        let outcome = try await connectionVerifier.verify(
            headers: SCITTHeaders(statusToken: statusTokenBytes),
            certificate: certificate,
            host: host,
            role: .server
        )

        expectSCITT(outcome, tier: .statusTokenVerified, matchedFingerprint: fingerprint)
        #expect(await verifier.tokenCalls() == 1)
        #expect(await verifier.receiptCalls() == 0)
    }

    @Test(.timeLimit(.minutes(1)))
    func verifiesReceiptWhenItIsPresent() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let verifier = try ConnectionSCITTVerifier(token: token)
        let connectionVerifier = SCITTConnectionVerifier(verifier: verifier)

        let outcome = try await connectionVerifier.verify(
            headers: SCITTHeaders(receipt: [1, 2, 3], statusToken: statusTokenBytes),
            certificate: certificate,
            host: host,
            role: .server,
            receiptPolicy: .optional
        )

        expectSCITT(outcome, tier: .fullSCITT, matchedFingerprint: fingerprint)
        #expect(await verifier.tokenCalls() == 1)
        #expect(await verifier.receiptCalls() == 1)
    }

    @Test(.timeLimit(.minutes(1)))
    func ignoresReceiptFailureWhenReceiptIsOptional() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let verifier = try ConnectionSCITTVerifier(token: token, receiptError: .invalidReceipt)
        let connectionVerifier = SCITTConnectionVerifier(verifier: verifier)

        let outcome = try await connectionVerifier.verify(
            headers: SCITTHeaders(receipt: [1, 2, 3], statusToken: statusTokenBytes),
            certificate: certificate,
            host: host,
            role: .server
        )

        expectSCITT(outcome, tier: .statusTokenVerified, matchedFingerprint: fingerprint)
        #expect(await verifier.tokenCalls() == 1)
        #expect(await verifier.receiptCalls() == 1)
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsReceiptFailureWhenReceiptIsRequired() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let verifier = try ConnectionSCITTVerifier(token: token, receiptError: .invalidReceipt)
        let connectionVerifier = SCITTConnectionVerifier(verifier: verifier)

        do {
            _ = try await connectionVerifier.verify(
                headers: SCITTHeaders(receipt: [1, 2, 3], statusToken: statusTokenBytes),
                certificate: certificate,
                host: host,
                role: .server,
                receiptPolicy: .required
            )
            #expect(Bool(false))
        } catch {
            #expect(error == .dependency(type: "ConnectionError", message: "invalidReceipt"))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsMissingReceiptWhenReceiptIsRequired() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let verifier = try ConnectionSCITTVerifier(token: token)
        let connectionVerifier = SCITTConnectionVerifier(verifier: verifier)

        do {
            _ = try await connectionVerifier.verify(
                headers: SCITTHeaders(statusToken: statusTokenBytes),
                certificate: certificate,
                host: host,
                role: .server,
                receiptPolicy: .required
            )
            #expect(Bool(false))
        } catch {
            #expect(error == .scitt(.partialHeaders))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsRequiredReceiptWhoseSubjectDoesNotMatchStatusToken() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let receipt = try VerifiedReceipt(
            treeSize: 1,
            leafIndex: 0,
            rootHash: Bytes(repeating: 1, count: 32),
            eventBytes: [9, 9, 9],
            subject: ReceiptSubject(
                agentID: Agent.ID(rawValue: "00000000-0000-0000-0000-000000000002"),
                name: token.payload.name
            ),
            keyID: [1, 2, 3, 4]
        )
        let verifier = try ConnectionSCITTVerifier(token: token, receipt: receipt)
        let connectionVerifier = SCITTConnectionVerifier(verifier: verifier)

        do {
            _ = try await connectionVerifier.verify(
                headers: SCITTHeaders(receipt: [1, 2, 3], statusToken: statusTokenBytes),
                certificate: certificate,
                host: host,
                role: .server,
                receiptPolicy: .required
            )
            #expect(Bool(false))
        } catch {
            #expect(error == .scitt(.invalidToken("SCITT receipt subject does not match status token")))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func fullReceiptCacheDoesNotElevateStatusTokenOnlyVerification() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let verifier = try ConnectionSCITTVerifier(token: token)
        let connectionVerifier = SCITTConnectionVerifier(
            verifier: verifier,
            cache: SCITTVerificationCache(currentUnixTime: { 100 })
        )

        let full = try await connectionVerifier.verify(
            headers: SCITTHeaders(receipt: [1, 2, 3], statusToken: statusTokenBytes),
            certificate: certificate,
            host: host,
            role: .server
        )
        let tokenOnly = try await connectionVerifier.verify(
            headers: SCITTHeaders(statusToken: statusTokenBytes),
            certificate: certificate,
            host: host,
            role: .server
        )

        expectSCITT(full, tier: .fullSCITT, matchedFingerprint: fingerprint)
        expectSCITT(tokenOnly, tier: .statusTokenVerified, matchedFingerprint: fingerprint)
        #expect(await verifier.tokenCalls() == 1)
        #expect(await verifier.receiptCalls() == 1)
    }

    @Test(.timeLimit(.minutes(1)))
    func optionalReceiptFailureDoesNotSatisfyRequiredReceiptCache() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let verifier = try ConnectionSCITTVerifier(token: token, receiptError: .invalidReceipt)
        let cache = SCITTVerificationCache()
        let connectionVerifier = SCITTConnectionVerifier(verifier: verifier, cache: cache)
        let headers = SCITTHeaders(receipt: [1, 2, 3], statusToken: statusTokenBytes)

        let optionalOutcome = try await connectionVerifier.verify(
            headers: headers,
            certificate: certificate,
            host: host,
            role: .server,
            receiptPolicy: .optional
        )

        expectSCITT(optionalOutcome, tier: .statusTokenVerified, matchedFingerprint: fingerprint)
        do {
            _ = try await connectionVerifier.verify(
                headers: headers,
                certificate: certificate,
                host: host,
                role: .server,
                receiptPolicy: .required
            )
            #expect(Bool(false))
        } catch {
            #expect(error == .dependency(type: "ConnectionError", message: "invalidReceipt"))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func outcomeCacheDoesNotBypassHostBinding() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let otherHost = try Host(rawValue: "other.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let verifier = try ConnectionSCITTVerifier(token: token)
        let cache = SCITTVerificationCache()
        let connectionVerifier = SCITTConnectionVerifier(verifier: verifier, cache: cache)

        let outcome = try await connectionVerifier.verify(
            headers: SCITTHeaders(statusToken: statusTokenBytes),
            certificate: certificate,
            host: host,
            role: .server
        )

        expectSCITT(outcome, tier: .statusTokenVerified, matchedFingerprint: fingerprint)
        do {
            _ = try await connectionVerifier.verify(
                headers: SCITTHeaders(statusToken: statusTokenBytes),
                certificate: certificate,
                host: otherHost,
                role: .server
            )
            #expect(Bool(false))
        } catch {
            #expect(error == .scitt(.hostMismatch(expected: otherHost, actual: host)))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func outcomeCacheDoesNotBypassRoleBinding() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let verifier = try ConnectionSCITTVerifier(token: token)
        let cache = SCITTVerificationCache()
        let connectionVerifier = SCITTConnectionVerifier(verifier: verifier, cache: cache)

        let outcome = try await connectionVerifier.verify(
            headers: SCITTHeaders(statusToken: statusTokenBytes),
            certificate: certificate,
            host: host,
            role: .server
        )

        expectSCITT(outcome, tier: .statusTokenVerified, matchedFingerprint: fingerprint)
        do {
            _ = try await connectionVerifier.verify(
                headers: SCITTHeaders(statusToken: statusTokenBytes),
                certificate: certificate,
                host: host,
                role: .identity
            )
            #expect(Bool(false))
        } catch {
            #expect(error == .scitt(.fingerprintMismatch))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsReceiptOnlyHeaders() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try connectionToken(host: host, fingerprint: fingerprint)
        let verifier = try ConnectionSCITTVerifier(token: token)
        let connectionVerifier = SCITTConnectionVerifier(verifier: verifier)

        do {
            _ = try await connectionVerifier.verify(
                headers: SCITTHeaders(receipt: [1, 2, 3]),
                certificate: certificate,
                host: host,
                role: .server
            )
            #expect(Bool(false))
        } catch {
            #expect(error == .scitt(.partialHeaders))
        }
    }
}

private enum ConnectionError: Error, Equatable {
    case invalidReceipt
}

private func expectSCITT(_ outcome: Outcome, tier: VerificationTier, matchedFingerprint: Fingerprint) {
    guard case .verified(.scitt(_, let actualTier, let actualFingerprint, nil)) = outcome else {
        #expect(Bool(false))
        return
    }
    #expect(actualTier == tier)
    #expect(actualFingerprint == matchedFingerprint)
}

private actor ConnectionSCITTVerifier: SCITTVerifying {
    private let token: VerifiedStatusToken
    private let receipt: VerifiedReceipt
    private let receiptError: ANSFailure?
    private var receipts = 0
    private var tokens = 0

    init(
        token: VerifiedStatusToken,
        receipt: VerifiedReceipt? = nil,
        receiptError: ConnectionError? = nil
    ) throws {
        self.token = token
        if let receipt {
            self.receipt = receipt
        } else {
            self.receipt = try VerifiedReceipt(
                treeSize: 1,
                leafIndex: 0,
                rootHash: Bytes(repeating: 1, count: 32),
                eventBytes: [4, 5, 6],
                subject: ReceiptSubject(agentID: token.payload.agentID, name: token.payload.name),
                keyID: [1, 2, 3, 4]
            )
        }
        self.receiptError = receiptError.map {
            .dependency(type: "ConnectionError", message: String(describing: $0))
        }
    }

    func verifyReceipt(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedReceipt {
        receipts += 1
        if let receiptError {
            throw receiptError
        }
        return receipt
    }

    func verifyStatusToken(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedStatusToken {
        tokens += 1
        return token
    }

    func receiptCalls() -> Int {
        receipts
    }

    func tokenCalls() -> Int {
        tokens
    }
}

private func connectionToken(host: Host, fingerprint: Fingerprint) throws -> VerifiedStatusToken {
    let payload = try StatusTokenPayload(
        agentID: Agent.ID(rawValue: "00000000-0000-0000-0000-000000000001"),
        name: Name(version: try Version("1.0.0"), host: host),
        status: .active,
        issuedAt: 100,
        expiresAt: 200,
        validServerCertificates: [
            SCITTCertificateEntry(fingerprint: fingerprint, kind: .server),
        ]
    )
    return try VerifiedStatusToken(payload: payload, keyID: [1, 2, 3, 4])
}
