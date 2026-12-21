#if !hasFeature(Embedded)
public struct SCITTConnectionVerifier: Sendable {
    public enum Role: Sendable, Hashable {
        case server
        case identity
    }

    private let verifier: any SCITTVerifying
    private let cache: SCITTVerificationCache?
    private let currentUnixTime: @Sendable () -> Int64

    public init(
        verifier: any SCITTVerifying,
        cache: SCITTVerificationCache? = nil,
        currentUnixTime: @escaping @Sendable () -> Int64 = SCITTClock.unixTime
    ) {
        self.verifier = verifier
        self.cache = cache
        self.currentUnixTime = currentUnixTime
    }

    public func verify(
        headers: SCITTHeaders,
        certificate: CertificateIdentity,
        host: Host? = nil,
        expectedAgentID: Agent.ID? = nil,
        expectedName: Name? = nil,
        role: Role,
        receiptPolicy: ReceiptPolicy = .optional
    ) async throws(ANSFailure) -> Outcome {
        guard !headers.isEmpty else {
            throw .scitt(.missingHeaders)
        }
        guard headers.hasStatusToken else {
            throw .scitt(.partialHeaders)
        }

        // ANS-6 §11.1: Stop authenticating with an expired leaf even while the status token is fresh.
        let now = currentUnixTime()
        guard certificate.isValid(at: now) else {
            throw .scitt(.invalidToken("Presented certificate is expired or not yet valid"))
        }

        let tokenHash = SCITTVerificationCache.hash(headers.statusToken)
        let receiptHash = headers.hasReceipt ? SCITTVerificationCache.hash(headers.receipt) : nil

        let token: VerifiedStatusToken
        if let cachedToken = cache?.verifiedStatusToken(hash: tokenHash) {
            token = cachedToken
        } else {
            token = try await verifier.verifyStatusToken(headers.statusToken)
            cache?.insertVerifiedStatusToken(token, hash: tokenHash)
        }
        let payload = token.payload

        if let expectedAgentID, payload.agentID != expectedAgentID {
            throw .scitt(.invalidToken("Status token agent_id does not match expected registration"))
        }
        if let expectedName, payload.name != expectedName {
            throw .scitt(.ansNameMismatch(expected: expectedName, actual: payload.name))
        }

        let effectiveHost: Host
        if let host {
            effectiveHost = host
        } else if role == .identity {
            effectiveHost = payload.name.host
        } else {
            throw .scitt(.missingCertificateHost)
        }

        let context = SCITTVerificationCache.OutcomeContext(
            certificateFingerprint: certificate.fingerprint,
            host: effectiveHost,
            role: role
        )

        try withANSFailure {
            try validate(payload: payload, certificate: certificate, host: effectiveHost, role: role)
        }
        if receiptPolicy == .required, !headers.hasReceipt {
            throw .scitt(.partialHeaders)
        }
        if let cached = cache?.outcome(context: context, tokenHash: tokenHash, receiptHash: receiptHash),
           acceptsCachedOutcome(cached.outcome, receiptHash: receiptHash, policy: receiptPolicy) {
            return cached.outcome
        }

        let receipt = try await verifyReceipt(
            headers: headers,
            receiptHash: receiptHash,
            receiptPolicy: receiptPolicy,
            token: token
        )

        let tier: VerificationTier = receipt.isVerified ? .fullSCITT : .statusTokenVerified
        let outcome = Outcome.verified(
            .scitt(
                token: token,
                tier: tier,
                matchedFingerprint: certificate.fingerprint,
                badge: nil
            )
        )
        cacheOutcome(outcome, token: token, context: context, tokenHash: tokenHash, receiptHash: receipt.hash)
        return outcome
    }

    private func validate(
        payload: StatusTokenPayload,
        certificate: CertificateIdentity,
        host: Host,
        role: Role
    ) throws(SCITTError) {
        guard payload.status.allowsConnection else {
            throw SCITTError.invalidStatus(payload.status)
        }
        guard payload.name.host == host else {
            throw SCITTError.hostMismatch(expected: host, actual: payload.name.host)
        }

        let matched: Bool
        switch role {
        case .server:
            matched = payload.matchesServerCertificate(certificate.fingerprint)
        case .identity:
            matched = payload.matchesIdentityCertificate(certificate.fingerprint)
        }
        guard matched else {
            throw SCITTError.fingerprintMismatch
        }

        // ANS-2 §3.1 & ANS-6 §5.2, §6.3: Both server and identity certificates MUST have DNS SAN coverage.
        guard certificate.matches(host: host) else {
            let certificateHost: Host
            do {
                certificateHost = try certificate.host()
            } catch {
                throw SCITTError.missingCertificateHost
            }
            throw SCITTError.certificateHostMismatch(expected: host, actual: certificateHost)
        }

        // ANS-2 §3.1 & ANS-6 §6.1: ANS URI SAN is optional on identity certificates,
        // but if any ans:// URI SAN is present, every such URI MUST match the registration's full ANSName.
        if role == .identity {
            let uriNames: [Name]
            do {
                uriNames = try certificate.ansNames()
            } catch {
                throw SCITTError.invalidToken("Certificate contains an invalid ANS URI SAN")
            }
            for candidate in uriNames where candidate != payload.name {
                throw SCITTError.ansNameMismatch(expected: payload.name, actual: candidate)
            }
        }
    }

    private func verifyReceipt(
        headers: SCITTHeaders,
        receiptHash: Bytes?,
        receiptPolicy: ReceiptPolicy,
        token: VerifiedStatusToken
    ) async throws(ANSFailure) -> ReceiptVerification {
        let payload = token.payload
        guard let receiptHash else {
            if receiptPolicy == .required {
                throw .scitt(.partialHeaders)
            }
            return ReceiptVerification(hash: nil, isVerified: false)
        }

        let receipt: VerifiedReceipt
        if let cachedReceipt = cache?.verifiedReceipt(hash: receiptHash) {
            receipt = cachedReceipt
        } else {
            do {
                receipt = try await verifier.verifyReceipt(headers.receipt)
            } catch {
                if receiptPolicy != .optional {
                    throw error
                }
                return ReceiptVerification(hash: receiptHash, isVerified: false)
            }
        }

        // ANS-6 §4.3 & §6.3: Receipt and status token MUST verify under the same trusted TL.
        let sameTL: Bool
        if let tokenOrigin = token.keyOrigin, let receiptOrigin = receipt.keyOrigin {
            sameTL = tokenOrigin == receiptOrigin
        } else if let tokenOrigin = token.keyOrigin, let receiptIssuer = receipt.issuer {
            sameTL = tokenOrigin == receiptIssuer
        } else {
            sameTL = receipt.keyID == token.keyID
        }
        guard sameTL else {
            if receiptPolicy != .optional {
                throw .scitt(.invalidToken("SCITT receipt and status token were signed by different Transparency Logs"))
            }
            return ReceiptVerification(hash: receiptHash, isVerified: false)
        }

        guard receipt.subject.agentID == payload.agentID,
              receipt.subject.name == payload.name else {
            if receiptPolicy != .optional {
                throw .scitt(.invalidToken("SCITT receipt subject does not match status token"))
            }
            return ReceiptVerification(hash: receiptHash, isVerified: false)
        }

        cache?.insertVerifiedReceipt(receipt, hash: receiptHash)
        return ReceiptVerification(hash: receiptHash, isVerified: true)
    }

    private func acceptsCachedOutcome(
        _ outcome: Outcome,
        receiptHash: Bytes?,
        policy: ReceiptPolicy
    ) -> Bool {
        guard receiptHash != nil, policy != .optional else {
            return true
        }
        return outcome.verificationTier == .fullSCITT
    }

    private func cacheOutcome(
        _ outcome: Outcome,
        token: VerifiedStatusToken,
        context: SCITTVerificationCache.OutcomeContext,
        tokenHash: Bytes,
        receiptHash: Bytes?
    ) {
        cache?.insertOutcome(
            SCITTVerificationCache.CachedOutcome(outcome: outcome, token: token, expiresAt: token.payload.expiresAt),
            context: context,
            tokenHash: tokenHash,
            receiptHash: receiptHash
        )
    }

    private struct ReceiptVerification {
        let hash: Bytes?
        let isVerified: Bool
    }
}
#endif
