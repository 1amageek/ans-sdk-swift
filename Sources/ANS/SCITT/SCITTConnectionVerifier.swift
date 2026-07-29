#if !hasFeature(Embedded)
public struct SCITTConnectionVerifier: Sendable {
    public enum Role: Sendable, Hashable {
        case server
        case identity
    }

    private let verifier: any SCITTVerifying
    private let cache: SCITTVerificationCache?

    public init(verifier: any SCITTVerifying, cache: SCITTVerificationCache? = nil) {
        self.verifier = verifier
        self.cache = cache
    }

    public func verify(
        headers: SCITTHeaders,
        certificate: CertificateIdentity,
        host: Host,
        role: Role,
        receiptPolicy: ReceiptPolicy = .optional
    ) async throws(ANSFailure) -> Outcome {
        guard !headers.isEmpty else {
            throw .scitt(.missingHeaders)
        }
        guard headers.hasStatusToken else {
            throw .scitt(.partialHeaders)
        }

        let tokenHash = SCITTVerificationCache.hash(headers.statusToken)
        let receiptHash = headers.hasReceipt ? SCITTVerificationCache.hash(headers.receipt) : nil
        let context = SCITTVerificationCache.OutcomeContext(
            certificateFingerprint: certificate.fingerprint,
            host: host,
            role: role
        )

        let token: VerifiedStatusToken
        if let cachedToken = cache?.verifiedStatusToken(hash: tokenHash) {
            token = cachedToken
        } else {
            token = try await verifier.verifyStatusToken(headers.statusToken)
            cache?.insertVerifiedStatusToken(token, hash: tokenHash)
        }
        let payload = token.payload

        try withANSFailure {
            try validate(payload: payload, certificate: certificate, host: host, role: role)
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
            payload: payload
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

        switch role {
        case .server:
            guard certificate.matches(host: host) else {
                let certificateHost: Host
                do {
                    certificateHost = try certificate.host()
                } catch {
                    throw SCITTError.missingCertificateHost
                }
                throw SCITTError.certificateHostMismatch(expected: host, actual: certificateHost)
            }
        case .identity:
            let certificateName: Name
            do {
                certificateName = try certificate.ansName()
            } catch {
                throw SCITTError.missingANSName
            }
            guard certificateName == payload.name else {
                throw SCITTError.ansNameMismatch(expected: payload.name, actual: certificateName)
            }
        }
    }

    private func verifyReceipt(
        headers: SCITTHeaders,
        receiptHash: Bytes?,
        receiptPolicy: ReceiptPolicy,
        payload: StatusTokenPayload
    ) async throws(ANSFailure) -> ReceiptVerification {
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
