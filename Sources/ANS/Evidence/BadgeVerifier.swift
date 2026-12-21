public struct BadgeVerifier: Sendable {
    public init() {}

    public func verifyServer(
        host: Host,
        fingerprint: Fingerprint,
        badge: Badge?,
        expectedAgentID: Agent.ID? = nil,
        expectedName: Name? = nil,
        policy: Policy = .badgeRequired
    ) -> Outcome {
        switch policy {
        case .pkiOnly:
            return .verified(.pki)
        case .badgeRequired:
            return verifyStrict(
                host: host,
                fingerprint: fingerprint,
                badge: badge,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName
            )
        case .allowDeprecatedBadge:
            return verifyAllowingDeprecated(
                host: host,
                fingerprint: fingerprint,
                badge: badge,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName
            )
        }
    }

    public func verifyServer(
        host: Host,
        certificate: CertificateIdentity,
        badge: Badge?,
        expectedAgentID: Agent.ID? = nil,
        expectedName: Name? = nil,
        currentUnixTime: Int64? = nil,
        policy: Policy = .badgeRequired
    ) -> Outcome {
        if let currentUnixTime, !certificate.isValid(at: currentUnixTime) {
            return .rejected(.certificateExpiredOrNotYetValid)
        }
        let fingerprintOutcome = verifyServer(
            host: host,
            fingerprint: certificate.fingerprint,
            badge: badge,
            expectedAgentID: expectedAgentID,
            expectedName: expectedName,
            policy: policy
        )
        guard fingerprintOutcome.allowsConnection else {
            return fingerprintOutcome
        }

        guard certificate.matches(host: host) else {
            do {
                let certificateHost = try certificate.host()
                return .rejected(.certificateHostMismatch(expected: host, actual: certificateHost))
            } catch {
                return .rejected(.missingCertificateHost)
            }
        }

        return fingerprintOutcome
    }

    public func verifyClient(
        certificate: CertificateIdentity,
        badge: Badge?,
        expectedAgentID: Agent.ID? = nil,
        expectedName: Name? = nil,
        currentUnixTime: Int64? = nil,
        policy: Policy = .badgeRequired
    ) -> Outcome {
        guard policy != .pkiOnly else {
            return .verified(.pki)
        }
        if let currentUnixTime, !certificate.isValid(at: currentUnixTime) {
            return .rejected(.certificateExpiredOrNotYetValid)
        }
        guard certificate.permitsMTLSClientAuth else {
            return .rejected(.certificateNotValidForClientAuth)
        }
        guard let badge else {
            return .notANSAgent
        }
        if let expectedAgentID, badge.agentID != expectedAgentID {
            return .rejected(.agentIDMismatch(expected: expectedAgentID, actual: badge.agentID))
        }
        if let expectedName {
            guard let badgeName = badge.name else {
                return .rejected(.missingANSName)
            }
            guard badgeName == expectedName else {
                return .rejected(.ansNameMismatch(expected: expectedName, actual: badgeName))
            }
        }
        guard badge.status.allowsConnection else {
            return .rejected(.badgeStatusRejected(badge.status))
        }
        guard let primaryExpected = badge.identityFingerprints.first else {
            return .rejected(.missingIdentityFingerprint)
        }
        guard badge.matchesIdentityFingerprint(certificate.fingerprint) else {
            return .rejected(.fingerprintMismatch(expected: primaryExpected, actual: certificate.fingerprint))
        }

        guard certificate.matches(host: badge.host) else {
            do {
                let certificateHost = try certificate.host()
                return .rejected(.certificateHostMismatch(expected: badge.host, actual: certificateHost))
            } catch {
                return .rejected(.missingCertificateHost)
            }
        }

        if let badgeName = badge.name {
            guard badgeName.host == badge.host else {
                return .rejected(.badgeHostMismatch(expected: badgeName.host, actual: badge.host))
            }
        }

        // ANS-2 §3.1 & ANS-6 §6.1: ANS URI SAN is optional; if present, every ans:// URI MUST match badge.name.
        let certificateANSNames: [Name]
        do {
            certificateANSNames = try certificate.ansNames()
        } catch {
            return .rejected(.missingANSName)
        }
        if !certificateANSNames.isEmpty {
            guard let badgeName = badge.name else {
                return .rejected(.missingANSName)
            }
            for candidate in certificateANSNames where candidate != badgeName {
                return .rejected(.ansNameMismatch(expected: badgeName, actual: candidate))
            }
        }

        if badge.status == .deprecated, policy == .allowDeprecatedBadge {
            return .degraded(.deprecatedBadge, evidence: .badge(badge))
        }
        if badge.status == .deprecated {
            return .rejected(.badgeStatusRejected(badge.status))
        }
        return .verified(.badge(badge))
    }

    private func verifyStrict(
        host: Host,
        fingerprint: Fingerprint,
        badge: Badge?,
        expectedAgentID: Agent.ID?,
        expectedName: Name?
    ) -> Outcome {
        guard let badge else {
            return .notANSAgent
        }

        guard badge.host == host else {
            return .rejected(.badgeHostMismatch(expected: host, actual: badge.host))
        }

        if let badgeName = badge.name, badgeName.host != badge.host {
            return .rejected(.badgeHostMismatch(expected: badgeName.host, actual: badge.host))
        }

        if let expectedAgentID, badge.agentID != expectedAgentID {
            return .rejected(.agentIDMismatch(expected: expectedAgentID, actual: badge.agentID))
        }

        if let expectedName {
            guard let badgeName = badge.name else {
                return .rejected(.missingANSName)
            }
            guard badgeName == expectedName else {
                return .rejected(.ansNameMismatch(expected: expectedName, actual: badgeName))
            }
        }

        guard badge.status.isAcceptableForStrictVerification else {
            return .rejected(.badgeStatusRejected(badge.status))
        }

        guard let primaryExpected = badge.serverFingerprints.first else {
            return .rejected(.missingServerFingerprint)
        }

        guard badge.matchesServerFingerprint(fingerprint) else {
            return .rejected(.fingerprintMismatch(expected: primaryExpected, actual: fingerprint))
        }

        return .verified(.badge(badge))
    }

    private func verifyAllowingDeprecated(
        host: Host,
        fingerprint: Fingerprint,
        badge: Badge?,
        expectedAgentID: Agent.ID?,
        expectedName: Name?
    ) -> Outcome {
        let strictOutcome = verifyStrict(
            host: host,
            fingerprint: fingerprint,
            badge: badge,
            expectedAgentID: expectedAgentID,
            expectedName: expectedName
        )
        guard case .rejected(.badgeStatusRejected(let status)) = strictOutcome, status == .deprecated else {
            return strictOutcome
        }

        guard let badge else {
            return .notANSAgent
        }

        guard let primaryExpected = badge.serverFingerprints.first else {
            return .rejected(.missingServerFingerprint)
        }

        guard badge.matchesServerFingerprint(fingerprint) else {
            return .rejected(.fingerprintMismatch(expected: primaryExpected, actual: fingerprint))
        }

        return .degraded(.deprecatedBadge, evidence: .badge(badge))
    }
}
