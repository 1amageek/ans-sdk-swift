public enum Outcome: Sendable, Hashable {
    case verified(Evidence)
    case notANSAgent
    case degraded(Reason, evidence: Evidence?)
    case rejected(Reason)

    public enum Evidence: Sendable, Hashable {
        case pki
        case badge(Badge)
        case scitt(
            token: VerifiedStatusToken,
            tier: VerificationTier,
            matchedFingerprint: Fingerprint,
            badge: Badge?
        )
    }

    public enum Reason: Sendable, Hashable {
        case deprecatedBadge
        case staleCachedBadge
        case verificationUnavailable
        case badgeHostMismatch(expected: Host, actual: Host)
        case badgeStatusRejected(Badge.Status)
        case missingServerFingerprint
        case missingIdentityFingerprint
        case missingCertificateHost
        case missingANSName
        case fingerprintMismatch(expected: Fingerprint, actual: Fingerprint)
        case certificateHostMismatch(expected: Host, actual: Host)
        case certificateExpiredOrNotYetValid
        case certificateNotValidForClientAuth
        case agentIDMismatch(expected: Agent.ID, actual: Agent.ID?)
        case ansNameMismatch(expected: Name, actual: Name)
        case daneRequiredButMissing
        case daneMismatch
        case dnsFailure(String)
        case transparencyLogFailure(String)
        case scittFailure(String)
    }
}

extension Outcome {
    public var allowsConnection: Bool {
        switch self {
        case .verified, .degraded:
            true
        case .notANSAgent, .rejected:
            false
        }
    }

    public var evidence: Evidence? {
        switch self {
        case .verified(let evidence):
            evidence
        case .degraded(_, let evidence):
            evidence
        case .notANSAgent, .rejected:
            nil
        }
    }

    public var badge: Badge? {
        switch evidence {
        case .badge(let badge):
            badge
        case .scitt(_, _, _, let badge):
            badge
        case .pki, nil:
            nil
        }
    }

    public var verificationTier: VerificationTier? {
        switch evidence {
        case .badge:
            .badgeOnly
        case .scitt(_, let tier, _, _):
            tier
        case .pki, nil:
            nil
        }
    }

    func includingBadge(_ badge: Badge?) -> Outcome {
        guard let badge else {
            return self
        }

        switch self {
        case .verified(.scitt(let token, let tier, let fingerprint, _)):
            return .verified(
                .scitt(token: token, tier: tier, matchedFingerprint: fingerprint, badge: badge)
            )
        case .degraded(let reason, .scitt(let token, let tier, let fingerprint, _)):
            return .degraded(
                reason,
                evidence: .scitt(token: token, tier: tier, matchedFingerprint: fingerprint, badge: badge)
            )
        case .verified, .degraded, .notANSAgent, .rejected:
            return self
        }
    }
}
