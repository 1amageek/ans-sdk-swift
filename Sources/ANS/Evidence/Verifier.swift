#if !hasFeature(Embedded)
public actor Verifier {
    private let provider: any BadgeProviding
    private let badgeVerifier: BadgeVerifier
    private let cache: (any Caching)?
    private let failurePolicy: FailurePolicy
    private let dnsResolver: (any DNSResolving)?
    private let danePolicy: DANEPolicy
    private let scittConnectionVerifier: SCITTConnectionVerifier?

    public init(
        provider: any BadgeProviding,
        badgeVerifier: BadgeVerifier = BadgeVerifier(),
        cache: (any Caching)? = nil,
        failurePolicy: FailurePolicy = .failClosed,
        dnsResolver: (any DNSResolving)? = nil,
        danePolicy: DANEPolicy = .disabled,
        scittConnectionVerifier: SCITTConnectionVerifier? = nil
    ) {
        self.provider = provider
        self.badgeVerifier = badgeVerifier
        self.cache = cache
        self.failurePolicy = failurePolicy
        self.dnsResolver = dnsResolver
        self.danePolicy = danePolicy
        self.scittConnectionVerifier = scittConnectionVerifier
    }

    public func verifyServer(
        host: Host,
        fingerprint: Fingerprint,
        policy: Policy = .badgeRequired
    ) async throws(ANSFailure) -> Outcome {
        if let cachedOutcome = verifyFreshCache(host: host, fingerprint: fingerprint, policy: policy) {
            return cachedOutcome
        }

        do {
            let badge = try await provider.badge(for: host)
            guard let badge else {
                return .notANSAgent
            }
            cache?.insert(badge, for: host)
            return badgeVerifier.verifyServer(host: host, fingerprint: fingerprint, badge: badge, policy: policy)
        } catch {
            return try applyFailurePolicy(host: host, fingerprint: fingerprint, policy: policy, cause: error)
        }
    }

    public func verifyServer(
        host: Host,
        certificate: CertificateIdentity,
        port: UInt16 = 443,
        expectedAgentID: Agent.ID? = nil,
        expectedName: Name? = nil,
        policy: Policy = .badgeRequired
    ) async throws(ANSFailure) -> Outcome {
        let now = SCITTClock.unixTime()
        if let cachedOutcome = verifyFreshServerCertificateCache(
            host: host,
            certificate: certificate,
            expectedAgentID: expectedAgentID,
            expectedName: expectedName,
            currentUnixTime: now,
            policy: policy
        ) {
            return try await applyDANE(host: host, port: port, certificate: certificate, current: cachedOutcome)
        }

        do {
            let candidates: [Badge]
            if let multiProvider = provider as? any MultiBadgeProviding {
                candidates = try await multiProvider.badges(for: host)
            } else if let single = try await provider.badge(for: host) {
                candidates = [single]
            } else {
                candidates = []
            }
            guard !candidates.isEmpty else {
                return .notANSAgent
            }

            var lastRejected: Outcome?
            for badge in candidates {
                if let version = badge.name?.version, badge.name?.host == host {
                    cache?.insert(badge, for: host, version: version)
                } else {
                    cache?.insert(badge, for: host)
                }
                let outcome = badgeVerifier.verifyServer(
                    host: host,
                    certificate: certificate,
                    badge: badge,
                    expectedAgentID: expectedAgentID,
                    expectedName: expectedName,
                    currentUnixTime: now,
                    policy: policy
                )
                if outcome.allowsConnection {
                    return try await applyDANE(host: host, port: port, certificate: certificate, current: outcome)
                }
                lastRejected = outcome
            }
            return lastRejected ?? .notANSAgent
        } catch {
            let outcome = try applyServerCertificateFailurePolicy(
                host: host,
                certificate: certificate,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                currentUnixTime: now,
                policy: policy,
                cause: error
            )
            guard outcome.allowsConnection else {
                return outcome
            }
            return try await applyDANE(host: host, port: port, certificate: certificate, current: outcome)
        }
    }

    public func verifyClient(
        certificate: CertificateIdentity,
        expectedHost: Host? = nil,
        expectedAgentID: Agent.ID? = nil,
        expectedName: Name? = nil,
        policy: Policy = .badgeRequired
    ) async throws(ANSFailure) -> Outcome {
        let now = SCITTClock.unixTime()
        let host: Host
        if let expectedHost {
            host = expectedHost
        } else if let expectedName {
            host = expectedName.host
        } else {
            do {
                host = try certificate.host()
            } catch {
                return .rejected(.missingCertificateHost)
            }
        }

        let ansNames: [Name]
        do {
            ansNames = try certificate.ansNames()
        } catch {
            return .rejected(.missingANSName)
        }
        let version: Version?
        if let expectedName {
            version = expectedName.version
        } else if let first = ansNames.first {
            guard ansNames.allSatisfy({ $0 == first }) else {
                return .rejected(.missingANSName)
            }
            version = first.version
        } else {
            version = nil
        }

        if let version,
           let cachedOutcome = verifyFreshClientCache(
               host: host,
               version: version,
               certificate: certificate,
               expectedAgentID: expectedAgentID,
               expectedName: expectedName,
               currentUnixTime: now,
               policy: policy
           ) {
            return cachedOutcome
        } else if version == nil,
                  let cachedOutcome = verifyFreshClientCache(
                      host: host,
                      certificate: certificate,
                      expectedAgentID: expectedAgentID,
                      expectedName: expectedName,
                      currentUnixTime: now,
                      policy: policy
                  ) {
            return cachedOutcome
        }

        do {
            if let version, let versionedProvider = provider as? any VersionedBadgeProviding {
                guard let badge = try await versionedProvider.badge(for: host, version: version) else {
                    return .notANSAgent
                }
                cache?.insert(badge, for: host, version: version)
                return badgeVerifier.verifyClient(
                    certificate: certificate,
                    badge: badge,
                    expectedAgentID: expectedAgentID,
                    expectedName: expectedName,
                    currentUnixTime: now,
                    policy: policy
                )
            }
            if version == nil, let multiProvider = provider as? any MultiBadgeProviding {
                let candidates = try await multiProvider.badges(for: host)
                guard !candidates.isEmpty else {
                    return .notANSAgent
                }
                var bestFailure: Outcome?
                for candidate in candidates {
                    let outcome = badgeVerifier.verifyClient(
                        certificate: certificate,
                        badge: candidate,
                        expectedAgentID: expectedAgentID,
                        expectedName: expectedName,
                        currentUnixTime: now,
                        policy: policy
                    )
                    if outcome.allowsConnection {
                        cache?.insert(candidate, for: host)
                        return outcome
                    }
                    if bestFailure == nil {
                        bestFailure = outcome
                    }
                }
                return bestFailure ?? .notANSAgent
            }
            guard let badge = try await provider.badge(for: host) else {
                return .notANSAgent
            }
            if let version {
                cache?.insert(badge, for: host, version: version)
            } else {
                cache?.insert(badge, for: host)
            }
            return badgeVerifier.verifyClient(
                certificate: certificate,
                badge: badge,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                currentUnixTime: now,
                policy: policy
            )
        } catch {
            return try applyClientFailurePolicy(
                host: host,
                version: version,
                certificate: certificate,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                currentUnixTime: now,
                policy: policy,
                cause: error
            )
        }
    }

    public func verifyServerWithSCITT(
        host: Host,
        certificate: CertificateIdentity,
        headers: SCITTHeaders,
        port: UInt16 = 443,
        expectedAgentID: Agent.ID? = nil,
        expectedName: Name? = nil,
        policy: Policy = .badgeRequired,
        scittPolicy: SCITTPolicy = .withBadgeFallback
    ) async throws(ANSFailure) -> Outcome {
        var badgeFallback: Outcome?
        if scittPolicy == .badgeWithSCITTEnhancement {
            let badgeOutcome = try await verifyServer(
                host: host,
                certificate: certificate,
                port: port,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                policy: policy
            )
            guard badgeOutcome.allowsConnection, !headers.isEmpty else {
                return badgeOutcome
            }
            badgeFallback = badgeOutcome
        }

        guard headers.hasStatusToken else {
            if scittPolicy == .requireSCITT {
                throw headers.isEmpty ? .scitt(.missingHeaders) : .scitt(.partialHeaders)
            }
            if let badgeFallback {
                return badgeFallback
            }
            return try await verifyServer(
                host: host,
                certificate: certificate,
                port: port,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                policy: policy
            )
        }
        guard let scittConnectionVerifier else {
            if scittPolicy == .requireSCITT {
                throw .scitt(.invalidToken("SCITT headers are present but no SCITT verifier is configured"))
            }
            if let badgeFallback {
                return badgeFallback
            }
            return try await verifyServer(
                host: host,
                certificate: certificate,
                port: port,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                policy: policy
            )
        }
        let outcome = try await scittConnectionVerifier.verify(
            headers: headers,
            certificate: certificate,
            host: host,
            expectedAgentID: expectedAgentID,
            expectedName: expectedName,
            role: .server,
            receiptPolicy: scittPolicy.receiptPolicy
        ).includingBadge(badgeFallback?.badge)
        guard outcome.allowsConnection else {
            return outcome
        }
        return try await applyDANE(host: host, port: port, certificate: certificate, current: outcome)
    }

    public func verifyClientWithSCITT(
        certificate: CertificateIdentity,
        headers: SCITTHeaders,
        expectedHost: Host? = nil,
        expectedAgentID: Agent.ID? = nil,
        expectedName: Name? = nil,
        policy: Policy = .badgeRequired,
        scittPolicy: SCITTPolicy = .withBadgeFallback
    ) async throws(ANSFailure) -> Outcome {
        guard certificate.permitsMTLSClientAuth else {
            return .rejected(.certificateNotValidForClientAuth)
        }
        var badgeFallback: Outcome?
        if scittPolicy == .badgeWithSCITTEnhancement {
            let badgeOutcome = try await verifyClient(
                certificate: certificate,
                expectedHost: expectedHost,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                policy: policy
            )
            guard badgeOutcome.allowsConnection, !headers.isEmpty else {
                return badgeOutcome
            }
            badgeFallback = badgeOutcome
        }

        guard headers.hasStatusToken else {
            if scittPolicy == .requireSCITT {
                throw headers.isEmpty ? .scitt(.missingHeaders) : .scitt(.partialHeaders)
            }
            if let badgeFallback {
                return badgeFallback
            }
            return try await verifyClient(
                certificate: certificate,
                expectedHost: expectedHost,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                policy: policy
            )
        }
        guard let scittConnectionVerifier else {
            if scittPolicy == .requireSCITT {
                throw .scitt(.invalidToken("SCITT headers are present but no SCITT verifier is configured"))
            }
            if let badgeFallback {
                return badgeFallback
            }
            return try await verifyClient(
                certificate: certificate,
                expectedHost: expectedHost,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                policy: policy
            )
        }
        return try await scittConnectionVerifier.verify(
            headers: headers,
            certificate: certificate,
            host: expectedHost ?? expectedName?.host,
            expectedAgentID: expectedAgentID,
            expectedName: expectedName,
            role: .identity,
            receiptPolicy: scittPolicy.receiptPolicy
        ).includingBadge(badgeFallback?.badge)
    }

    @discardableResult
    public func prefetch(host: Host) async throws(ANSFailure) -> Badge? {
        if let cached = cache?.entry(for: host) {
            return cached.badge
        }

        let badge = try await provider.badge(for: host)
        if let badge {
            cache?.insert(badge, for: host)
        }
        return badge
    }

    public func invalidateCache(for host: Host) {
        cache?.invalidate(host: host)
    }

    private func verifyFreshCache(host: Host, fingerprint: Fingerprint, policy: Policy) -> Outcome? {
        guard let cache else {
            return nil
        }

        for entry in cache.entries(for: host) {
            let outcome = badgeVerifier.verifyServer(
                host: host,
                fingerprint: fingerprint,
                badge: entry.badge,
                policy: policy
            )
            if outcome.allowsConnection {
                return outcome
            }
        }

        return nil
    }

    private func verifyFreshClientCache(
        host: Host,
        certificate: CertificateIdentity,
        expectedAgentID: Agent.ID?,
        expectedName: Name?,
        currentUnixTime: Int64,
        policy: Policy
    ) -> Outcome? {
        guard let cache else {
            return nil
        }
        for entry in cache.entries(for: host) {
            let outcome = badgeVerifier.verifyClient(
                certificate: certificate,
                badge: entry.badge,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                currentUnixTime: currentUnixTime,
                policy: policy
            )
            if outcome.allowsConnection {
                return outcome
            }
        }
        return nil
    }

    private func verifyFreshClientCache(
        host: Host,
        version: Version,
        certificate: CertificateIdentity,
        expectedAgentID: Agent.ID?,
        expectedName: Name?,
        currentUnixTime: Int64,
        policy: Policy
    ) -> Outcome? {
        guard let cache else {
            return nil
        }
        guard let entry = cache.entry(for: host, version: version) else {
            return nil
        }
        let outcome = badgeVerifier.verifyClient(
            certificate: certificate,
            badge: entry.badge,
            expectedAgentID: expectedAgentID,
            expectedName: expectedName,
            currentUnixTime: currentUnixTime,
            policy: policy
        )
        if outcome.allowsConnection {
            return outcome
        }
        return nil
    }

    private func verifyFreshServerCertificateCache(
        host: Host,
        certificate: CertificateIdentity,
        expectedAgentID: Agent.ID?,
        expectedName: Name?,
        currentUnixTime: Int64,
        policy: Policy
    ) -> Outcome? {
        guard let cache else {
            return nil
        }
        for entry in cache.entries(for: host) {
            let outcome = badgeVerifier.verifyServer(
                host: host,
                certificate: certificate,
                badge: entry.badge,
                expectedAgentID: expectedAgentID,
                expectedName: expectedName,
                currentUnixTime: currentUnixTime,
                policy: policy
            )
            if outcome.allowsConnection {
                return outcome
            }
        }
        return nil
    }

    private func applyFailurePolicy(
        host: Host,
        fingerprint: Fingerprint,
        policy: Policy,
        cause: ANSFailure
    ) throws(ANSFailure) -> Outcome {
        switch failurePolicy {
        case .failClosed:
            throw cause
        case .failOpen:
            return .degraded(.verificationUnavailable, evidence: nil)
        case .failOpenWithCache(let maximumStaleness):
            guard let outcome = verifyStaleCache(
                host: host,
                fingerprint: fingerprint,
                policy: policy,
                maximumStaleness: maximumStaleness
            ) else {
                throw cause
            }
            return outcome
        }
    }

    private func applyClientFailurePolicy(
        host: Host,
        version: Version?,
        certificate: CertificateIdentity,
        expectedAgentID: Agent.ID?,
        expectedName: Name?,
        currentUnixTime: Int64,
        policy: Policy,
        cause: ANSFailure
    ) throws(ANSFailure) -> Outcome {
        switch failurePolicy {
        case .failClosed:
            throw cause
        case .failOpen:
            return .degraded(.verificationUnavailable, evidence: nil)
        case .failOpenWithCache(let maximumStaleness):
            guard let cache else {
                throw cause
            }
            let candidates: [Cache.Entry]
            if let version {
                candidates = cache.staleEntry(for: host, version: version, maximumStaleness: maximumStaleness).map { [$0] } ?? []
            } else {
                candidates = cache.staleEntries(for: host, maximumStaleness: maximumStaleness)
            }
            for entry in candidates {
                let outcome = badgeVerifier.verifyClient(
                    certificate: certificate,
                    badge: entry.badge,
                    expectedAgentID: expectedAgentID,
                    expectedName: expectedName,
                    currentUnixTime: currentUnixTime,
                    policy: policy
                )
                if outcome.allowsConnection {
                    return .degraded(.staleCachedBadge, evidence: .badge(entry.badge))
                }
            }
            throw cause
        }
    }

    private func applyServerCertificateFailurePolicy(
        host: Host,
        certificate: CertificateIdentity,
        expectedAgentID: Agent.ID?,
        expectedName: Name?,
        currentUnixTime: Int64,
        policy: Policy,
        cause: ANSFailure
    ) throws(ANSFailure) -> Outcome {
        switch failurePolicy {
        case .failClosed:
            throw cause
        case .failOpen:
            return .degraded(.verificationUnavailable, evidence: nil)
        case .failOpenWithCache(let maximumStaleness):
            guard let cache else {
                throw cause
            }
            for entry in cache.staleEntries(for: host, maximumStaleness: maximumStaleness) {
                let outcome = badgeVerifier.verifyServer(
                    host: host,
                    certificate: certificate,
                    badge: entry.badge,
                    expectedAgentID: expectedAgentID,
                    expectedName: expectedName,
                    currentUnixTime: currentUnixTime,
                    policy: policy
                )
                if outcome.allowsConnection {
                    return .degraded(.staleCachedBadge, evidence: .badge(entry.badge))
                }
            }
            throw cause
        }
    }

    private func verifyStaleCache(
        host: Host,
        fingerprint: Fingerprint,
        policy: Policy,
        maximumStaleness: Duration
    ) -> Outcome? {
        guard let cache else {
            return nil
        }

        for entry in cache.staleEntries(for: host, maximumStaleness: maximumStaleness) {
            let outcome = badgeVerifier.verifyServer(
                host: host,
                fingerprint: fingerprint,
                badge: entry.badge,
                policy: policy
            )
            if outcome.allowsConnection {
                return .degraded(.staleCachedBadge, evidence: .badge(entry.badge))
            }
        }

        return nil
    }

    private func applyDANE(
        host: Host,
        port: UInt16,
        certificate: CertificateIdentity,
        current: Outcome
    ) async throws(ANSFailure) -> Outcome {
        guard danePolicy.shouldVerify else {
            return current
        }
        guard let dnsResolver else {
            return danePolicy.isRequired ? .rejected(.daneRequiredButMissing) : current
        }

        do {
            let records: [TLSARecord]
            switch try await dnsResolver.lookupTLSARecords(for: host, port: port) {
            case .found(let found):
                records = found
            case .notFound:
                records = []
            case .dnssecFailed:
                // ANS-6 §5.3: DNSSEC bogus MUST always reject.
                return .rejected(.dnsFailure("DNSSEC validation failed"))
            }
            let result = DANE.verify(certificate: certificate, records: records, policy: danePolicy)
            guard result.isAcceptable(for: danePolicy) else {
                switch result {
                case .noRecords:
                    return .rejected(.daneRequiredButMissing)
                case .dnssecFailed:
                    return .rejected(.dnsFailure("DNSSEC validation failed"))
                default:
                    return .rejected(.daneMismatch)
                }
            }
            return current
        } catch {
            if danePolicy.isRequired {
                return .rejected(.dnsFailure("\(error)"))
            }
            return current
        }
    }
}
#endif
