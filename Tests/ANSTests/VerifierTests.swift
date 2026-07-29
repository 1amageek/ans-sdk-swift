import Testing
import ANS

@Suite("Verifier")
struct VerifierTests {
    @Test(.timeLimit(.minutes(1)))
    func verifiesMatchingBadge() throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)

        let outcome = BadgeVerifier().verifyServer(host: host, fingerprint: fingerprint, badge: badge)

        #expect(outcome == .verified(.badge(badge)))
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsMismatchedFingerprint() throws {
        let host = try Host(rawValue: "agent.example.com")
        let expected = try Fingerprint.sha256(bytes: [1, 2, 3])
        let actual = try Fingerprint.sha256(bytes: [4, 5, 6])
        let badge = Badge(host: host, status: .active, serverFingerprint: expected)

        let outcome = BadgeVerifier().verifyServer(host: host, fingerprint: actual, badge: badge)

        #expect(outcome == .rejected(.fingerprintMismatch(expected: expected, actual: actual)))
    }

    @Test(.timeLimit(.minutes(1)))
    func returnsNotANSAgentWhenBadgeIsMissing() throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])

        let outcome = BadgeVerifier().verifyServer(host: host, fingerprint: fingerprint, badge: nil)

        #expect(outcome == .notANSAgent)
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsMissingServerFingerprint() throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let badge = Badge(host: host, status: .active)

        let outcome = BadgeVerifier().verifyServer(host: host, fingerprint: fingerprint, badge: badge)

        #expect(outcome == .rejected(.missingServerFingerprint))
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsTerminalBadgeStatuses() throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let verifier = BadgeVerifier()

        for status in [Badge.Status.expired, .revoked] {
            let badge = Badge(host: host, status: status, serverFingerprint: fingerprint)

            #expect(verifier.verifyServer(host: host, fingerprint: fingerprint, badge: badge) == .rejected(.badgeStatusRejected(status)))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsCertificateHostMismatch() throws {
        let host = try Host(rawValue: "agent.example.com")
        let certificateHost = try Host(rawValue: "other.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: certificateHost.rawValue)

        let outcome = BadgeVerifier().verifyServer(host: host, certificate: certificate, badge: badge)

        #expect(outcome == .rejected(.certificateHostMismatch(expected: host, actual: certificateHost)))
    }

    @Test(.timeLimit(.minutes(1)))
    func acceptsCertificateWhenExpectedHostIsNotFirstDNSName() throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)
        let certificate = CertificateIdentity(
            commonName: "other.example.com",
            dnsNames: ["other.example.com", host.rawValue],
            fingerprint: fingerprint
        )

        let outcome = BadgeVerifier().verifyServer(host: host, certificate: certificate, badge: badge)

        #expect(outcome == .verified(.badge(badge)))
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsClientWithoutIdentityFingerprint() throws {
        let host = try Host(rawValue: "agent.example.com")
        let version = try Version("1.0.0")
        let name = Name(version: version, host: host)
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity(
            commonName: host.rawValue,
            dnsNames: [host.rawValue],
            uriNames: [name.rawValue],
            fingerprint: fingerprint
        )
        let badge = Badge(name: name, host: host, status: .active)

        let outcome = BadgeVerifier().verifyClient(certificate: certificate, badge: badge)

        #expect(outcome == .rejected(.missingIdentityFingerprint))
    }

    @Test(.timeLimit(.minutes(1)))
    func allowsDeprecatedOnlyWhenPolicyAllowsIt() throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let badge = Badge(host: host, status: .deprecated, serverFingerprint: fingerprint)
        let verifier = BadgeVerifier()

        #expect(verifier.verifyServer(host: host, fingerprint: fingerprint, badge: badge) == .rejected(.badgeStatusRejected(.deprecated)))
        #expect(
            verifier.verifyServer(
                host: host,
                fingerprint: fingerprint,
                badge: badge,
                policy: .allowDeprecatedBadge
            ) == .degraded(.deprecatedBadge, evidence: .badge(badge))
        )
    }

    @Test(.timeLimit(.minutes(1)))
    func verifierUsesFreshCacheBeforeProvider() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)
        let cache = Cache()
        cache.insert(badge, for: host)
        let provider = RecordingProvider(badge: nil)
        let verifier = Verifier(provider: provider, cache: cache)

        let outcome = try await verifier.verifyServer(host: host, fingerprint: fingerprint)

        #expect(outcome == .verified(.badge(badge)))
        #expect(await provider.callCount() == 0)
    }

    @Test(.timeLimit(.minutes(1)))
    func verifierRefreshesWhenCachedFingerprintMismatches() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let oldFingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let newFingerprint = try Fingerprint.sha256(bytes: [4, 5, 6])
        let oldBadge = Badge(host: host, status: .active, serverFingerprint: oldFingerprint)
        let newBadge = Badge(host: host, status: .active, serverFingerprint: newFingerprint)
        let cache = Cache()
        cache.insert(oldBadge, for: host)
        let provider = RecordingProvider(badge: newBadge)
        let verifier = Verifier(provider: provider, cache: cache)

        let outcome = try await verifier.verifyServer(host: host, fingerprint: newFingerprint)

        #expect(outcome == .verified(.badge(newBadge)))
        #expect(await provider.callCount() == 1)
        #expect(cache.entry(for: host)?.badge == newBadge)
    }

    @Test(.timeLimit(.minutes(1)))
    func verifierUsesStaleCacheWhenFailurePolicyAllowsIt() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)
        let configuration = try Cache.Configuration(defaultTTL: .zero)
        let cache = Cache(configuration: configuration)
        cache.insert(badge, for: host)
        let provider = ThrowingProvider()
        let verifier = Verifier(
            provider: provider,
            cache: cache,
            failurePolicy: .failOpenWithCache(maximumStaleness: .seconds(10))
        )

        let outcome = try await verifier.verifyServer(host: host, fingerprint: fingerprint)

        #expect(outcome == .degraded(.staleCachedBadge, evidence: .badge(badge)))
    }

    @Test(.timeLimit(.minutes(1)))
    func requireSCITTRejectsMissingHeaders() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity(
            commonName: host.rawValue,
            dnsNames: [host.rawValue],
            uriNames: [],
            fingerprint: fingerprint
        )
        let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)
        let verifier = Verifier(provider: RecordingProvider(badge: badge))

        do {
            _ = try await verifier.verifyServerWithSCITT(
                host: host,
                certificate: certificate,
                headers: SCITTHeaders(),
                scittPolicy: .requireSCITT
            )
            #expect(Bool(false))
        } catch {
            #expect(error == .scitt(.missingHeaders))
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func badgeWithSCITTEnhancementFallsBackWhenHeadersAreAbsent() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity(
            commonName: host.rawValue,
            dnsNames: [host.rawValue],
            uriNames: [],
            fingerprint: fingerprint
        )
        let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)
        let provider = RecordingProvider(badge: badge)
        let verifier = Verifier(provider: provider)

        let outcome = try await verifier.verifyServerWithSCITT(
            host: host,
            certificate: certificate,
            headers: SCITTHeaders(),
            scittPolicy: .badgeWithSCITTEnhancement
        )

        #expect(outcome == .verified(.badge(badge)))
        #expect(await provider.callCount() == 1)
    }

    @Test(.timeLimit(.minutes(1)))
    func scittHeadersUseBadgeWhenNoSCITTVerifierIsConfigured() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)
        let provider = RecordingProvider(badge: badge)
        let verifier = Verifier(provider: provider)

        let outcome = try await verifier.verifyServerWithSCITT(
            host: host,
            certificate: certificate,
            headers: SCITTHeaders(statusToken: [1]),
            scittPolicy: .withBadgeFallback
        )

        #expect(outcome == .verified(.badge(badge)))
        #expect(await provider.callCount() == 1)
    }

    @Test(.timeLimit(.minutes(1)))
    func presentedInvalidSCITTDoesNotDowngradeToBadge() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)
        let provider = RecordingProvider(badge: badge)
        let verifier = Verifier(
            provider: provider,
            scittConnectionVerifier: SCITTConnectionVerifier(verifier: FailingSCITTVerifier())
        )

        do {
            _ = try await verifier.verifyServerWithSCITT(
                host: host,
                certificate: certificate,
                headers: SCITTHeaders(statusToken: [1]),
                scittPolicy: .withBadgeFallback
            )
            #expect(Bool(false))
        } catch {
            #expect(error == .scitt(.invalidToken("test invalid token")))
        }
        #expect(await provider.callCount() == 0)
    }

    @Test(.timeLimit(.minutes(1)))
    func badgeFirstEnhancementCarriesVerifiedBadgeIntoSCITTEvidence() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let badge = Badge(host: host, status: .active, serverFingerprint: fingerprint)
        let token = try statusToken(host: host, fingerprint: fingerprint)
        let verifier = Verifier(
            provider: RecordingProvider(badge: badge),
            scittConnectionVerifier: SCITTConnectionVerifier(
                verifier: SuccessfulSCITTVerifier(token: token)
            )
        )

        let outcome = try await verifier.verifyServerWithSCITT(
            host: host,
            certificate: certificate,
            headers: SCITTHeaders(statusToken: [1]),
            scittPolicy: .badgeWithSCITTEnhancement
        )

        guard case .verified(.scitt(_, .statusTokenVerified, let matched, let carriedBadge)) = outcome else {
            #expect(Bool(false))
            return
        }
        #expect(matched == fingerprint)
        #expect(carriedBadge == badge)
    }

    @Test(.timeLimit(.minutes(1)))
    func requireSCITTAcceptsValidStatusTokenWithoutReceipt() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity.fromFingerprint(fingerprint, commonName: host.rawValue)
        let token = try statusToken(host: host, fingerprint: fingerprint)
        let verifier = Verifier(
            provider: RecordingProvider(badge: nil),
            scittConnectionVerifier: SCITTConnectionVerifier(
                verifier: SuccessfulSCITTVerifier(token: token)
            )
        )

        let outcome = try await verifier.verifyServerWithSCITT(
            host: host,
            certificate: certificate,
            headers: SCITTHeaders(statusToken: [1]),
            scittPolicy: .requireSCITT
        )

        #expect(outcome.verificationTier == .statusTokenVerified)
    }
}

private actor RecordingProvider: BadgeProviding {
    private let storedBadge: Badge?
    private var calls = 0

    init(badge: Badge?) {
        self.storedBadge = badge
    }

    func badge(for host: Host) async throws(ANSFailure) -> Badge? {
        calls += 1
        return storedBadge
    }

    func callCount() -> Int {
        calls
    }
}

private struct ThrowingProvider: BadgeProviding {
    func badge(for host: Host) async throws(ANSFailure) -> Badge? {
        throw .dependency(type: "ProviderError", message: "unavailable")
    }
}

private struct SuccessfulSCITTVerifier: SCITTVerifying {
    let token: VerifiedStatusToken

    func verifyReceipt(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedReceipt {
        throw .scitt(.invalidToken("unexpected receipt"))
    }

    func verifyStatusToken(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedStatusToken {
        token
    }
}

private struct FailingSCITTVerifier: SCITTVerifying {
    func verifyReceipt(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedReceipt {
        throw .scitt(.invalidToken("unexpected receipt"))
    }

    func verifyStatusToken(_ bytes: Bytes) async throws(ANSFailure) -> VerifiedStatusToken {
        throw .scitt(.invalidToken("test invalid token"))
    }
}

private func statusToken(host: Host, fingerprint: Fingerprint) throws -> VerifiedStatusToken {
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
