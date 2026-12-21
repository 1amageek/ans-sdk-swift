import Testing
import ANS

@Suite("ClientVerifier")
struct ClientVerifierTests {
    @Test(.timeLimit(.minutes(1)))
    func verifiesClientCertificateAgainstIdentityFingerprintAndANSName() throws {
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
        let badge = Badge(
            name: name,
            host: host,
            status: .active,
            identityFingerprint: fingerprint
        )

        let outcome = BadgeVerifier().verifyClient(certificate: certificate, badge: badge)

        #expect(outcome == .verified(.badge(badge)))
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsClientCertificateWhoseDNSNameDoesNotMatchBadgeHost() throws {
        let badgeHost = try Host(rawValue: "agent.example.com")
        let certificateHost = try Host(rawValue: "other.example.com")
        let name = Name(version: try Version("1.0.0"), host: badgeHost)
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity(
            dnsNames: [certificateHost.rawValue],
            uriNames: [name.rawValue],
            fingerprint: fingerprint
        )
        let badge = Badge(
            name: name,
            host: badgeHost,
            status: .active,
            identityFingerprint: fingerprint
        )

        let outcome = BadgeVerifier().verifyClient(certificate: certificate, badge: badge)

        #expect(
            outcome == .rejected(
                .certificateHostMismatch(expected: badgeHost, actual: certificateHost)
            )
        )
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsBadgeWhoseNameAndHostDisagree() throws {
        let badgeHost = try Host(rawValue: "agent.example.com")
        let nameHost = try Host(rawValue: "other.example.com")
        let name = Name(version: try Version("1.0.0"), host: nameHost)
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity(
            dnsNames: [badgeHost.rawValue],
            uriNames: [name.rawValue],
            fingerprint: fingerprint
        )
        let badge = Badge(
            name: name,
            host: badgeHost,
            status: .active,
            identityFingerprint: fingerprint
        )

        let outcome = BadgeVerifier().verifyClient(certificate: certificate, badge: badge)

        #expect(outcome == .rejected(.badgeHostMismatch(expected: nameHost, actual: badgeHost)))
    }

    @Test(.timeLimit(.minutes(1)))
    func acceptsBYOCClientCertificateWithoutANSURISANAndWithWildcardDNSSAN() throws {
        let host = try Host(rawValue: "agent.example.com")
        let name = Name(host: host)
        let fingerprint = try Fingerprint.sha256(bytes: [7, 8, 9])
        let certificate = CertificateIdentity(
            dnsNames: ["*.example.com"],
            uriNames: [],
            fingerprint: fingerprint
        )
        let badge = Badge(
            name: name,
            host: host,
            status: .active,
            serverFingerprints: [],
            identityFingerprints: [fingerprint]
        )

        let outcome = BadgeVerifier().verifyClient(certificate: certificate, badge: badge)

        #expect(outcome == .verified(.badge(badge)))
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsCNOnlyCertificateWithoutDNSSAN() throws {
        let host = try Host(rawValue: "agent.example.com")
        let fingerprint = try Fingerprint.sha256(bytes: [4, 5, 6])
        let cnOnly = CertificateIdentity(
            commonName: host.rawValue,
            dnsNames: [],
            uriNames: [],
            fingerprint: fingerprint
        )
        let badge = Badge(
            host: host,
            status: .active,
            serverFingerprint: fingerprint
        )

        let outcome = BadgeVerifier().verifyServer(host: host, certificate: cnOnly, badge: badge)

        #expect(outcome == .rejected(.missingCertificateHost))
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsConflictingSecondANSURISAN() throws {
        let host = try Host(rawValue: "agent.example.com")
        let expected = Name(version: try Version("1.0.0"), host: host)
        let conflicting = Name(version: try Version("2.0.0"), host: host)
        let fingerprint = try Fingerprint.sha256(bytes: [1, 2, 3])
        let certificate = CertificateIdentity(
            dnsNames: [host.rawValue],
            uriNames: [expected.rawValue, conflicting.rawValue],
            fingerprint: fingerprint
        )
        let badge = Badge(
            name: expected,
            host: host,
            status: .active,
            identityFingerprint: fingerprint
        )

        let outcome = BadgeVerifier().verifyClient(certificate: certificate, badge: badge)

        #expect(outcome == .rejected(.ansNameMismatch(expected: expected, actual: conflicting)))
    }
}
