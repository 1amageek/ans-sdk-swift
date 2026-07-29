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
}
