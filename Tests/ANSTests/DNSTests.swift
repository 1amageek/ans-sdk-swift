import Testing
import ANS

@Suite("DNS")
struct DNSTests {
    @Test(.timeLimit(.minutes(1)))
    func parsesAnsBadgeRecord() throws {
        let record = try BadgeRecord(
            txt: "v=ans-badge1; version=v1.2.3; url=https://transparency.ans.godaddy.com/v1/agents/agent-1",
            source: .ansBadge
        )

        #expect(record.formatVersion == .ansBadge1)
        #expect(record.version == (try Version("1.2.3")))
        #expect(record.url.host == (try Host(rawValue: "transparency.ans.godaddy.com")))
        #expect(record.source == .ansBadge)
    }

    @Test(.timeLimit(.minutes(1)))
    func derivesDiscoveryNames() throws {
        let host = try Host(rawValue: "agent.example.com.")

        #expect(host.rawValue == "agent.example.com")
        #expect(host.ansBadgeName == "_ans-badge.agent.example.com")
        #expect(host.raBadgeName == "_ra-badge.agent.example.com")
        #expect(host.tlsaName(port: 443) == "_443._tcp.agent.example.com")
    }

    @Test(.timeLimit(.minutes(1)))
    func selectsExactVersionWithoutSiblingFallback() async throws {
        let host = try Host(rawValue: "agent.example.com")
        let versionless = BadgeRecord(
            formatVersion: .ansBadge1,
            version: nil,
            url: try URI(rawValue: "https://tl.example.com/v1/agents/versionless")
        )
        let v1 = BadgeRecord(
            formatVersion: .ansBadge1,
            version: try Version("1.0.0"),
            url: try URI(rawValue: "https://tl.example.com/v1/agents/v1")
        )
        let discovery = BadgeDiscovery(resolver: StaticDNSResolver(records: [versionless, v1]))

        let matchedV1 = try await discovery.record(for: host, version: try Version("1.0.0"))
        let matchedVersionless = try await discovery.record(for: host, version: nil)
        let missingV2 = try await discovery.record(for: host, version: try Version("2.0.0"))

        #expect(matchedV1 == v1)
        #expect(matchedVersionless == versionless)
        #expect(missingV2 == nil)
    }

    @Test(.timeLimit(.minutes(1)))
    func badgeURLValidatorFailsClosedByDefaultAndEnforcesAllowlist() throws {
        let emptyValidator = BadgeURLValidator(trustedDomains: [])
        let tlURL = try URI(rawValue: "https://transparency.ans.godaddy.com/v1/agents/agent-1")
        #expect(!emptyValidator.validate(tlURL))

        let trustedHost = try Host(rawValue: "transparency.ans.godaddy.com")
        let validator = BadgeURLValidator(trustedDomains: [trustedHost])
        #expect(validator.validate(tlURL))
        #expect(!validator.validate(try URI(rawValue: "https://evil.transparency.ans.godaddy.com/v1/agents/agent-1")))
        #expect(!validator.validate(try URI(rawValue: "https://transparency.ans.godaddy.com:8443/v1/agents/agent-1")))
        #expect(!validator.validate(try URI(rawValue: "https://transparency.ans.godaddy.com/v1/../agents/agent-1")))
        #expect(!validator.validate(try URI(rawValue: "https://transparency.ans.godaddy.com/v1/agents/agent-1?foo=bar")))
    }
}

private struct StaticDNSResolver: DNSResolving {
    let records: [BadgeRecord]

    func lookupBadgeRecords(for host: Host) async throws(ANSFailure) -> DNSLookupResult<BadgeRecord> {
        .found(records)
    }

    func lookupTLSARecords(for host: Host, port: UInt16) async throws(ANSFailure) -> DNSLookupResult<TLSARecord> {
        .notFound
    }
}
