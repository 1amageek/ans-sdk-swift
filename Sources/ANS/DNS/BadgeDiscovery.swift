#if !hasFeature(Embedded)
public struct BadgeDiscovery: Sendable {
    private let resolver: any DNSResolving

    public init(resolver: any DNSResolving) {
        self.resolver = resolver
    }

    public func records(for host: Host) async throws(ANSFailure) -> [BadgeRecord] {
        switch try await resolver.lookupBadgeRecords(for: host) {
        case .found(let records):
            return records
        case .notFound:
            return []
        case .dnssecFailed:
            throw .verification(.dnsFailure("DNSSEC validation failed"))
        }
    }

    /// ANS-6 §8.1: Selects records matching the requested version (or versionless when nil).
    /// Never falls back to a sibling registration with a different version presence.
    public func records(for host: Host, version: Version?) async throws(ANSFailure) -> [BadgeRecord] {
        let all = try await records(for: host)
        return all.filter { $0.version == version }
    }

    public func record(for host: Host, version: Version?) async throws(ANSFailure) -> BadgeRecord? {
        try await records(for: host, version: version).first
    }

    public func preferredRecord(for host: Host) async throws(ANSFailure) -> BadgeRecord? {
        try await records(for: host).first
    }
}
#endif
