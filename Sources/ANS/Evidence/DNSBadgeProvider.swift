#if !hasFeature(Embedded)
public struct DNSBadgeProvider: VersionedBadgeProviding, MultiBadgeProviding {
    private let discovery: BadgeDiscovery
    private let transparencyLog: any TransparencyLog
    private let urlValidator: BadgeURLValidator

    public init(
        discovery: BadgeDiscovery,
        transparencyLog: any TransparencyLog,
        urlValidator: BadgeURLValidator
    ) {
        self.discovery = discovery
        self.transparencyLog = transparencyLog
        self.urlValidator = urlValidator
    }

    public func badges(for host: Host) async throws(ANSFailure) -> [Badge] {
        let records = try await discovery.records(for: host)
        return try await fetchBadges(from: records)
    }

    public func badge(for host: Host) async throws(ANSFailure) -> Badge? {
        let records = try await discovery.records(for: host)
        return try await firstValidBadge(from: records)
    }

    public func badge(for host: Host, version: Version) async throws(ANSFailure) -> Badge? {
        let records = try await discovery.records(for: host, version: version)
        return try await firstValidBadge(from: records)
    }

    public func badge(for host: Host, version: Version?) async throws(ANSFailure) -> Badge? {
        let records = try await discovery.records(for: host, version: version)
        return try await firstValidBadge(from: records)
    }

    private func fetchBadges(from records: [BadgeRecord]) async throws(ANSFailure) -> [Badge] {
        guard !records.isEmpty else {
            return []
        }

        var fetched: [Badge] = []
        var lastError: ANSFailure?
        for record in records {
            guard urlValidator.validate(record.url) else {
                lastError = .parsing(.invalidURI(record.url.rawValue))
                continue
            }
            do {
                fetched.append(try await transparencyLog.badge(at: record.url))
            } catch {
                lastError = error
            }
        }
        if !fetched.isEmpty {
            return fetched
        }
        if let lastError {
            throw lastError
        }
        return []
    }

    private func firstValidBadge(from records: [BadgeRecord]) async throws(ANSFailure) -> Badge? {
        let fetched = try await fetchBadges(from: records)
        if let active = fetched.first(where: { $0.status.allowsConnection }) {
            return active
        }
        return fetched.first
    }
}
#endif
