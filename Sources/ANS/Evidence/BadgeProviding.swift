public protocol BadgeProviding: Sendable {
    func badge(for host: Host) async throws(ANSFailure) -> Badge?
}

public protocol VersionedBadgeProviding: BadgeProviding {
    func badge(for host: Host, version: Version) async throws(ANSFailure) -> Badge?
}
