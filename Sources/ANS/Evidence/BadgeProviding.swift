public protocol BadgeProviding: Sendable {
    func badge(for host: Host) async throws(ANSFailure) -> Badge?
}

public protocol VersionedBadgeProviding: BadgeProviding {
    func badge(for host: Host, version: Version) async throws(ANSFailure) -> Badge?
}

/// ANS-6 §5.1 & §8.1: Allows a verifier to evaluate all candidate badges on a shared host.
public protocol MultiBadgeProviding: BadgeProviding {
    func badges(for host: Host) async throws(ANSFailure) -> [Badge]
}
