public protocol DNSResolving: Sendable {
    func lookupBadgeRecords(for host: Host) async throws(ANSFailure) -> DNSLookupResult<BadgeRecord>
    func lookupTLSARecords(for host: Host, port: UInt16) async throws(ANSFailure) -> DNSLookupResult<TLSARecord>
}
