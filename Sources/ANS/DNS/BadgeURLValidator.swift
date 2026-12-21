public struct BadgeURLValidator: Sendable, Hashable {
    public let trustedDomains: [Host]

    public init(trustedDomains: [Host]) {
        self.trustedDomains = trustedDomains
    }

    /// ANS-6 §4.2: Fails closed when no trusted Transparency Log domains are configured.
    public func validate(_ uri: URI) -> Bool {
        guard uri.scheme == "https" else {
            return false
        }
        guard !trustedDomains.isEmpty else {
            return false
        }
        if let port = uri.port, port != 443 {
            return false
        }
        guard !uri.path.contains(".."),
              !uri.rawValue.contains("?"),
              !uri.rawValue.contains("#") else {
            return false
        }
        return trustedDomains.contains(uri.host)
    }
}
