public struct SCITTCertificateEntry: Sendable, Hashable {
    public enum Kind: String, Sendable, Hashable {
        case server = "X509-DV-SERVER"
        case identity = "X509-OV-CLIENT"
    }

    public let fingerprint: Fingerprint
    public let kind: Kind

    public init(fingerprint: Fingerprint, kind: Kind) {
        self.fingerprint = fingerprint
        self.kind = kind
    }
}

#if !hasFeature(Embedded)
extension SCITTCertificateEntry.Kind: Codable {}
extension SCITTCertificateEntry: Codable {}
#endif
