public struct SCITTCertificateEntry: Sendable, Hashable {
    public struct Kind: Sendable, Hashable, RawRepresentable, CustomStringConvertible {
        public let rawValue: String

        public var description: String {
            rawValue
        }

        public init(rawValue: String) {
            self.rawValue = rawValue.uppercased()
        }

        public static let server = Self(rawValue: "X509-DV-SERVER")
        public static let serverOV = Self(rawValue: "X509-OV-SERVER")
        public static let serverEV = Self(rawValue: "X509-EV-SERVER")
        public static let identity = Self(rawValue: "X509-OV-CLIENT")
        public static let identityDV = Self(rawValue: "X509-DV-CLIENT")
        public static let identityEV = Self(rawValue: "X509-EV-CLIENT")
        public static let external = Self(rawValue: "X509-EXTERNAL")

        /// ANS-6 §4.4: Server certificate entries accept DV/OV/EV server types and reject explicit client-only types.
        public var isCompatibleWithServer: Bool {
            !rawValue.isEmpty && !rawValue.hasSuffix("-CLIENT") && rawValue != "X509-EXTERNAL"
        }

        /// ANS-6 §4.4: Identity certificate entries accept DV/OV/EV client types and X509-EXTERNAL (BYOC),
        /// and reject explicit server-only types.
        public var isCompatibleWithIdentity: Bool {
            !rawValue.isEmpty && !rawValue.hasSuffix("-SERVER")
        }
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
