public enum VerificationTier: String, Sendable, Hashable, Comparable, CustomStringConvertible {
    case badgeOnly = "BadgeOnly"
    case statusTokenVerified = "StatusTokenVerified"
    case fullSCITT = "FullScitt"

    public var description: String {
        rawValue
    }

    public var isSCITT: Bool {
        switch self {
        case .badgeOnly:
            false
        case .statusTokenVerified, .fullSCITT:
            true
        }
    }

    public var hasReceipt: Bool {
        self == .fullSCITT
    }

    public static func < (lhs: VerificationTier, rhs: VerificationTier) -> Bool {
        lhs.rank < rhs.rank
    }

    private var rank: Int {
        switch self {
        case .badgeOnly:
            0
        case .statusTokenVerified:
            1
        case .fullSCITT:
            2
        }
    }
}

#if !hasFeature(Embedded)
extension VerificationTier: Codable {}
#endif
