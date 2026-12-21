public enum ReceiptPolicy: Sendable, Hashable {
    /// A receipt is an optional enhancement. Invalid receipts are ignored.
    case optional

    /// A receipt may be omitted, but a presented receipt must verify and match the status-token subject.
    case strict

    /// A receipt must be present, verify, and match the status-token subject.
    case required
}

extension SCITTPolicy {
    /// ANS-6 §5.2 & §9.7: Present SCITT evidence that fails verification MUST reject, never silently downgrade.
    var receiptPolicy: ReceiptPolicy {
        switch self {
        case .requireSCITT, .withBadgeFallback, .badgeWithSCITTEnhancement:
            .strict
        }
    }
}
