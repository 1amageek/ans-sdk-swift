public enum DANE {
    public enum Result: Sendable, Hashable {
        case verified(TLSARecord)
        case noRecords
        case mismatch(recordsChecked: Int)
        case dnssecFailed
        case skipped

        public func isAcceptable(for policy: DANEPolicy) -> Bool {
            switch (self, policy) {
            case (.verified, _):
                return true
            case (.skipped, .disabled), (.skipped, .validateIfPresent):
                return true
            case (.noRecords, .validateIfPresent), (.noRecords, .disabled):
                return true
            default:
                return false
            }
        }
    }

    /// ANS-6 §5.3: Only DNSSEC-authenticated TLSA records count toward a match.
    /// Unsigned records are skipped under `.validateIfPresent` and fail under `.required`.
    public static func verify(
        certificate: CertificateIdentity,
        records: [TLSARecord],
        policy: DANEPolicy
    ) -> Result {
        guard policy.shouldVerify else {
            return .skipped
        }
        guard !records.isEmpty else {
            return .noRecords
        }

        let authenticatedRecords = records.filter(\.dnssecSecure)
        guard !authenticatedRecords.isEmpty else {
            return policy.isRequired ? .dnssecFailed : .skipped
        }

        var checked = 0
        for record in authenticatedRecords {
            guard let matches = record.matches(certificate: certificate) else {
                continue
            }
            checked += 1
            if matches {
                return .verified(record)
            }
        }
        return .mismatch(recordsChecked: checked)
    }
}
