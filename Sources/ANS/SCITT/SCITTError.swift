public enum SCITTError: Error, Sendable, Equatable {
    case missingHeaders
    case partialHeaders
    case invalidStatus(StatusTokenPayload.Status)
    case fingerprintMismatch
    case hostMismatch(expected: Host, actual: Host)
    case missingCertificateHost
    case certificateHostMismatch(expected: Host, actual: Host)
    case missingANSName
    case ansNameMismatch(expected: Name, actual: Name)
    case unknownKeyID(Bytes)
    case issuerMismatch(claimed: String, keyName: String)
    case invalidToken(String)
}
