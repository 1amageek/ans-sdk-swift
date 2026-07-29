public enum AgentClientError: Error, Sendable, Equatable {
    case verificationRequiresHTTPS(String)
    case missingPeerCertificate(Host)
    case verificationRejected(Outcome)
    case invalidResponseStatus(Int)
}
