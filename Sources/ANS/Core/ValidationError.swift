public enum ValidationError: Error, Sendable, Equatable {
    case emptyEndpoints
    case endpointHostMismatch(expected: Host, actual: Host)
    case metadataHostMismatch(expected: Host, actual: Host)
    case duplicateProtocol(Endpoint.ProtocolKind)
    case invalidDisplayName
    case invalidDescription
    case missingVersion
    case reservedVersionPrefixHost(Host)
    case missingIdentityCSRPEM
    case invalidCertificateInput(String)
    case missingAgentID
    case missingTransparencyLogBaseURI
    case insecureTransport(URI)
}
