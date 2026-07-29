public struct Configuration: Sendable, Hashable {
    public let registryBaseURI: URI
    public let transparencyLogBaseURI: URI?
    public let authorization: Authorization?
    public let allowsInsecureTransport: Bool

    public init(
        registryBaseURI: URI,
        transparencyLogBaseURI: URI? = nil,
        authorization: Authorization? = nil,
        allowsInsecureTransport: Bool = false
    ) {
        self.registryBaseURI = registryBaseURI
        self.transparencyLogBaseURI = transparencyLogBaseURI
        self.authorization = authorization
        self.allowsInsecureTransport = allowsInsecureTransport
    }
}
