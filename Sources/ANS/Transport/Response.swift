public struct Response: Sendable, Hashable {
    public let statusCode: Int
    public let headers: [String: String]
    public let body: Bytes
    public let peerCertificateDER: Bytes?

    public init(
        statusCode: Int,
        headers: [String: String] = [:],
        body: Bytes = [],
        peerCertificateDER: Bytes? = nil
    ) {
        self.statusCode = statusCode
        self.headers = headers
        self.body = body
        self.peerCertificateDER = peerCertificateDER
    }

    public init(
        statusCode: Int,
        headers: [String: String] = [:],
        body: [UInt8],
        peerCertificateDER: [UInt8]? = nil
    ) {
        self.init(
            statusCode: statusCode,
            headers: headers,
            body: Bytes(body),
            peerCertificateDER: peerCertificateDER.map(Bytes.init)
        )
    }
}
