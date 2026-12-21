public struct Response: Sendable, Hashable {
    public struct Header: Sendable, Hashable {
        public let name: String
        public let value: String

        public init(name: String, value: String) {
            self.name = name
            self.value = value
        }
    }

    public let statusCode: Int
    public let headers: [String: String]
    public let headerList: [Header]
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
        self.headerList = headers.map { Header(name: $0.key, value: $0.value) }
        self.body = body
        self.peerCertificateDER = peerCertificateDER
    }

    public init(
        statusCode: Int,
        headerList: [Header],
        body: Bytes = [],
        peerCertificateDER: Bytes? = nil
    ) {
        self.statusCode = statusCode
        var dict: [String: String] = [:]
        for header in headerList {
            dict[header.name] = header.value
        }
        self.headers = dict
        self.headerList = headerList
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
