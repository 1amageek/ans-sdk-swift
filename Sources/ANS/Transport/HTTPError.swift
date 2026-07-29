public struct HTTPError: Error, Sendable, Equatable {
    public let statusCode: Int
    public let body: Bytes

    public init(statusCode: Int, body: Bytes) {
        self.statusCode = statusCode
        self.body = body
    }
}
