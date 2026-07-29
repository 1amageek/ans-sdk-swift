public protocol Transport: Sendable {
    func send(_ request: Request) async throws(ANSFailure) -> Response
}
