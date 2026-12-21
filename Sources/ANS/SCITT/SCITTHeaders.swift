public struct SCITTHeaders: Sendable, Hashable {
    public static let receiptHeaderName = "X-SCITT-Receipt"
    public static let statusTokenHeaderName = "X-ANS-Status-Token"
    /// Maximum encoded header length corresponding to a 1 MiB decoded COSE artifact (ANS-6 §4.6).
    public static let maximumEncodedHeaderLength = 1_400_000

    public let receipt: Bytes
    public let statusToken: Bytes

    public var isEmpty: Bool {
        receipt.isEmpty && statusToken.isEmpty
    }

    public var hasStatusToken: Bool {
        !statusToken.isEmpty
    }

    public var hasReceipt: Bool {
        !receipt.isEmpty
    }

    public var hasBoth: Bool {
        hasReceipt && hasStatusToken
    }

    public init(receipt: Bytes = [], statusToken: Bytes = []) {
        self.receipt = receipt
        self.statusToken = statusToken
    }

    public init(httpHeaders: [String: String]) throws(SCITTError) {
        try self.init(httpHeaderList: httpHeaders.map { ($0.key, $0.value) })
    }

    /// ANS-6 §4.6 & §10.7: Security headers MUST appear at most once and be size-bounded before decoding.
    public init(httpHeaderList: [(String, String)]) throws(SCITTError) {
        let receiptValue = try Self.singleHeaderValue(named: Self.receiptHeaderName, in: httpHeaderList)
        let statusTokenValue = try Self.singleHeaderValue(named: Self.statusTokenHeaderName, in: httpHeaderList)

        let receipt = try Self.decodeHeaderBytes(receiptValue, headerName: Self.receiptHeaderName)
        let statusToken = try Self.decodeHeaderBytes(statusTokenValue, headerName: Self.statusTokenHeaderName)
        self.init(receipt: receipt, statusToken: statusToken)
    }

    public func httpHeaders() -> [String: String] {
        var headers: [String: String] = [:]
        if !receipt.isEmpty {
            headers[Self.receiptHeaderName] = Base64.encode(receipt)
        }
        if !statusToken.isEmpty {
            headers[Self.statusTokenHeaderName] = Base64.encode(statusToken)
        }
        return headers
    }

    private static func singleHeaderValue(
        named name: String,
        in headers: [(String, String)]
    ) throws(SCITTError) -> String? {
        let lowercase = name.lowercased()
        var found: String?
        for (key, value) in headers where key.lowercased() == lowercase {
            guard found == nil else {
                throw .invalidToken("Duplicate \(name) header")
            }
            found = value
        }
        return found
    }

    private static func decodeHeaderBytes(
        _ value: String?,
        headerName: String
    ) throws(SCITTError) -> Bytes {
        guard let value else {
            return []
        }
        guard value.utf8.count <= Self.maximumEncodedHeaderLength else {
            throw .invalidToken("\(headerName) header exceeds maximum size")
        }
        do {
            return try Base64.decode(value)
        } catch {
            throw .invalidToken("Invalid Base64 in \(headerName) header")
        }
    }
}

#if !hasFeature(Embedded)
extension SCITTHeaders: Codable {}
#endif
