public struct URI: Sendable, Hashable, CustomStringConvertible {
    public let rawValue: String
    public let scheme: String
    public let host: Host
    public let port: Int?
    public let path: String

    public var description: String {
        rawValue
    }

    public init(rawValue: String) throws(ParsingError) {
        guard let colon = rawValue.firstIndex(of: ":") else {
            throw ParsingError.invalidURI(rawValue)
        }

        let firstSlash = rawValue.index(after: colon)
        guard firstSlash < rawValue.endIndex, rawValue[firstSlash] == "/" else {
            throw ParsingError.invalidURI(rawValue)
        }

        let secondSlash = rawValue.index(after: firstSlash)
        guard secondSlash < rawValue.endIndex, rawValue[secondSlash] == "/" else {
            throw ParsingError.invalidURI(rawValue)
        }

        let rawScheme = String(rawValue[..<colon])
        guard Self.isValidScheme(rawScheme) else {
            throw ParsingError.invalidURI(rawValue)
        }
        let scheme = rawScheme.lowercased()

        let authorityStart = rawValue.index(after: secondSlash)
        let authorityEnd = rawValue[authorityStart...].firstIndex { character in
            character == "/" || character == "?" || character == "#"
        } ?? rawValue.endIndex
        let pathEnd = rawValue[authorityEnd...].firstIndex { character in
            character == "?" || character == "#"
        } ?? rawValue.endIndex
        let path = authorityEnd < pathEnd ? String(rawValue[authorityEnd..<pathEnd]) : ""

        let authority = rawValue[authorityStart..<authorityEnd]
        guard !authority.isEmpty, !authority.contains("@") else {
            throw ParsingError.invalidURI(rawValue)
        }

        let parsedAuthority = try Self.parseAuthority(String(authority), original: rawValue)
        self.rawValue = rawValue
        self.scheme = scheme
        self.host = parsedAuthority.host
        self.port = parsedAuthority.port
        self.path = path
    }

    public init(scheme: String, host: Host, port: Int? = nil, path: String = "") throws(ParsingError) {
        guard Self.isValidScheme(scheme) else {
            throw ParsingError.invalidURI(scheme)
        }
        if let port {
            guard port > 0, port <= 65_535 else {
                throw ParsingError.invalidURI("\(host.rawValue):\(port)")
            }
        }
        guard path.isEmpty || path.hasPrefix("/") else {
            throw ParsingError.invalidURI(path)
        }

        self.scheme = scheme.lowercased()
        self.host = host
        self.port = port
        self.path = path
        self.rawValue = "\(self.scheme)://\(host.rawValue)\(port.map { ":\($0)" } ?? "")\(path)"
    }

}

public extension URI {
    func appending(path: String, queryItems: [(String, String?)] = []) throws(ParsingError) -> URI {
        guard path.isEmpty || path.hasPrefix("/") else {
            throw ParsingError.invalidURI(path)
        }

        let basePath = self.path.trimmingSuffix("/")
        let appendedPath = path.isEmpty ? "" : path
        var value = "\(scheme)://\(host.rawValue)\(port.map { ":\($0)" } ?? "")\(basePath)\(appendedPath)"
        let query = queryItems.compactMap { item -> String? in
            guard let value = item.1 else {
                return nil
            }
            return "\(Self.percentEncode(item.0))=\(Self.percentEncode(value))"
        }
        if !query.isEmpty {
            value += "?\(query.joined(separator: "&"))"
        }
        return try URI(rawValue: value)
    }

    static func percentEncode(_ value: String) -> String {
        var output: [UInt8] = []
        output.reserveCapacity(value.utf8.count)
        for byte in value.utf8 {
            if byte.isURIUnreserved {
                output.append(byte)
            } else {
                output.append(37)
                output.append(Self.uppercaseHex[Int(byte >> 4)])
                output.append(Self.uppercaseHex[Int(byte & 0x0F)])
            }
        }
        return String(decoding: output, as: UTF8.self)
    }

    private static let uppercaseHex = Array("0123456789ABCDEF".utf8)
}

private extension String {
    func trimmingSuffix(_ suffix: String) -> String {
        guard hasSuffix(suffix) else {
            return self
        }
        return String(dropLast(suffix.count))
    }
}

private extension UInt8 {
    var isURIUnreserved: Bool {
        switch self {
        case 45, 46, 48...57, 65...90, 95, 97...122, 126:
            return true
        default:
            return false
        }
    }
}

#if !hasFeature(Embedded)
extension URI: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let rawValue = try container.decode(String.self)
        do {
            try self.init(rawValue: rawValue)
        } catch let error {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "\(error)")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}
#endif

extension URI {
    private static func parseAuthority(_ authority: String, original: String) throws(ParsingError) -> (host: Host, port: Int?) {
        let parts = authority.split(separator: ":", omittingEmptySubsequences: false)
        switch parts.count {
        case 1:
            return (try Host(rawValue: String(parts[0])), nil)
        case 2:
            guard !parts[1].isEmpty, parts[1].utf8.allSatisfy({ byte in byte >= 48 && byte <= 57 }) else {
                throw ParsingError.invalidURI(original)
            }
            guard let port = Int(parts[1]), port > 0, port <= 65_535 else {
                throw ParsingError.invalidURI(original)
            }
            return (try Host(rawValue: String(parts[0])), port)
        default:
            throw ParsingError.invalidURI(original)
        }
    }

    private static func isValidScheme(_ scheme: String) -> Bool {
        guard let first = scheme.utf8.first, isSchemeStartByte(first) else {
            return false
        }
        return scheme.utf8.dropFirst().allSatisfy(Self.isSchemeContinuationByte)
    }

    private static func isSchemeStartByte(_ byte: UInt8) -> Bool {
        (byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122)
    }

    private static func isSchemeContinuationByte(_ byte: UInt8) -> Bool {
        isSchemeStartByte(byte) ||
            (byte >= 48 && byte <= 57) ||
            byte == 43 ||
            byte == 45 ||
            byte == 46
    }
}
