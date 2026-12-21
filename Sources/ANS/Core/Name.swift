public struct Name: Sendable, Hashable, CustomStringConvertible {
    public let rawValue: String
    public let version: Version?
    public let host: Host

    public var description: String {
        rawValue
    }

    public init(rawValue: String) throws(ParsingError) {
        let prefix = "ans://"
        guard rawValue.count >= prefix.count,
              rawValue.prefix(prefix.count).lowercased() == prefix else {
            throw ParsingError.invalidScheme(expected: "ans")
        }

        let body = rawValue.dropFirst(prefix.count)
        guard !body.isEmpty,
              !body.contains("/"),
              !body.contains("?"),
              !body.contains("#"),
              !body.contains("@"),
              !body.contains(":") else {
            throw ParsingError.invalidName(rawValue)
        }

        let parts = body.split(separator: ".", omittingEmptySubsequences: false)
        if parts.count >= 4, Self.hasReservedVersionPrefix(parts) {
            let majorPart = parts[0].dropFirst()
            let versionRawValue = "\(majorPart).\(parts[1]).\(parts[2])"
            let hostRawValue = parts.dropFirst(3).joined(separator: ".")

            let parsedVersion = try Version(versionRawValue)
            let parsedHost = try Host(rawValue: hostRawValue)
            self.version = parsedVersion
            self.host = parsedHost
            self.rawValue = "ans://v\(parsedVersion.rawValue).\(parsedHost.rawValue)"
            return
        }

        let parsedHost = try Host(rawValue: String(body))
        self.version = nil
        self.host = parsedHost
        self.rawValue = "ans://\(parsedHost.rawValue)"
    }

    public init(version: Version? = nil, host: Host) {
        self.version = version
        self.host = host
        if let version {
            self.rawValue = "ans://v\(version.rawValue).\(host.rawValue)"
        } else {
            self.rawValue = "ans://\(host.rawValue)"
        }
    }

    public static func hasReservedVersionPrefix(for host: Host) -> Bool {
        let parts = host.rawValue.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 4 else {
            return false
        }
        return hasReservedVersionPrefix(parts)
    }

    private static func hasReservedVersionPrefix(_ parts: [Substring]) -> Bool {
        guard parts.count >= 3,
              let first = parts[0].first,
              first == "v" || first == "V" else {
            return false
        }
        let major = parts[0].dropFirst()
        return isAllASCIIDigits(major) && isAllASCIIDigits(parts[1]) && isAllASCIIDigits(parts[2])
    }

    private static func isAllASCIIDigits(_ value: Substring) -> Bool {
        !value.isEmpty && value.utf8.allSatisfy { byte in byte >= 48 && byte <= 57 }
    }
}

#if !hasFeature(Embedded)
extension Name: Codable {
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
