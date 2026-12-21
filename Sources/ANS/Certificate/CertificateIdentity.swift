public struct CertificateIdentity: Sendable, Hashable {
    public let commonName: String?
    public let dnsNames: [String]
    public let uriNames: [String]
    public let fingerprint: Fingerprint
    public let derBytes: Bytes?
    public let subjectPublicKeyInfoBytes: Bytes?
    public let notBeforeUnix: Int64?
    public let notAfterUnix: Int64?
    public let hasDigitalSignatureKeyUsage: Bool?
    public let extendedKeyUsageOIDs: [String]

    public init(
        commonName: String? = nil,
        dnsNames: [String] = [],
        uriNames: [String] = [],
        fingerprint: Fingerprint,
        derBytes: Bytes? = nil,
        subjectPublicKeyInfoBytes: Bytes? = nil,
        notBeforeUnix: Int64? = nil,
        notAfterUnix: Int64? = nil,
        hasDigitalSignatureKeyUsage: Bool? = nil,
        extendedKeyUsageOIDs: [String] = []
    ) {
        self.commonName = commonName
        self.dnsNames = dnsNames
        self.uriNames = uriNames
        self.fingerprint = fingerprint
        self.derBytes = derBytes
        self.subjectPublicKeyInfoBytes = subjectPublicKeyInfoBytes
        self.notBeforeUnix = notBeforeUnix
        self.notAfterUnix = notAfterUnix
        self.hasDigitalSignatureKeyUsage = hasDigitalSignatureKeyUsage
        self.extendedKeyUsageOIDs = extendedKeyUsageOIDs
    }

    public init(derBytes: Bytes) throws(CertificateError) {
        let fingerprint: Fingerprint
        do {
            fingerprint = try Fingerprint.sha256(bytes: derBytes)
        } catch {
            throw .invalidFingerprint
        }
        let parsed = try CertificateParser.parse(derBytes)
        self.init(
            commonName: parsed.commonName,
            dnsNames: parsed.dnsNames,
            uriNames: parsed.uriNames,
            fingerprint: fingerprint,
            derBytes: derBytes,
            subjectPublicKeyInfoBytes: parsed.subjectPublicKeyInfoBytes,
            notBeforeUnix: parsed.notBeforeUnix,
            notAfterUnix: parsed.notAfterUnix,
            hasDigitalSignatureKeyUsage: parsed.hasDigitalSignatureKeyUsage,
            extendedKeyUsageOIDs: parsed.extendedKeyUsageOIDs
        )
    }

    public init(derBytes: [UInt8]) throws(CertificateError) {
        try self.init(derBytes: Bytes(derBytes))
    }

    public static func fromFingerprint(_ fingerprint: Fingerprint, commonName: String) -> CertificateIdentity {
        CertificateIdentity(commonName: commonName, dnsNames: [commonName], fingerprint: fingerprint)
    }

    public func host() throws(ParsingError) -> Host {
        for dnsName in dnsNames {
            do {
                return try Host(rawValue: dnsName)
            } catch {
                continue
            }
        }
        throw .missingField("certificate DNS SAN")
    }

    public func matches(host expectedHost: Host) -> Bool {
        // ANS-2 §3.1 & ANS-6 §6.1: DNS coverage MUST come from dNSName SANs only (RFC 9525).
        // Common Name and URI SANs cannot supply DNS coverage.
        for dnsName in dnsNames {
            if Self.matchesDNSName(dnsName, expectedHost: expectedHost) {
                return true
            }
        }
        return false
    }

    public func ansName() throws(ParsingError) -> Name {
        let names = try ansNames()
        guard let first = names.first else {
            throw .missingField("ANS URI SAN")
        }
        for candidate in names.dropFirst() where candidate != first {
            throw .invalidName(candidate.rawValue)
        }
        return first
    }

    public func ansNames() throws(ParsingError) -> [Name] {
        var result: [Name] = []
        for uriName in uriNames where uriName.count >= 6 && uriName.prefix(6).lowercased() == "ans://" {
            result.append(try Name(rawValue: uriName))
        }
        return result
    }

    public func matchesOptionalANSName(_ expected: Name) -> Bool {
        do {
            let names = try ansNames()
            return names.allSatisfy { $0 == expected }
        } catch {
            return false
        }
    }

    /// ANS-6 §7.5 & §11.1: Checks `notBefore <= now <= notAfter` when validity bounds are known.
    public func isValid(at unixTime: Int64) -> Bool {
        if let notBeforeUnix, unixTime < notBeforeUnix {
            return false
        }
        if let notAfterUnix, unixTime > notAfterUnix {
            return false
        }
        return true
    }

    /// ANS-2 §3.2: Method B (DPoP) requires digitalSignature if Key Usage is present,
    /// and if EKU is present it must include anyExtendedKeyUsage, serverAuth, or clientAuth.
    public var permitsDPoPSigning: Bool {
        if let hasDigitalSignatureKeyUsage, !hasDigitalSignatureKeyUsage {
            return false
        }
        if extendedKeyUsageOIDs.isEmpty {
            return true
        }
        return extendedKeyUsageOIDs.contains("2.5.29.37.0")
            || extendedKeyUsageOIDs.contains("1.3.6.1.5.5.7.3.1")
            || extendedKeyUsageOIDs.contains("1.3.6.1.5.5.7.3.2")
    }

    /// ANS-6 §10: mTLS client authentication rejects server-only EKU certificates.
    /// If EKU is present, it must include clientAuth (1.3.6.1.5.5.7.3.2) or anyExtendedKeyUsage (2.5.29.37.0).
    public var permitsMTLSClientAuth: Bool {
        if extendedKeyUsageOIDs.isEmpty {
            return true
        }
        return extendedKeyUsageOIDs.contains("2.5.29.37.0")
            || extendedKeyUsageOIDs.contains("1.3.6.1.5.5.7.3.2")
    }

    private static func matchesDNSName(_ rawPattern: String, expectedHost: Host) -> Bool {
        var normalized = rawPattern.lowercased()
        if normalized.hasSuffix(".") {
            normalized.removeLast()
        }
        guard !normalized.isEmpty else {
            return false
        }

        if let exactHost = try? Host(rawValue: normalized) {
            return exactHost == expectedHost
        }

        // RFC 9525 wildcard matching: only a single complete leftmost "*" label is valid.
        guard normalized.hasPrefix("*.") else {
            return false
        }
        let suffix = String(normalized.dropFirst(2))
        guard !suffix.contains("*"), let baseDomain = try? Host(rawValue: suffix) else {
            return false
        }

        let expectedLabels = expectedHost.rawValue.split(separator: ".", omittingEmptySubsequences: false)
        let suffixLabels = baseDomain.rawValue.split(separator: ".", omittingEmptySubsequences: false)
        guard expectedLabels.count == suffixLabels.count + 1 else {
            return false
        }
        return expectedLabels.dropFirst().elementsEqual(suffixLabels)
    }
}

#if !hasFeature(Embedded)
extension CertificateIdentity: Codable {}
#endif

private enum CertificateParser {
    struct Parsed: Sendable, Hashable {
        var commonName: String?
        var dnsNames: [String]
        var uriNames: [String]
        var subjectPublicKeyInfoBytes: Bytes
        var notBeforeUnix: Int64?
        var notAfterUnix: Int64?
        var hasDigitalSignatureKeyUsage: Bool?
        var extendedKeyUsageOIDs: [String]
    }

    static func parse(_ der: Bytes) throws(CertificateError) -> Parsed {
        var certificate = DERReader(der)
        let certificateSequence = try certificate.read(tag: 0x30, name: "certificate")
        guard certificate.isAtEnd else {
            throw .invalidDER("Trailing bytes after certificate")
        }
        var certificateBody = DERReader(certificateSequence.content)
        let tbsCertificate = try certificateBody.read(tag: 0x30, name: "tbsCertificate")
        _ = try certificateBody.read(tag: 0x30, name: "signatureAlgorithm")
        _ = try certificateBody.read(tag: 0x03, name: "signatureValue")
        guard certificateBody.isAtEnd else {
            throw .invalidDER("Trailing fields in certificate")
        }
        var tbs = DERReader(tbsCertificate.content)

        if tbs.peekTag() == 0xA0 {
            _ = try tbs.readElement(name: "version")
        }

        _ = try tbs.readElement(name: "serialNumber")
        _ = try tbs.readElement(name: "signature")
        _ = try tbs.readElement(name: "issuer")
        let validity = try tbs.read(tag: 0x30, name: "validity")
        let (notBeforeUnix, notAfterUnix) = try parseValidity(validity.content)
        let subject = try tbs.read(tag: 0x30, name: "subject")
        let commonName = try parseCommonName(subject.content)
        let subjectPublicKeyInfo = try tbs.read(tag: 0x30, name: "subjectPublicKeyInfo")

        var dnsNames: [String] = []
        var uriNames: [String] = []
        var hasDigitalSignatureKeyUsage: Bool?
        var extendedKeyUsageOIDs: [String] = []
        while !tbs.isAtEnd {
            let element = try tbs.readElement(name: "optional tbs field")
            guard element.tag == 0xA3 else {
                continue
            }
            let parsedExtensions = try parseExtensions(element.content)
            dnsNames.append(contentsOf: parsedExtensions.dnsNames)
            uriNames.append(contentsOf: parsedExtensions.uriNames)
            if let ku = parsedExtensions.hasDigitalSignatureKeyUsage {
                hasDigitalSignatureKeyUsage = ku
            }
            extendedKeyUsageOIDs.append(contentsOf: parsedExtensions.extendedKeyUsageOIDs)
        }

        return Parsed(
            commonName: commonName,
            dnsNames: dnsNames,
            uriNames: uriNames,
            subjectPublicKeyInfoBytes: subjectPublicKeyInfo.fullBytes,
            notBeforeUnix: notBeforeUnix,
            notAfterUnix: notAfterUnix,
            hasDigitalSignatureKeyUsage: hasDigitalSignatureKeyUsage,
            extendedKeyUsageOIDs: extendedKeyUsageOIDs
        )
    }

    private static func parseValidity(_ validityBytes: Bytes) throws(CertificateError) -> (Int64, Int64) {
        var reader = DERReader(validityBytes)
        let notBefore = try reader.readElement(name: "notBefore")
        let notAfter = try reader.readElement(name: "notAfter")
        guard reader.isAtEnd else {
            throw .invalidDER("Trailing fields in validity")
        }
        return (try parseTime(notBefore), try parseTime(notAfter))
    }

    private static func parseTime(_ element: DERElement) throws(CertificateError) -> Int64 {
        let text = String(decoding: element.content, as: UTF8.self)
        let bytes = Array(text.utf8)
        let year: Int
        let offset: Int
        switch element.tag {
        case 0x17: // UTCTime: YYMMDDHHMMSSZ
            guard bytes.count == 13, bytes[12] == 0x5A else {
                throw .invalidDER("Invalid UTCTime in certificate validity")
            }
            let yy = try parseTwoDigits(bytes[0], bytes[1])
            year = yy >= 50 ? 1900 + yy : 2000 + yy
            offset = 2
        case 0x18: // GeneralizedTime: YYYYMMDDHHMMSSZ
            guard bytes.count == 15, bytes[14] == 0x5A else {
                throw .invalidDER("Invalid GeneralizedTime in certificate validity")
            }
            let century = try parseTwoDigits(bytes[0], bytes[1])
            let yy = try parseTwoDigits(bytes[2], bytes[3])
            year = century * 100 + yy
            offset = 4
        default:
            throw .invalidDER("Unsupported time tag \(element.tag) in validity")
        }

        let month = try parseTwoDigits(bytes[offset], bytes[offset + 1])
        let day = try parseTwoDigits(bytes[offset + 2], bytes[offset + 3])
        let hour = try parseTwoDigits(bytes[offset + 4], bytes[offset + 5])
        let minute = try parseTwoDigits(bytes[offset + 6], bytes[offset + 7])
        let second = try parseTwoDigits(bytes[offset + 8], bytes[offset + 9])

        guard (1...12).contains(month),
              (1...31).contains(day),
              (0...23).contains(hour),
              (0...59).contains(minute),
              (0...60).contains(second) else {
            throw .invalidDER("Out-of-range calendar fields in certificate validity")
        }

        let days = daysFromCivil(year: year, month: month, day: day)
        return days * 86_400 + Int64(hour) * 3_600 + Int64(minute) * 60 + Int64(second)
    }

    private static func parseTwoDigits(_ first: UInt8, _ second: UInt8) throws(CertificateError) -> Int {
        guard first >= 48, first <= 57, second >= 48, second <= 57 else {
            throw .invalidDER("Non-digit character in certificate time")
        }
        return Int(first - 48) * 10 + Int(second - 48)
    }

    // Howard Hinnant's civil-to-days algorithm (days since 1970-01-01 UTC).
    private static func daysFromCivil(year: Int, month: Int, day: Int) -> Int64 {
        let adjustedYear = Int64(year - (month <= 2 ? 1 : 0))
        let era = (adjustedYear >= 0 ? adjustedYear : adjustedYear - 399) / 400
        let yoe = adjustedYear - era * 400
        let m = Int64(month)
        let doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + Int64(day) - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146_097 + doe - 719_468
    }

    private static func parseCommonName(_ subjectBytes: Bytes) throws(CertificateError) -> String? {
        var subject = DERReader(subjectBytes)
        while !subject.isAtEnd {
            let set = try subject.read(tag: 0x31, name: "relativeDistinguishedName")
            var setReader = DERReader(set.content)
            while !setReader.isAtEnd {
                let attribute = try setReader.read(tag: 0x30, name: "attribute")
                var attributeReader = DERReader(attribute.content)
                let oid = try attributeReader.read(tag: 0x06, name: "attribute oid")
                let value = try attributeReader.readElement(name: "attribute value")
                guard attributeReader.isAtEnd else {
                    throw .invalidDER("Trailing fields in subject attribute")
                }
                if oid.content.elementsEqual([0x55, 0x04, 0x03]) {
                    return string(from: value)
                }
            }
        }
        return nil
    }

    private struct ParsedExtensions {
        var dnsNames: [String] = []
        var uriNames: [String] = []
        var hasDigitalSignatureKeyUsage: Bool?
        var extendedKeyUsageOIDs: [String] = []
    }

    private static func parseExtensions(_ explicitBytes: Bytes) throws(CertificateError) -> ParsedExtensions {
        var explicit = DERReader(explicitBytes)
        let extensions = try explicit.read(tag: 0x30, name: "extensions")
        guard explicit.isAtEnd else {
            throw .invalidDER("Trailing fields after extensions")
        }
        var extensionReader = DERReader(extensions.content)
        var result = ParsedExtensions()

        while !extensionReader.isAtEnd {
            let ext = try extensionReader.read(tag: 0x30, name: "extension")
            var extReader = DERReader(ext.content)
            let oid = try extReader.read(tag: 0x06, name: "extension oid")
            if extReader.peekTag() == 0x01 {
                _ = try extReader.readElement(name: "critical")
            }
            let value = try extReader.read(tag: 0x04, name: "extension value")
            guard extReader.isAtEnd else {
                throw .invalidDER("Trailing fields in extension")
            }

            if oid.content.elementsEqual([0x55, 0x1D, 0x11]) { // subjectAltName
                var san = DERReader(value.content)
                let names = try san.read(tag: 0x30, name: "subjectAltName")
                guard san.isAtEnd else {
                    throw .invalidDER("Trailing fields in subjectAltName")
                }
                var namesReader = DERReader(names.content)
                while !namesReader.isAtEnd {
                    let name = try namesReader.readElement(name: "generalName")
                    if name.tag == 0x82 {
                        result.dnsNames.append(String(decoding: name.content, as: UTF8.self))
                    } else if name.tag == 0x86 {
                        result.uriNames.append(String(decoding: name.content, as: UTF8.self))
                    }
                }
            } else if oid.content.elementsEqual([0x55, 0x1D, 0x0F]) { // keyUsage
                var kuReader = DERReader(value.content)
                let bitString = try kuReader.read(tag: 0x03, name: "keyUsage")
                guard bitString.content.count >= 2 else {
                    throw .invalidDER("Invalid keyUsage BIT STRING")
                }
                // Bit 0 (MSB of first content byte after unused-bits count) is digitalSignature.
                result.hasDigitalSignatureKeyUsage = (bitString.content[1] & 0x80) != 0
            } else if oid.content.elementsEqual([0x55, 0x1D, 0x25]) { // extKeyUsage
                var ekuReader = DERReader(value.content)
                let sequence = try ekuReader.read(tag: 0x30, name: "extKeyUsage")
                var oidsReader = DERReader(sequence.content)
                while !oidsReader.isAtEnd {
                    let ekuOID = try oidsReader.read(tag: 0x06, name: "extKeyUsage oid")
                    if let decoded = decodeOID(ekuOID.content) {
                        result.extendedKeyUsageOIDs.append(decoded)
                    }
                }
            }
        }
        return result
    }

    private static func decodeOID(_ bytes: Bytes) -> String? {
        guard !bytes.isEmpty else {
            return nil
        }
        let first = bytes[0]
        let arc0 = Int(first / 40)
        let arc1 = Int(first % 40)
        var components: [String] = [String(arc0), String(arc1)]
        var value: UInt64 = 0
        var inArc = false
        for index in 1..<bytes.count {
            let byte = bytes[index]
            inArc = true
            guard value <= (UInt64.max >> 7) else {
                return nil
            }
            value = (value << 7) | UInt64(byte & 0x7F)
            if (byte & 0x80) == 0 {
                components.append(String(value))
                value = 0
                inArc = false
            }
        }
        guard !inArc else {
            return nil
        }
        return components.joined(separator: ".")
    }

    private static func string(from element: DERElement) -> String? {
        switch element.tag {
        case 0x0C, 0x13, 0x16, 0x14:
            return String(decoding: element.content, as: UTF8.self)
        case 0x1E:
            var scalars: [UInt16] = []
            var index = 0
            while index + 1 < element.content.count {
                scalars.append(UInt16(element.content[index]) << 8 | UInt16(element.content[index + 1]))
                index += 2
            }
            return String(decoding: scalars, as: UTF16.self)
        default:
            return nil
        }
    }
}

private struct DERElement {
    let tag: UInt8
    let content: Bytes
    let fullBytes: Bytes
}

private struct DERReader {
    private let bytes: Bytes
    private var offset: Int

    var isAtEnd: Bool {
        offset >= bytes.count
    }

    init(_ bytes: Bytes) {
        self.bytes = bytes
        self.offset = 0
    }

    func peekTag() -> UInt8? {
        guard offset < bytes.count else {
            return nil
        }
        return bytes[offset]
    }

    mutating func read(tag expectedTag: UInt8, name: String) throws(CertificateError) -> DERElement {
        let element = try readElement(name: name)
        guard element.tag == expectedTag else {
            throw .invalidDER("Expected \(name) tag \(expectedTag), got \(element.tag)")
        }
        return element
    }

    mutating func readElement(name: String) throws(CertificateError) -> DERElement {
        let start = offset
        guard offset < bytes.count else {
            throw .invalidDER("Unexpected end while reading \(name)")
        }

        let tag = bytes[offset]
        offset += 1
        let length = try readLength(name: name)
        guard offset <= bytes.count, length <= bytes.count - offset else {
            throw .invalidDER("Length exceeds input while reading \(name)")
        }

        let contentStart = offset
        let contentEnd = offset + length
        offset = contentEnd
        return DERElement(
            tag: tag,
            content: bytes.slice(contentStart..<contentEnd),
            fullBytes: bytes.slice(start..<contentEnd)
        )
    }

    private mutating func readLength(name: String) throws(CertificateError) -> Int {
        guard offset < bytes.count else {
            throw .invalidDER("Missing length for \(name)")
        }
        let first = bytes[offset]
        offset += 1
        if first & 0x80 == 0 {
            return Int(first)
        }

        let count = Int(first & 0x7F)
        guard count > 0,
              count <= MemoryLayout<UInt64>.size,
              offset <= bytes.count,
              count <= bytes.count - offset,
              bytes[offset] != 0 else {
            throw .invalidDER("Invalid length for \(name)")
        }

        var length: UInt64 = 0
        for _ in 0..<count {
            length = (length << 8) | UInt64(bytes[offset])
            offset += 1
        }
        guard length >= 128, length <= UInt64(Int.max) else {
            throw .invalidDER("Non-canonical or overflowing length for \(name)")
        }
        return Int(length)
    }
}
