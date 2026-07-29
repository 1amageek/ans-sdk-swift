enum Hex {
    private static let table = Array("0123456789abcdef".utf8)

    static func encode<Bytes: Sequence>(_ bytes: Bytes) -> String where Bytes.Element == UInt8 {
        var encoded: [UInt8] = []
        encoded.reserveCapacity(bytes.underestimatedCount * 2)

        for byte in bytes {
            encoded.append(Self.table[Int(byte >> 4)])
            encoded.append(Self.table[Int(byte & 0x0F)])
        }

        return String(decoding: encoded, as: UTF8.self)
    }

    static func decode(_ string: String) throws(ParsingError) -> [UInt8] {
        let scalars = string.utf8
        guard scalars.count.isMultiple(of: 2) else {
            throw ParsingError.invalidFingerprint(string)
        }

        var bytes: [UInt8] = []
        bytes.reserveCapacity(scalars.count / 2)

        var index = scalars.startIndex
        while index != scalars.endIndex {
            guard let high = nibble(scalars[index]) else {
                throw ParsingError.invalidFingerprint(string)
            }
            index = scalars.index(after: index)
            guard index != scalars.endIndex, let low = nibble(scalars[index]) else {
                throw ParsingError.invalidFingerprint(string)
            }
            bytes.append((high << 4) | low)
            index = scalars.index(after: index)
        }

        return bytes
    }

    private static func nibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 48...57:
            return byte - 48
        case 65...70:
            return byte - 55
        case 97...102:
            return byte - 87
        default:
            return nil
        }
    }
}
