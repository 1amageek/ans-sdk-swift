public enum Base64 {
    public enum DecodingError: Error, Sendable, Equatable {
        case invalidCharacter(UInt8)
        case invalidPadding
        case invalidLength
    }

    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)
    private static let urlAlphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)

    public static func encodeURL<Source: Sequence>(_ bytes: Source) -> String where Source.Element == UInt8 {
        var output: [UInt8] = []
        output.reserveCapacity(((bytes.underestimatedCount + 2) / 3) * 4)

        var iterator = bytes.makeIterator()
        while let first = iterator.next() {
            let secondValue = iterator.next()
            let thirdValue = iterator.next()
            let second = secondValue ?? 0
            let third = thirdValue ?? 0

            output.append(urlAlphabet[Int(first >> 2)])
            output.append(urlAlphabet[Int(((first & 0x03) << 4) | (second >> 4))])
            if secondValue != nil {
                output.append(urlAlphabet[Int(((second & 0x0f) << 2) | (third >> 6))])
            }
            if thirdValue != nil {
                output.append(urlAlphabet[Int(third & 0x3f)])
            }
        }

        return String(decoding: output, as: UTF8.self)
    }

    public static func decodeURL(_ value: String) throws(DecodingError) -> Bytes {
        let utf8 = Array(value.utf8)
        let remainder = utf8.count % 4
        guard remainder != 1 else {
            throw .invalidLength
        }

        var output: [UInt8] = []
        output.reserveCapacity((utf8.count * 3) / 4)

        var index = 0
        while index + 4 <= utf8.count {
            let b0 = try decodeURLSixBit(utf8[index])
            let b1 = try decodeURLSixBit(utf8[index + 1])
            let b2 = try decodeURLSixBit(utf8[index + 2])
            let b3 = try decodeURLSixBit(utf8[index + 3])
            output.append((b0 << 2) | (b1 >> 4))
            output.append(((b1 & 0x0f) << 4) | (b2 >> 2))
            output.append(((b2 & 0x03) << 6) | b3)
            index += 4
        }

        if remainder == 2 {
            let b0 = try decodeURLSixBit(utf8[index])
            let b1 = try decodeURLSixBit(utf8[index + 1])
            guard b1 & 0x0f == 0 else {
                throw .invalidPadding
            }
            output.append((b0 << 2) | (b1 >> 4))
        } else if remainder == 3 {
            let b0 = try decodeURLSixBit(utf8[index])
            let b1 = try decodeURLSixBit(utf8[index + 1])
            let b2 = try decodeURLSixBit(utf8[index + 2])
            guard b2 & 0x03 == 0 else {
                throw .invalidPadding
            }
            output.append((b0 << 2) | (b1 >> 4))
            output.append(((b1 & 0x0f) << 4) | (b2 >> 2))
        }

        return Bytes(output)
    }

    private static func decodeURLSixBit(_ byte: UInt8) throws(DecodingError) -> UInt8 {
        switch byte {
        case 65...90:
            return byte - 65
        case 97...122:
            return byte - 97 + 26
        case 48...57:
            return byte - 48 + 52
        case 45:
            return 62
        case 95:
            return 63
        default:
            throw .invalidCharacter(byte)
        }
    }

    public static func encode<Source: Sequence>(_ bytes: Source) -> String where Source.Element == UInt8 {
        var output: [UInt8] = []
        output.reserveCapacity(((bytes.underestimatedCount + 2) / 3) * 4)

        var iterator = bytes.makeIterator()
        while let first = iterator.next() {
            let secondValue = iterator.next()
            let thirdValue = iterator.next()
            let second = secondValue ?? 0
            let third = thirdValue ?? 0

            output.append(alphabet[Int(first >> 2)])
            output.append(alphabet[Int(((first & 0x03) << 4) | (second >> 4))])
            output.append(secondValue != nil ? alphabet[Int(((second & 0x0f) << 2) | (third >> 6))] : 61)
            output.append(thirdValue != nil ? alphabet[Int(third & 0x3f)] : 61)
        }

        return String(decoding: output, as: UTF8.self)
    }

    public static func decode(_ value: String) throws(DecodingError) -> Bytes {
        var output: [UInt8] = []
        output.reserveCapacity((value.utf8.count / 4) * 3)

        var firstByte: UInt8 = 0
        var secondByte: UInt8 = 0
        var thirdByte: UInt8 = 0
        var fourthByte: UInt8 = 0
        var quartetCount = 0
        var finished = false

        for byte in value.utf8 {
            if byte == 9 || byte == 10 || byte == 13 || byte == 32 {
                continue
            }
            guard !finished else {
                throw .invalidPadding
            }

            switch quartetCount {
            case 0:
                firstByte = byte
            case 1:
                secondByte = byte
            case 2:
                thirdByte = byte
            default:
                fourthByte = byte
            }
            quartetCount += 1
            guard quartetCount == 4 else {
                continue
            }

            guard firstByte != 61, secondByte != 61 else {
                throw .invalidPadding
            }
            let firstValue = try decodeSixBit(firstByte)
            let secondValue = try decodeSixBit(secondByte)
            let thirdValue = thirdByte == 61 ? 0 : try decodeSixBit(thirdByte)
            let fourthValue = fourthByte == 61 ? 0 : try decodeSixBit(fourthByte)

            let first = (firstValue << 2) | (secondValue >> 4)
            output.append(first)

            if thirdByte != 61 {
                let second = ((secondValue & 0x0f) << 4) | (thirdValue >> 2)
                output.append(second)
            } else {
                guard fourthByte == 61, secondValue & 0x0f == 0 else {
                    throw .invalidPadding
                }
                finished = true
            }

            if fourthByte != 61 {
                guard thirdByte != 61 else {
                    throw .invalidPadding
                }
                let third = ((thirdValue & 0x03) << 6) | fourthValue
                output.append(third)
            } else if thirdByte != 61 {
                guard thirdValue & 0x03 == 0 else {
                    throw .invalidPadding
                }
                finished = true
            } else if !finished {
                throw .invalidPadding
            }

            quartetCount = 0
        }

        guard quartetCount == 0 else {
            throw .invalidLength
        }
        return Bytes(output)
    }

    private static func decodeSixBit(_ byte: UInt8) throws(DecodingError) -> UInt8 {
        switch byte {
        case 65...90:
            return byte - 65
        case 97...122:
            return byte - 97 + 26
        case 48...57:
            return byte - 48 + 52
        case 43:
            return 62
        case 47:
            return 63
        default:
            throw .invalidCharacter(byte)
        }
    }
}
