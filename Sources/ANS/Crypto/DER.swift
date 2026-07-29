enum DER {
    indirect enum Node {
        case encoded(Bytes)
        case primitive(tag: UInt8, content: Content)
        case constructed(tag: UInt8, children: [Node])
        case encapsulated(tag: UInt8, child: Node)

        var encodedLength: Int {
            switch self {
            case .encoded(let bytes):
                return bytes.count
            case .primitive(_, let content):
                return DER.elementLength(contentLength: content.count)
            case .constructed(_, let children):
                let contentLength = children.reduce(into: 0) { $0 += $1.encodedLength }
                return DER.elementLength(contentLength: contentLength)
            case .encapsulated(_, let child):
                return DER.elementLength(contentLength: child.encodedLength)
            }
        }

        func append(to output: inout [UInt8]) {
            switch self {
            case .encoded(let bytes):
                output.append(contentsOf: bytes)
            case .primitive(let tag, let content):
                output.append(tag)
                DER.appendLength(content.count, to: &output)
                content.append(to: &output)
            case .constructed(let tag, let children):
                let contentLength = children.reduce(into: 0) { $0 += $1.encodedLength }
                output.append(tag)
                DER.appendLength(contentLength, to: &output)
                for child in children {
                    child.append(to: &output)
                }
            case .encapsulated(let tag, let child):
                output.append(tag)
                DER.appendLength(child.encodedLength, to: &output)
                child.append(to: &output)
            }
        }
    }

    enum Content {
        case bytes(Bytes)
        case utf8(String)
        case integer(Int)
        case objectIdentifier([UInt64])
        case bitString(Bytes)

        var count: Int {
            switch self {
            case .bytes(let bytes):
                return bytes.count
            case .utf8(let value):
                return value.utf8.count
            case .integer(let value):
                return DER.integerContentLength(value)
            case .objectIdentifier(let components):
                return components.reduce(into: 0) { $0 += DER.base128Length($1) }
            case .bitString(let bytes):
                return bytes.count + 1
            }
        }

        func append(to output: inout [UInt8]) {
            switch self {
            case .bytes(let bytes):
                output.append(contentsOf: bytes)
            case .utf8(let value):
                output.append(contentsOf: value.utf8)
            case .integer(let value):
                DER.appendInteger(value, to: &output)
            case .objectIdentifier(let components):
                for component in components {
                    DER.appendBase128(component, to: &output)
                }
            case .bitString(let bytes):
                output.append(0)
                output.append(contentsOf: bytes)
            }
        }
    }

    static func encode(_ node: Node) -> Bytes {
        var output: [UInt8] = []
        output.reserveCapacity(node.encodedLength)
        node.append(to: &output)
        return Bytes(output)
    }

    static func sequence(_ children: [Node]) -> Node {
        .constructed(tag: 0x30, children: children)
    }

    static func set(_ children: [Node]) -> Node {
        .constructed(tag: 0x31, children: children)
    }

    static func integer(_ value: Int) -> Node {
        precondition(value >= 0)
        return .primitive(tag: 0x02, content: .integer(value))
    }

    static func objectIdentifier(_ value: String) throws(CryptoError) -> Node {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2,
              let first = UInt64(parts[0]),
              let second = UInt64(parts[1]),
              first <= 2,
              second <= 39 || first == 2 else {
            throw .invalidObjectIdentifier(value)
        }

        let (firstBase, multiplicationOverflow) = first.multipliedReportingOverflow(by: 40)
        let (combined, additionOverflow) = firstBase.addingReportingOverflow(second)
        guard !multiplicationOverflow, !additionOverflow else {
            throw .invalidObjectIdentifier(value)
        }

        var components = [combined]
        components.reserveCapacity(parts.count - 1)
        for part in parts.dropFirst(2) {
            guard let component = UInt64(part) else {
                throw .invalidObjectIdentifier(value)
            }
            components.append(component)
        }
        return .primitive(tag: 0x06, content: .objectIdentifier(components))
    }

    static func utf8String(_ value: String) -> Node {
        .primitive(tag: 0x0C, content: .utf8(value))
    }

    static func octetString(encapsulating child: Node) -> Node {
        .encapsulated(tag: 0x04, child: child)
    }

    static func bitString(_ bytes: Bytes) -> Node {
        .primitive(tag: 0x03, content: .bitString(bytes))
    }

    static func taggedPrimitive(_ number: UInt8, utf8: String) -> Node {
        .primitive(tag: 0x80 | number, content: .utf8(utf8))
    }

    static func taggedConstructed(_ number: UInt8, children: [Node]) -> Node {
        .constructed(tag: 0xA0 | number, children: children)
    }

    private static func elementLength(contentLength: Int) -> Int {
        1 + lengthOctetCount(contentLength) + contentLength
    }

    private static func lengthOctetCount(_ count: Int) -> Int {
        if count < 128 {
            return 1
        }
        return 1 + significantByteCount(UInt64(count))
    }

    private static func appendLength(_ count: Int, to output: inout [UInt8]) {
        if count < 128 {
            output.append(UInt8(count))
            return
        }

        let byteCount = significantByteCount(UInt64(count))
        output.append(0x80 | UInt8(byteCount))
        appendBigEndian(UInt64(count), byteCount: byteCount, to: &output)
    }

    private static func integerContentLength(_ value: Int) -> Int {
        if value == 0 {
            return 1
        }
        let byteCount = significantByteCount(UInt64(value))
        let highestByte = UInt8(truncatingIfNeeded: UInt64(value) >> UInt64((byteCount - 1) * 8))
        return highestByte & 0x80 == 0 ? byteCount : byteCount + 1
    }

    private static func appendInteger(_ value: Int, to output: inout [UInt8]) {
        if value == 0 {
            output.append(0)
            return
        }
        let byteCount = significantByteCount(UInt64(value))
        let highestByte = UInt8(truncatingIfNeeded: UInt64(value) >> UInt64((byteCount - 1) * 8))
        if highestByte & 0x80 != 0 {
            output.append(0)
        }
        appendBigEndian(UInt64(value), byteCount: byteCount, to: &output)
    }

    private static func significantByteCount(_ value: UInt64) -> Int {
        max(1, (UInt64.bitWidth - value.leadingZeroBitCount + 7) / 8)
    }

    private static func appendBigEndian(_ value: UInt64, byteCount: Int, to output: inout [UInt8]) {
        for byteIndex in stride(from: byteCount - 1, through: 0, by: -1) {
            output.append(UInt8(truncatingIfNeeded: value >> UInt64(byteIndex * 8)))
        }
    }

    private static func base128Length(_ value: UInt64) -> Int {
        max(1, (UInt64.bitWidth - value.leadingZeroBitCount + 6) / 7)
    }

    private static func appendBase128(_ value: UInt64, to output: inout [UInt8]) {
        let byteCount = base128Length(value)
        for byteIndex in stride(from: byteCount - 1, through: 0, by: -1) {
            var byte = UInt8(truncatingIfNeeded: value >> UInt64(byteIndex * 7)) & 0x7F
            if byteIndex != 0 {
                byte |= 0x80
            }
            output.append(byte)
        }
    }
}
