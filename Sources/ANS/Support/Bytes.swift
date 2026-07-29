#if canImport(FoundationEssentials)
import FoundationEssentials
#elseif canImport(Foundation)
import Foundation
#endif

public struct Bytes: Sendable {
    private enum Storage: Sendable {
        case array([UInt8])
#if canImport(FoundationEssentials) || canImport(Foundation)
        case data(Data)
#endif

        var count: Int {
            switch self {
            case .array(let bytes):
                return bytes.count
#if canImport(FoundationEssentials) || canImport(Foundation)
            case .data(let data):
                return data.count
#endif
            }
        }
    }

    private let storage: Storage
    private let bounds: Range<Int>

    public init(_ bytes: [UInt8]) {
        self.storage = .array(bytes)
        self.bounds = 0..<bytes.count
    }

#if !canImport(FoundationEssentials) && !canImport(Foundation)
    public init<Source: Sequence>(_ bytes: Source) where Source.Element == UInt8 {
        self.init(Array(bytes))
    }
#endif

#if canImport(FoundationEssentials) || canImport(Foundation)
    public init(_ data: Data) {
        self.storage = .data(data)
        self.bounds = 0..<data.count
    }
#endif

    public init(repeating byte: UInt8, count: Int) {
        let bytes = [UInt8](repeating: byte, count: count)
        self.storage = .array(bytes)
        self.bounds = 0..<bytes.count
    }

    private init(storage: Storage, bounds: Range<Int>) {
        self.storage = storage
        self.bounds = bounds
    }

    public func slice(_ range: Range<Int>) -> Bytes {
        precondition(range.lowerBound >= 0 && range.upperBound <= count)
        return Bytes(
            storage: storage,
            bounds: (bounds.lowerBound + range.lowerBound)..<(bounds.lowerBound + range.upperBound)
        )
    }

    public func copyBytes() -> [UInt8] {
        if case .array(let bytes) = storage, bounds == 0..<bytes.count {
            return bytes
        }
        return Array(self)
    }

    public func detached() -> Bytes {
        guard bounds != 0..<storage.count else {
            return self
        }
        return Bytes(Array(self))
    }

#if !canImport(FoundationEssentials) && !canImport(Foundation)
    var arraySlice: ArraySlice<UInt8> {
        switch storage {
        case .array(let bytes):
            return bytes[bounds]
        }
    }
#endif

#if canImport(FoundationEssentials) || canImport(Foundation)
    public func withData<Result>(_ body: (Data) throws -> Result) rethrows -> Result {
        switch storage {
        case .data(let data) where bounds == 0..<data.count:
            return try body(data)
        case .data(let data):
            let start = data.index(data.startIndex, offsetBy: bounds.lowerBound)
            let end = data.index(start, offsetBy: bounds.count)
            return try body(data[start..<end])
        case .array:
            return try body(Data(self))
        }
    }
#endif

#if canImport(FoundationEssentials) || canImport(Foundation)
    public func withUnsafeBytes<Result>(
        _ body: (UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        switch storage {
        case .array(let bytes):
            return try bytes.withUnsafeBytes { buffer in
                try body(Self.rebasing(buffer, to: bounds))
            }
        case .data(let data):
            return try data.withUnsafeBytes { buffer in
                try body(Self.rebasing(buffer, to: bounds))
            }
        }
    }
#else
    public func withUnsafeBytes<Result>(
        _ body: (UnsafeRawBufferPointer) -> Result
    ) -> Result {
        switch storage {
        case .array(let bytes):
            return bytes.withUnsafeBytes { buffer in
                body(Self.rebasing(buffer, to: bounds))
            }
        }
    }
#endif

    private static func rebasing(
        _ buffer: UnsafeRawBufferPointer,
        to bounds: Range<Int>
    ) -> UnsafeRawBufferPointer {
        let baseAddress = buffer.baseAddress?.advanced(by: bounds.lowerBound)
        return UnsafeRawBufferPointer(start: baseAddress, count: bounds.count)
    }
}

extension Bytes: RandomAccessCollection {
    public typealias Index = Int
    public typealias Element = UInt8

    public var startIndex: Int { 0 }
    public var endIndex: Int { bounds.count }

    public func index(after index: Int) -> Int {
        index + 1
    }

    public func index(before index: Int) -> Int {
        index - 1
    }

    public subscript(position: Int) -> UInt8 {
        precondition(position >= 0 && position < count)
        let offset = bounds.lowerBound + position
        switch storage {
        case .array(let bytes):
            return bytes[bytes.index(bytes.startIndex, offsetBy: offset)]
#if canImport(FoundationEssentials) || canImport(Foundation)
        case .data(let data):
            return data[data.index(data.startIndex, offsetBy: offset)]
#endif
        }
    }
}

extension Bytes: Equatable {
    public static func == (lhs: Bytes, rhs: Bytes) -> Bool {
        guard lhs.count == rhs.count else {
            return false
        }
        for index in 0..<lhs.count where lhs[index] != rhs[index] {
            return false
        }
        return true
    }

    public static func == (lhs: Bytes, rhs: [UInt8]) -> Bool {
        guard lhs.count == rhs.count else {
            return false
        }
        for index in 0..<lhs.count where lhs[index] != rhs[index] {
            return false
        }
        return true
    }

    public static func == (lhs: [UInt8], rhs: Bytes) -> Bool {
        rhs == lhs
    }
}

extension Bytes: Hashable {
    public func hash(into hasher: inout Hasher) {
        hasher.combine(count)
        for index in 0..<count {
            hasher.combine(self[index])
        }
    }
}

extension Bytes: ExpressibleByArrayLiteral {
    public init(arrayLiteral elements: UInt8...) {
        self.init(elements)
    }
}

#if canImport(FoundationEssentials) || canImport(Foundation)
extension Bytes: ContiguousBytes {}

extension Bytes: DataProtocol {
    public var regions: CollectionOfOne<Bytes> {
        CollectionOfOne(self)
    }
}
#endif

#if !hasFeature(Embedded)
extension Bytes: Codable {
    public init(from decoder: Decoder) throws {
        var container = try decoder.unkeyedContainer()
        var bytes: [UInt8] = []
        if let count = container.count {
            bytes.reserveCapacity(count)
        }
        while !container.isAtEnd {
            bytes.append(try container.decode(UInt8.self))
        }
        self.init(bytes)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.unkeyedContainer()
        for byte in self {
            try container.encode(byte)
        }
    }
}
#endif
