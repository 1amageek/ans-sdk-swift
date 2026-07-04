#if canImport(FoundationEssentials)
import FoundationEssentials
#elseif canImport(Foundation)
import Foundation
#endif

struct ByteSlice: Sendable {
    private let storage: [UInt8]
    private let bounds: Range<Int>

    init(_ storage: [UInt8]) {
        self.storage = storage
        self.bounds = storage.startIndex..<storage.endIndex
    }

    private init(storage: [UInt8], bounds: Range<Int>) {
        self.storage = storage
        self.bounds = bounds
    }

    var array: [UInt8] {
        Array(storage[bounds])
    }

    func withUnsafeBuffer<Result>(_ body: (UnsafeRawBufferPointer) -> Result) -> Result {
        storage.withUnsafeBytes { buffer in
            let baseAddress = buffer.baseAddress?.advanced(by: bounds.lowerBound)
            let slice = UnsafeRawBufferPointer(start: baseAddress, count: bounds.count)
            return body(slice)
        }
    }

    func slice(_ range: Range<Int>) -> ByteSlice {
        precondition(range.lowerBound >= 0 && range.upperBound <= count)
        return ByteSlice(
            storage: storage,
            bounds: (bounds.lowerBound + range.lowerBound)..<(bounds.lowerBound + range.upperBound)
        )
    }
}

extension ByteSlice: RandomAccessCollection {
    typealias Index = Int
    typealias Element = UInt8

    var startIndex: Int {
        0
    }

    var endIndex: Int {
        bounds.count
    }

    func index(after index: Int) -> Int {
        index + 1
    }

    func index(before index: Int) -> Int {
        index - 1
    }

    subscript(position: Int) -> UInt8 {
        storage[bounds.lowerBound + position]
    }
}

extension ByteSlice: Equatable {
    static func == (lhs: ByteSlice, rhs: ByteSlice) -> Bool {
        lhs.elementsEqual(rhs)
    }
}

extension ByteSlice: Hashable {
    func hash(into hasher: inout Hasher) {
        hasher.combine(count)
        for byte in self {
            hasher.combine(byte)
        }
    }
}

#if !hasFeature(Embedded)
extension ByteSlice: ContiguousBytes {
    func withUnsafeBytes<Result>(_ body: (UnsafeRawBufferPointer) throws -> Result) rethrows -> Result {
        try storage.withUnsafeBytes { buffer in
            let baseAddress = buffer.baseAddress?.advanced(by: bounds.lowerBound)
            let slice = UnsafeRawBufferPointer(start: baseAddress, count: bounds.count)
            return try body(slice)
        }
    }
}

extension ByteSlice: DataProtocol {
    var regions: CollectionOfOne<ByteSlice> {
        CollectionOfOne(self)
    }
}
#endif
