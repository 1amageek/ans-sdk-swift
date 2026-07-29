import Foundation
import Testing
@testable import ANS

@Suite("Bytes")
struct BytesTests {
    @Test(.timeLimit(.minutes(1)))
    func slicesExposeRelativeRangesWithoutChangingBytes() {
        let bytes = Bytes([0, 1, 2, 3, 4, 5])
        let slice = bytes.slice(1..<5)
        let nested = slice.slice(1..<3)

        #expect(Array(slice) == [1, 2, 3, 4])
        #expect(slice.copyBytes() == [1, 2, 3, 4])
        #expect(slice[0] == 1)
        #expect(nested.copyBytes() == [2, 3])
        #expect(nested == Bytes([2, 3]))
    }

    @Test(.timeLimit(.minutes(1)))
    func unsafeBufferUsesOriginalStorageRange() {
        let bytes = Bytes([10, 11, 12, 13, 14, 15])
        let slice = bytes.slice(2..<5)

        bytes.withUnsafeBytes { original in
            slice.withUnsafeBytes { sliced in
                #expect(sliced.count == 3)
                #expect(sliced.baseAddress == original.baseAddress?.advanced(by: 2))
                #expect(sliced[0] == 12)
                #expect(sliced[1] == 13)
                #expect(sliced[2] == 14)
            }
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func dataProtocolRegionUsesSliceRange() {
        let bytes = Bytes([20, 21, 22, 23, 24])
        let slice = bytes.slice(1..<4)
        let regions = Array(slice.regions)

        #expect(regions.count == 1)
        #expect(regions[0] == Bytes([21, 22, 23]))
    }

    @Test(.timeLimit(.minutes(1)))
    func dataBackedBytesReuseTheDataStorage() {
        let data = Data(repeating: 7, count: 128)
        let bytes = Bytes(data)

        data.withUnsafeBytes { original in
            bytes.withUnsafeBytes { shared in
                #expect(shared.baseAddress == original.baseAddress)
                #expect(shared.count == original.count)
            }
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func detachedSliceOwnsOnlyItsVisibleBytes() {
        let bytes = Bytes((0..<128).map(UInt8.init))
        let slice = bytes.slice(32..<96)
        let detached = slice.detached()

        #expect(detached == slice)
        slice.withUnsafeBytes { shared in
            detached.withUnsafeBytes { owned in
                #expect(owned.baseAddress != shared.baseAddress)
                #expect(owned.count == 64)
            }
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func codableRepresentationRemainsAByteArray() throws {
        let encoded = try JSONEncoder().encode(Bytes([1, 2, 3]))
        let decoded = try JSONDecoder().decode(Bytes.self, from: encoded)

        #expect(String(decoding: encoded, as: UTF8.self) == "[1,2,3]")
        #expect(decoded == [1, 2, 3])
    }
}
