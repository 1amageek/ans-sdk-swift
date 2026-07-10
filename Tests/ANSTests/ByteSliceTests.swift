import Testing
@testable import ANS

@Suite("ByteSlice")
struct ByteSliceTests {
    @Test(.timeLimit(.minutes(1)))
    func slicesExposeRelativeRangesWithoutChangingBytes() {
        let bytes = ByteSlice([0, 1, 2, 3, 4, 5])
        let slice = bytes.slice(1..<5)
        let nested = slice.slice(1..<3)

        #expect(Array(slice) == [1, 2, 3, 4])
        #expect(slice.array == [1, 2, 3, 4])
        #expect(slice[0] == 1)
        #expect(nested.array == [2, 3])
        #expect(nested == ByteSlice([2, 3]))
    }

    @Test(.timeLimit(.minutes(1)))
    func unsafeBufferUsesOriginalStorageRange() {
        let bytes = ByteSlice([10, 11, 12, 13, 14, 15])
        let slice = bytes.slice(2..<5)

        bytes.withUnsafeBuffer { original in
            slice.withUnsafeBuffer { sliced in
                #expect(sliced.count == 3)
                #expect(sliced.baseAddress == original.baseAddress?.advanced(by: 2))
                #expect(sliced[0] == 12)
                #expect(sliced[1] == 13)
                #expect(sliced[2] == 14)
            }
        }
    }

    #if !hasFeature(Embedded)
    @Test(.timeLimit(.minutes(1)))
    func dataProtocolRegionUsesSliceRange() {
        let bytes = ByteSlice([20, 21, 22, 23, 24])
        let slice = bytes.slice(1..<4)
        let regions = Array(slice.regions)

        #expect(regions.count == 1)
        #expect(regions[0] == ByteSlice([21, 22, 23]))
    }
    #endif
}
