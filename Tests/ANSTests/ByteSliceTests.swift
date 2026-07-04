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
}
