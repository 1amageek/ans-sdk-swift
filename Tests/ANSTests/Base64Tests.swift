import Testing
import ANS

@Suite("Base64")
struct Base64Tests {
    @Test(
        .timeLimit(.minutes(1)),
        arguments: ["====", "A===", "Zg=A", "Zg==Zg==", "Zh==", "Zm9="]
    )
    func rejectsInvalidOrNonCanonicalPadding(_ encoded: String) {
        #expect(throws: Base64.DecodingError.self) {
            _ = try Base64.decode(encoded)
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func acceptsCanonicalPadding() throws {
        #expect(try Base64.decode("Zg==") == Array("f".utf8))
        #expect(try Base64.decode("Zm8=") == Array("fo".utf8))
    }
}
