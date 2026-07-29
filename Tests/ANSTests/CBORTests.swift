import Testing
@testable import ANS

@Suite("CBOR")
struct CBORTests {
    @Test(.timeLimit(.minutes(1)))
    func rejectsInvalidUTF8TextString() throws {
        do {
            _ = try CBOR.decode([0x61, 0x80])
            #expect(Bool(false))
        } catch let error {
            #expect(error == .invalidUTF8)
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func decodesValidUTF8TextString() throws {
        let item = try CBOR.decode([0x62, 0x6f, 0x6b])

        #expect(item.value.textValue == "ok")
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsDuplicateMapKeys() {
        #expect(throws: CBOR.Error.duplicateMapKey) {
            _ = try CBOR.decode([0xA2, 0x01, 0x01, 0x01, 0x02])
        }
    }

    @Test(.timeLimit(.minutes(1)))
    func rejectsLengthThatCannotFitInPlatformInteger() {
        #expect(throws: CBOR.Error.integerOverflow) {
            _ = try CBOR.decode([0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        }
    }
}
